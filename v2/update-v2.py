"""Install an explicitly selected signed V2 release, with backup and rollback."""
import argparse
import ctypes
import errno
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone
import fcntl
import hashlib
import io
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import stat
import tempfile
import tarfile
import uuid

from update_auth import session_from_login, require_root, read_session
from update_log_access import GrantStore
from gateway import config
from gateway_tls import read_gateway, reload_service, wait_for_gateway, leaf_der
from maintenance_gateway import durable_replace, render
from update_operation import OperationStore, digest, validate as validate_operation, unique_object

ROOT = Path("/opt/otkrytie")
ETC = Path("/etc/otkrytie")
DATA = Path("/var/lib/otkrytie")
UNITS = Path("/etc/systemd/system")
TLS_UNITS = ("otkrytie-tls.service", "otkrytie-tls.socket")
STATUS_UNITS = ("otkrytie-update-status.service", "otkrytie-update-status.socket")
LOG_UNITS = ("otkrytie-update-log.service", "otkrytie-update-log.socket")
ADMIN_UNITS = (TLS_UNITS, STATUS_UNITS, LOG_UNITS)
HISTORY = Path("/var/lib/otkrytie-updates")
SERVICE = "otkrytie.service"
GATEWAY = "otkrytie-gateway.service"
PERIOD_ADMISSION_VERSION = (0, 1, 28)
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": "/root"}
BOOTSTRAP_FILES = (
    "PLATFORM_VERSION", "plugin-profile.json", "gateway.py", "gateway_tls.py", "initial_login.py",
    "api-readiness.py", "install-signed-preview.py", "update-v2.py", "school-model.py",
    "domain_period_inventory.py", "school_period_migration.py", "period_migration_admission.py",
    "gateway_tls_web.py", "tls-web.html", "tls-web.js",
    "update_status.py", "release_metadata.py", "update_status_web.py",
    "update-web.html", "update-web.js", "update-web.css",
    "maintenance_gateway.py", "update_operation.py", "start_guard.py", "start_guard_install.py", "update_auth.py",
    "update_log_access.py", "update_log_web.py", "web_update.py",
)


def load_local(name):
    spec = spec_from_file_location(name.replace("-", "_"), Path(__file__).with_name(name + ".py"))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def version_key(version):
    if not re.fullmatch(r"0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", version):
        raise ValueError("Укажите точный номер версии")
    return tuple(map(int, version.split(".")))


def run(*args, check=True, **kwargs):
    return subprocess.run(args, timeout=300, env=ENV, check=check, **kwargs)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_file(path, contents, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        os.fchmod(temporary.fileno(), mode)
        temporary.write(contents)
        temporary.flush()
        os.fsync(temporary.fileno())
        staged = Path(temporary.name)
    try:
        os.replace(staged, path)
        sync_directory(path.parent)
    finally:
        staged.unlink(missing_ok=True)


def protected(path):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("Требуется абсолютный путь без символических ссылок")
    for part in (path, *path.parents):
        entry = part.lstat()
        if entry.st_uid != 0 or entry.st_mode & 0o022:
            raise ValueError(f"Каталог или файл должен быть защищён правами root: {part}")
    return path


def postgres(command, *args, **kwargs):
    return run("runuser", "-u", "postgres", "--", command, *args, **kwargs)


BACKUP_FILES = ("database.dump", "storage.tar")
BACKUP_MANIFEST = "backup-manifest.json"
BACKUP_OWNER = 0


def backup_file_info(path):
    """Hash a fixed root-protected file without following links or devices."""
    protected(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != BACKUP_OWNER
                or before.st_nlink != 1 or before.st_mode & 0o077 or before.st_size <= 0):
            raise ValueError("Unprotected or empty backup component")
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(stream.fileno())
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("Backup component changed during hashing")
    return {"size": before.st_size, "sha256": checksum}


def backup_identity(directory, marker):
    validate_operation(marker)
    protected(directory)
    if not directory.is_dir():
        raise ValueError("Expected operation backup directory")
    if read_recovery_file(directory / "operation-id", 64) != (marker["operation"] + "\n").encode("ascii"):
        raise ValueError("Backup belongs to a different operation")
    return {key: marker[key] for key in ("operation", "previous", "target",
                                        "old_config_sha256", "new_config_sha256")}


def seal_backup(directory, marker):
    """Persist inventory before the durable backed_up phase is advanced."""
    identity = backup_identity(directory, marker)
    if marker["phase"] != "isolated":
        raise ValueError("Backup must be sealed before migration")
    manifest = directory / BACKUP_MANIFEST
    if manifest.exists() or manifest.is_symlink():
        raise ValueError("Backup manifest already exists")
    data = {"schema": 1, **identity,
            "files": {name: backup_file_info(directory / name) for name in BACKUP_FILES}}
    durable_replace(manifest, (json.dumps(data, sort_keys=True) + "\n").encode("ascii"))


def verify_backup(directory, marker):
    """Verify byte integrity, not semantic restore readiness. No mutations."""
    identity = backup_identity(directory, marker)
    manifest = directory / BACKUP_MANIFEST
    protected(manifest)
    fd = os.open(manifest, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != BACKUP_OWNER
                or info.st_nlink != 1 or info.st_mode & 0o077 or not 0 < info.st_size <= 4096):
            raise ValueError("Unprotected backup manifest")
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError("Oversized backup manifest")
    try:
        data = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError("Invalid backup manifest") from exc
    if (not isinstance(data, dict) or set(data) != {"schema", "files", *identity}
            or type(data["schema"]) is not int or data["schema"] != 1
            or any(data[key] != value for key, value in identity.items())
            or not isinstance(data["files"], dict) or set(data["files"]) != set(BACKUP_FILES)):
        raise ValueError("Backup manifest identity or inventory mismatch")
    for name in BACKUP_FILES:
        expected = data["files"][name]
        if (not isinstance(expected, dict) or set(expected) != {"size", "sha256"}
                or type(expected["size"]) is not int or expected["size"] <= 0
                or not isinstance(expected["sha256"], str)
                or not re.fullmatch(r"[a-f0-9]{64}", expected["sha256"])):
            raise ValueError("Invalid backup manifest entry")
        if backup_file_info(directory / name) != expected:
            raise ValueError("Backup component integrity mismatch")
    return True


def validate_storage_archive(path):
    """Only a single storage tree of regular files and directories.

    Reject links, special nodes, path aliases, duplicates and non-directory
    ancestors before extracting any bytes. Never silently omit attachments.
    """
    protected(path)
    entries = {}
    try:
        with tarfile.open(path, mode="r:") as archive:
            for member in archive:
                name = member.name
                parts = name.split("/")
                if (len(entries) >= 1000000 or not parts or parts[0] != "storage"
                        or any(part in ("", ".", "..") for part in parts)
                        or not (member.isfile() or member.isdir())
                        or member.mode & 0o7000 or name in entries):
                    raise ValueError("Unsafe storage archive member")
                entries[name] = member.isdir()
    except tarfile.TarError as exc:
        raise ValueError("Invalid storage archive") from exc
    if entries.get("storage") is not True:
        raise ValueError("Storage archive root must be a directory")
    for name in entries:
        parent = Path(name).parent
        while str(parent) != ".":
            if entries.get(str(parent)) is not True:
                raise ValueError("Storage archive has missing or non-directory ancestor")
            parent = parent.parent
    return len(entries)


def backup(directory):
    with (directory / "database.dump").open("xb") as out:
        postgres("pg_dump", "-Fc", "--no-owner", "--no-privileges", "--dbname=otkrytie", stdout=out)
    with (directory / "database.dump").open("rb") as archive:
        postgres("pg_restore", "--list", stdin=archive, stdout=subprocess.DEVNULL)
    run("tar", "-C", str(DATA), "-cf", str(directory / "storage.tar"), "storage")
    run("tar", "-tf", str(directory / "storage.tar"), stdout=subprocess.DEVNULL)
    validate_storage_archive(directory / "storage.tar")
    for name in ("database.dump", "storage.tar"):
        with (directory / name).open("rb") as stream:
            os.fsync(stream.fileno())
    sync_directory(directory)


RESTORE_STATE = "restore-state.json"
RESTORE_PHASES = ("prepared", "database_created", "database_restored",
                  "storage_staged", "database_switch_pending", "database_switched",
                  "storage_move_pending", "storage_moved", "storage_install_pending",
                  "storage_installed", "complete")


def restore_state(directory, marker):
    """Protected evidence, not authorization to replay a database switch."""
    identity = backup_identity(directory, marker)
    path = directory / RESTORE_STATE
    try:
        raw = read_recovery_file(path, 4096)
    except FileNotFoundError:
        if path.is_symlink():
            raise ValueError("Invalid restore state")
        return None
    info = path.lstat()
    if info.st_uid != BACKUP_OWNER or info.st_mode & 0o077:
        raise ValueError("Unprotected restore state")
    data = json.loads(raw, object_pairs_hook=unique_object)
    if (not isinstance(data, dict) or set(data) != {"schema", "phase", *identity}
            or type(data["schema"]) is not int or data["schema"] != 1
            or any(data[key] != value for key, value in identity.items())
            or not isinstance(data["phase"], str) or data["phase"] not in RESTORE_PHASES):
        raise ValueError("Invalid restore state")
    return data


def advance_restore(directory, marker, expected, phase):
    identity = backup_identity(directory, marker)
    current = restore_state(directory, marker)
    if expected is None:
        if current is not None or phase != RESTORE_PHASES[0]:
            raise ValueError("Existing restore requires manual review")
    elif (current is None or current["phase"] != expected
          or expected not in RESTORE_PHASES[:-1]
          or RESTORE_PHASES[RESTORE_PHASES.index(expected) + 1] != phase):
        raise ValueError("Unexpected restore transition")
    durable_replace(directory / RESTORE_STATE,
                    (json.dumps({"schema": 1, **identity, "phase": phase},
                                sort_keys=True) + "\n").encode("ascii"))


RESTORE_IDENTITY = "restore-identity.json"
RESTORE_DATABASES = ("otkrytie", "otkrytie_restore", "otkrytie_failed")


def observe_restore_resources(operation):
    """Read-only catalog and directory observation; never infer by name alone."""
    if not re.fullmatch(r"[a-f0-9]{32}", operation):
        raise ValueError("Invalid restore operation")
    result = postgres("psql", "-XAt", "-F", "|", "-v", "ON_ERROR_STOP=1",
                      "-d", "postgres", "-c",
                      "SELECT datname, oid FROM pg_database WHERE datname IN "
                      "('otkrytie','otkrytie_restore','otkrytie_failed') ORDER BY datname",
                      capture_output=True, text=True)
    databases = dict.fromkeys(RESTORE_DATABASES)
    for row in result.stdout.splitlines():
        name, separator, value = row.partition("|")
        if (not separator or name not in databases or databases[name] is not None
                or not re.fullmatch(r"[1-9][0-9]{0,9}", value)
                or int(value) > 4294967295):
            raise ValueError("Unexpected database catalog response")
        databases[name] = int(value)
    if len(set(v for v in databases.values() if v is not None)) != sum(v is not None for v in databases.values()):
        raise ValueError("Duplicate database identity")
    stage = DATA.parent / (".otkrytie-restore-" + operation)
    if stage.exists() or stage.is_symlink():
        protected(stage)
        if not stage.is_dir() or stage.stat().st_mode & 0o077:
            raise ValueError("Unprotected restore staging")
    storage = {}
    for name, path in (("live", DATA / "storage"), ("failed", DATA / "storage.failed"),
                       ("staged", stage / "storage")):
        try:
            info = path.lstat()
        except FileNotFoundError:
            storage[name] = None
            continue
        if not stat.S_ISDIR(info.st_mode) or path.is_mount():
            raise ValueError("Unexpected restore storage resource")
        storage[name] = [info.st_dev, info.st_ino]
    return {"databases": databases, "storage": storage}


def valid_resource_id(value, *, database=False):
    if database:
        return type(value) is int and 0 < value <= 4294967295
    return (isinstance(value, list) and len(value) == 2
            and all(type(v) is int and v >= 0 for v in value) and value[1] > 0)


def capture_restore_identity(directory, marker):
    identity = backup_identity(directory, marker)
    path = directory / RESTORE_IDENTITY
    if path.exists() or path.is_symlink():
        raise ValueError("Restore identity already exists")
    observed = observe_restore_resources(marker["operation"])
    db, storage = observed["databases"], observed["storage"]
    if (not valid_resource_id(db["otkrytie"], database=True)
            or not valid_resource_id(db["otkrytie_restore"], database=True)
            or db["otkrytie"] == db["otkrytie_restore"] or db["otkrytie_failed"] is not None
            or not valid_resource_id(storage["live"]) or not valid_resource_id(storage["staged"])
            or storage["live"] == storage["staged"] or storage["failed"] is not None
            or storage["live"][0] != storage["staged"][0]):
        raise ValueError("Unexpected resource identities before restore switch")
    data = {"schema": 1, **identity, "old_database": db["otkrytie"],
            "restored_database": db["otkrytie_restore"],
            "old_storage": storage["live"], "restored_storage": storage["staged"]}
    durable_replace(path, (json.dumps(data, sort_keys=True) + "\n").encode("ascii"))


def read_restore_identity(directory, marker):
    identity = backup_identity(directory, marker)
    path = directory / RESTORE_IDENTITY
    raw = read_recovery_file(path, 4096)
    info = path.lstat()
    if info.st_uid != BACKUP_OWNER or info.st_mode & 0o077:
        raise ValueError("Unprotected restore identity")
    data = json.loads(raw, object_pairs_hook=unique_object)
    fields = {"schema", "old_database", "restored_database", "old_storage", "restored_storage", *identity}
    if (not isinstance(data, dict) or set(data) != fields
            or type(data["schema"]) is not int or data["schema"] != 1
            or any(data[key] != value for key, value in identity.items())
            or not all(valid_resource_id(data[k], database=True) for k in ("old_database", "restored_database"))
            or not all(valid_resource_id(data[k]) for k in ("old_storage", "restored_storage"))
            or data["old_database"] == data["restored_database"]
            or data["old_storage"] == data["restored_storage"]
            or data["old_storage"][0] != data["restored_storage"][0]):
        raise ValueError("Invalid restore resource identity")
    return data


def classify_restore_resources(identity, observed):
    old, restored = identity["old_database"], identity["restored_database"]
    db, storage = observed["databases"], observed["storage"]
    database = "unknown"
    if db == dict(zip(RESTORE_DATABASES, (old, restored, None))):
        database = "before_switch"
    elif db == dict(zip(RESTORE_DATABASES, (restored, None, old))):
        database = "after_switch"
    old, restored = identity["old_storage"], identity["restored_storage"]
    files = "unknown"
    if storage == {"live": old, "failed": None, "staged": restored}:
        files = "before_move"
    elif storage == {"live": None, "failed": old, "staged": restored}:
        files = "between_moves"
    elif storage == {"live": restored, "failed": old, "staged": None}:
        files = "after_install"
    return {"availability": "available", "database": database, "storage": files,
            "automatic_replay_allowed": False}


def inspect_restore_resources(directory, marker):
    try:
        identity = read_restore_identity(directory, marker)
        return classify_restore_resources(identity, observe_restore_resources(marker["operation"]))
    except FileNotFoundError:
        availability = "unavailable"
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        availability = "invalid"
    return {"availability": availability, "database": "unknown", "storage": "unknown",
            "automatic_replay_allowed": False}


# Only combinations reachable from the durable intent protocol. In a
# pending phase, either side of that one mutation is possible. A later
# mutation without its preceding durable phase is never a valid replay.
RESTORE_RECONCILIATION = {
    ("storage_staged", "before_switch", "before_move"): "record_database_switch_intent",
    ("database_switch_pending", "before_switch", "before_move"): "switch_database",
    ("database_switch_pending", "after_switch", "before_move"): "acknowledge_database_switch",
    ("database_switched", "after_switch", "before_move"): "record_storage_move_intent",
    ("storage_move_pending", "after_switch", "before_move"): "move_old_storage",
    ("storage_move_pending", "after_switch", "between_moves"): "acknowledge_storage_move",
    ("storage_moved", "after_switch", "between_moves"): "record_storage_install_intent",
    ("storage_install_pending", "after_switch", "between_moves"): "install_restored_storage",
    ("storage_install_pending", "after_switch", "after_install"): "acknowledge_storage_install",
    ("storage_installed", "after_switch", "after_install"): "finalize_staging",
    ("complete", "after_switch", "after_install"): "verify_rollback_start_readiness",
}


def plan_restore_reconciliation(marker, *, integrity, progress, resources,
                                installed, active, gateway_matches):
    """Read-only classification, not authorization to mutate or start.

    Require protected operation-bound backup and resource evidence, old
    release pointer, known installed version and closed previous gateway.
    No plan before identity is captured, for impossible phase combinations,
    or for a non-rollback marker. The caller must independently validate
    service quiescence, effective guard, admin units and live evidence before
    any explicit recovery action. No automatic replay is ever authorized.
    """
    result = {"assessment": "manual_review_required", "next_step": None,
              "automatic_replay_allowed": False}
    if (marker["phase"] not in ("rolling_back", "rollback_failed")
            or integrity != "verified"
            or progress.get("availability") != "available"
            or resources.get("availability") != "available"
            or active != marker["previous"]
            or installed not in (marker["previous"], marker["target"])
            or not isinstance(gateway_matches, list)
            or "previous_blocked" not in gateway_matches
            or any(name not in ("previous_blocked", "candidate_blocked") for name in gateway_matches)):
        return result
    key = (progress.get("phase"), resources.get("database"), resources.get("storage"))
    action = RESTORE_RECONCILIATION.get(key)
    if action is not None:
        result.update(assessment="explicit_reconciliation_candidate", next_step=action)
    return result


def check_rollback_start_readiness(directory, marker, *, migration_started):
    """Preparation for guarded CLI startup; never replay an interrupted restore.

    The trusted caller must hold both updater locks and establish whether
    migration could have started from its live control flow or a validated
    pre-migration recovery candidate, never from a user request.
    """
    if marker["phase"] not in ("rolling_back", "rollback_failed") or type(migration_started) is not bool:
        raise ValueError("Invalid rollback startup context")
    backup_identity(directory, marker)
    progress = restore_state(directory, marker)
    if not migration_started:
        identity = directory / RESTORE_IDENTITY
        if progress is not None or identity.exists() or identity.is_symlink():
            raise ValueError("Restore evidence contradicts pre-migration rollback")
        return
    if progress is None or progress["phase"] != "complete":
        raise ValueError("Rollback restore is incomplete")
    resources = inspect_restore_resources(directory, marker)
    if (resources["availability"] != "available" or resources["database"] != "after_switch"
            or resources["storage"] != "after_install"):
        raise ValueError("Rollback restore resources do not match completed switch")


def issue_start_permit():
    """Issue one permit for the exact active operation/release."""
    return load_local("start_guard").issue()


def issue_rollback_start_permit(directory, *, migration_started):
    """Issue a permit only after the operation-bound rollback is ready."""
    guard = load_local("start_guard")
    return guard.issue(rollback_check=lambda marker: check_rollback_start_readiness(
        directory, marker, migration_started=migration_started))


def ensure_start_guard(bundle):
    """Install and verify the stable guard before writing an operation marker."""
    installer = load_local("start_guard_install")
    installer.stage(bundle / "v2")
    result = run("systemctl", "show", "--property=ExecConditionEx", "--value",
                 SERVICE, capture_output=True, text=True)
    current = result.stdout
    if current.strip():
        installer.verify_effective_condition(current)
    # Also verify the exact persisted drop-in, even when systemd already
    # reports the command. Reload to reject stale in-memory configuration.
    installer.install_dropin()
    run("systemctl", "daemon-reload")
    result = run("systemctl", "show", "--property=ExecConditionEx", "--value",
                 SERVICE, capture_output=True, text=True)
    installer.verify_effective_condition(result.stdout)


def verify_installed_start_guard():
    """Recovery must use an existing verified guard, not install a new one."""
    installer = load_local("start_guard_install")
    installer.verify_compatible(installer.DIRECTORY, installer.expected_files(Path(__file__).parent))
    path = installer.SYSTEMD / (SERVICE + ".d") / installer.DROPIN_NAME
    if installer.read_regular(path, installed=True, expected_mode=0o644) != installer.dropin_contents():
        raise ValueError("Installed systemd guard drop-in differs")
    result = run("systemctl", "show", "--property=ExecConditionEx", "--value",
                 SERVICE, capture_output=True, text=True)
    installer.verify_effective_condition(result.stdout)


def start_with_permit(issue):
    """A skipped systemd condition is not a successful application start."""
    permit = issue()
    try:
        run("systemctl", "start", SERVICE)
    finally:
        unused = load_local("start_guard").revoke(permit)
    if unused:
        raise ValueError("Startup permit was not consumed")
    run("systemctl", "is-active", "--quiet", SERVICE)


def restore(directory):
    # Verify the exact backup before any database or storage mutation.
    marker = OperationStore(protected(ETC)).read()
    if marker is None or marker["phase"] != "rolling_back":
        raise ValueError("Backup restoration requires an active rollback marker")
    verify_backup(directory, marker)
    validate_storage_archive(directory / "storage.tar")
    if restore_state(directory, marker) is not None:
        raise ValueError("Existing restore requires manual review")
    # Use an operation-specific root-owned staging directory outside the
    # application-writable storage parent; require same filesystem for rename.
    parent = protected(DATA.parent)
    staging = parent / (".otkrytie-restore-" + marker["operation"])
    failed = DATA / "storage.failed"
    live = DATA / "storage"
    if (staging.exists() or staging.is_symlink() or failed.exists() or failed.is_symlink()
            or live.is_symlink() or not live.is_dir()
            or parent.stat().st_dev != DATA.stat().st_dev
            or live.stat().st_dev != DATA.stat().st_dev or live.is_mount()):
        raise ValueError("Storage layout requires manual review before restore")
    advance_restore(directory, marker, None, "prepared")
    staging.mkdir(mode=0o700)
    sync_directory(parent)
    db = "otkrytie_restore"
    postgres("createdb", "--owner=otkrytie", "--template=template0", "--encoding=UTF8", db)
    advance_restore(directory, marker, "prepared", "database_created")
    with (directory / "database.dump").open("rb") as archive:
        postgres("pg_restore", "--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges",
                 "--role=otkrytie", "--dbname=" + db, stdin=archive)
    advance_restore(directory, marker, "database_created", "database_restored")
    run("tar", "-C", str(staging), "-xf", str(directory / "storage.tar"))
    # Flush the extracted tree before changing either live resource.
    for root, dirs, files in os.walk(staging, topdown=False, followlinks=False):
        for name in files:
            fd = os.open(Path(root) / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError("Unexpected extracted storage component")
                os.fsync(fd)
            finally:
                os.close(fd)
        sync_directory(Path(root))
    advance_restore(directory, marker, "database_restored", "storage_staged")
    capture_restore_identity(directory, marker)
    advance_restore(directory, marker, "storage_staged", "database_switch_pending")
    postgres("psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", "postgres",
             "-c", "BEGIN; ALTER DATABASE otkrytie RENAME TO otkrytie_failed; "
                   "ALTER DATABASE otkrytie_restore RENAME TO otkrytie; COMMIT;")
    advance_restore(directory, marker, "database_switch_pending", "database_switched")
    advance_restore(directory, marker, "database_switched", "storage_move_pending")
    live.rename(failed)
    sync_directory(DATA)
    advance_restore(directory, marker, "storage_move_pending", "storage_moved")
    advance_restore(directory, marker, "storage_moved", "storage_install_pending")
    (staging / "storage").rename(live)
    sync_directory(DATA)
    sync_directory(staging)
    advance_restore(directory, marker, "storage_install_pending", "storage_installed")
    staging.rmdir()
    sync_directory(parent)
    advance_restore(directory, marker, "storage_installed", "complete")
    # On any exception retain stage and failed resources. Never attempt an
    # implicit compensating rename after the database has switched.


def record(event, previous, target, directory, operation=None):
    HISTORY.mkdir(mode=0o700, exist_ok=True)
    protected(HISTORY)
    data = {"time": datetime.now(timezone.utc).isoformat(), "event": event,
            "previous": previous, "target": target, "backup": str(directory)}
    if operation is not None:
        data["operation"] = operation
    # Never follow a link or write to an unexpected file, even on a root host.
    fd = os.open(HISTORY / "history.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT |
                 os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as output:
        info = os.fstat(output.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise ValueError("Update history is not protected")
        output.write(json.dumps(data, ensure_ascii=False) + "\n")
        output.flush()
        os.fsync(output.fileno())
    sync_directory(HISTORY)
    sync_directory(HISTORY.parent)
    print(f"{event}: {previous} → {target}. Резервная копия: {directory}", flush=True)


def record_phase(event, previous, target, directory, operation):
    """Supplementary progress only; the durable marker is authoritative.

    A failed progress append must not convert an already completed phase into
    an application failure or prevent rollback. Existing outcome recording
    and terminal marker release retain their stricter policy.
    """
    try:
        record(event, previous, target, directory, operation)
    except (OSError, ValueError):
        print("Update progress journal unavailable; consult durable marker", file=sys.stderr, flush=True)


@contextmanager
def install_lock():
    with Path("/run/lock/otkrytie-install.lock").open("ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def switch_active(app):
    with tempfile.TemporaryDirectory(prefix=".current-", dir=ROOT) as temp:
        link = Path(temp) / "current"
        link.symlink_to(app)
        os.replace(link, ROOT / "current")
        sync_directory(ROOT)


def ready(readiness):
    # Reuse the native loopback probe. The application service has no external listener.
    opener, base = readiness.client("127.0.0.1", 13000, None)
    readiness.wait_ready(opener, base, 120)


@contextmanager
def gateway_lock():
    # Same directory inode and lock as gateway_tls.replace_tls().
    fd = os.open(ETC, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Каталог шлюза не защищён")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def legacy_admin_flags(settings):
    """Interpret only the two known gateway schemas, without truncation."""
    if len(ADMIN_UNITS) != 3 or len(settings) not in (7, 8) or any(type(flag) is not bool for flag in settings[5:]):
        raise ValueError("Unsupported administrative gateway flags")
    return tuple(settings[5:]) + ((False,) if len(settings) == 7 else ())


# Experimental format only: never consumed by the current recovery path.
# A future migration must bind these bytes to protected operation evidence and
# compare them with the actual installed units and socket state before use.
ADMIN_EVIDENCE_V2_UNITS = {
    "tls": TLS_UNITS,
    "status": STATUS_UNITS,
    "log": LOG_UNITS,
    "broker": ("otkrytie-update-broker.service", "otkrytie-update-broker.socket"),
    "verify": ("otkrytie-update-verify.service", "otkrytie-update-verify.socket"),
}


def validate_admin_evidence_v2(value, expected_operation):
    if (not isinstance(expected_operation, str) or not re.fullmatch(r"[a-f0-9]{32}", expected_operation)
            or not isinstance(value, dict) or set(value) != {"schema", "operation", "groups"}
            or type(value["schema"]) is not int or value["schema"] != 2
            or value["operation"] != expected_operation or not isinstance(value["groups"], dict)
            or set(value["groups"]) != set(ADMIN_EVIDENCE_V2_UNITS)):
        raise ValueError("Invalid administrative evidence schema or operation")
    for group, names in ADMIN_EVIDENCE_V2_UNITS.items():
        item = value["groups"][group]
        if (not isinstance(item, dict) or set(item) != {"installed", "socket_enabled", "units"}
                or type(item["installed"]) is not bool or type(item["socket_enabled"]) is not bool
                or (item["socket_enabled"] and not item["installed"])
                or not isinstance(item["units"], dict)
                or set(item["units"]) != (set(names) if item["installed"] else set())):
            raise ValueError("Invalid administrative evidence group")
        if any(not isinstance(digest_value, str) or not re.fullmatch(r"[a-f0-9]{64}", digest_value)
               for digest_value in item["units"].values()):
            raise ValueError("Invalid administrative unit digest")
    return value


def encode_admin_evidence_v2(value, expected_operation):
    validate_admin_evidence_v2(value, expected_operation)
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def decode_admin_evidence_v2(raw, expected_operation):
    if not isinstance(raw, bytes) or len(raw) > 8192:
        raise ValueError("Invalid administrative evidence size")
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Invalid administrative evidence JSON") from exc
    return validate_admin_evidence_v2(value, expected_operation)


def prepare_admin_routes(bundle, staging):
    """Preflight and preserve old config before any administrative service change."""
    old_config, host, settings, certificate = read_gateway(ETC)
    # Legacy gateways expose two flags; a missing log route is false.
    old_flags = legacy_admin_flags(settings)
    old_certificate = leaf_der(protected(certificate).read_bytes())
    desired = config(host, *settings[:5], tls_web=True, updates_web=True, log_web=True,
                     certificate_directory=certificate.parent)
    candidate = staging / "gateway-candidate.conf"
    durable_replace(candidate, desired.encode("ascii"))
    blocked_old = render(host, settings, certificate.parent, old_config).encode("ascii")
    blocked_new = render(host, (*settings[:5], True, True, True), certificate.parent, desired).encode("ascii")
    for name, contents in (("gateway-blocked-old.conf", blocked_old),
                           ("gateway-blocked-new.conf", blocked_new)):
        path = staging / name
        durable_replace(path, contents)
        run("nginx", "-t", "-e", "stderr", "-c", str(path))
    run("nginx", "-t", "-e", "stderr", "-c", str(candidate))
    unit_bytes = {}
    new_groups = []
    for group, enabled in zip(ADMIN_UNITS, old_flags):
        for name in group:
            contents = (bundle / "deploy" / name).read_bytes()
            unit_bytes[name] = contents
            path = UNITS / name
            if enabled:
                if protected(path).read_bytes() != contents:
                    raise ValueError("Изменён существующий административный unit; требуется отдельная миграция")
            elif path.exists() or path.is_symlink():
                raise ValueError("Обнаружен посторонний административный unit")
        if enabled:
            run("systemctl", "is-enabled", "--quiet", group[1])
            run("systemctl", "is-active", "--quiet", group[1])
        else:
            new_groups.append(group)
    durable_replace(staging / "previous-gateway.conf", old_config.encode("ascii"))
    evidence = {name: digest(unit_bytes[name]) for group, enabled in zip(ADMIN_UNITS, old_flags)
                if enabled for name in group}
    durable_replace(staging / "previous-admin-units.json",
                    (json.dumps(evidence, sort_keys=True) + "\n").encode("ascii"))
    return {"old_flags": old_flags, "new_groups": tuple(new_groups),
            "unit_bytes": unit_bytes, "old": old_config.encode("ascii"),
            "candidate": desired.encode("ascii"), "host": host,
            "blocked_old": blocked_old, "blocked_new": blocked_new,
            "port": settings[0], "certificate": old_certificate,
            "created_units": set(), "started_groups": set()}


def stop_admin_group(group):
    # Stop activation before stopping the process, to prevent old code
    # being reactivated between current symlink and gateway changes.
    run("systemctl", "stop", group[1])
    run("systemctl", "stop", group[0])


def quiesce_admin_routes(plan):
    for group, enabled in zip(ADMIN_UNITS, plan["old_flags"]):
        if enabled:
            stop_admin_group(group)


def probe_admin_routes(plan, flags):
    endpoints = (("/_otkrytie/tls", "X-Otkrytie-TLS", 200),
                 ("/_otkrytie/updates", "X-Otkrytie-Updates", 200),
                 ("/_otkrytie/updates/log", "X-Otkrytie-Updates", 405))
    if len(ADMIN_UNITS) != len(endpoints) or len(flags) != len(endpoints) or any(type(flag) is not bool for flag in flags):
        raise ValueError("Unsupported administrative route flags")
    for enabled, (path, header, status) in zip(flags, endpoints):
        if enabled:
            wait_for_gateway(plan["host"], plan["port"], plan["certificate"], None,
                             path=path, header=(header, "1"), expected_status=status)


def activate_admin_routes(plan, *, maintenance=False):
    for group in plan["new_groups"]:
        for name in group:
            # Only previously absent, curated units may be created.
            if (UNITS / name).exists() or (UNITS / name).is_symlink():
                raise ValueError("Административный unit появился во время обновления")
            write_file(UNITS / name, plan["unit_bytes"][name], mode=0o644)
            plan["created_units"].add(name)
    run("systemctl", "daemon-reload")
    for group in ADMIN_UNITS:
        if group in plan["new_groups"]:
            # Include attempted activation: enable may succeed before start fails.
            plan["started_groups"].add(group)
            run("systemctl", "enable", "--now", group[1])
        else:
            run("systemctl", "start", group[1])
    durable_replace(ETC / "gateway.conf", plan["blocked_new"] if maintenance else plan["candidate"])
    reload_service("otkrytie-gateway.service")
    probe_admin_routes(plan, (True, True, True))


def restore_admin_routes(plan, *, maintenance=False):
    # Rollback after current points at the previous release. Stop any
    # candidate processes before reactivating old sockets. Never remove
    # units which existed before the update.
    for group, enabled in zip(ADMIN_UNITS, plan["old_flags"]):
        if enabled:
            stop_admin_group(group)
        elif group in plan["started_groups"]:
            run("systemctl", "disable", "--now", group[1])
            run("systemctl", "stop", group[0])
    durable_replace(ETC / "gateway.conf", plan["blocked_old"] if maintenance else plan["old"])
    for group in plan["new_groups"]:
        for name in group:
            path = UNITS / name
            if name in plan["created_units"] and (path.exists() or path.is_symlink()):
                if protected(path).read_bytes() != plan["unit_bytes"][name]:
                    raise ValueError("Неизвестный unit при откате; требуется ручная проверка")
                path.unlink()
    run("systemctl", "daemon-reload")
    for group, enabled in zip(ADMIN_UNITS, plan["old_flags"]):
        if enabled:
            run("systemctl", "start", group[1])
    reload_service("otkrytie-gateway.service")
    probe_admin_routes(plan, plan["old_flags"])


def set_gateway(plan, contents, status):
    # Persist the closed config BEFORE stopping workers. On an unexpected
    # restart the service therefore cannot reopen a migrating application.
    durable_replace(ETC / "gateway.conf", contents)
    run("systemctl", "stop", GATEWAY)
    run("systemctl", "start", GATEWAY)
    run("systemctl", "is-active", "--quiet", GATEWAY)
    wait_for_gateway(plan["host"], plan["port"], plan["certificate"], None,
                     expected_status=status)


def finish_gateway(plan, store, operation, version, *, committed):
    # Terminal state must be durable before exposing user writes. A failure
    # after this point MUST NOT restore the database from the older backup.
    normal = plan["candidate"] if committed else plan["old"]
    blocked = plan["blocked_new"] if committed else plan["blocked_old"]
    try:
        installed = protected(ETC / "VERSION").read_text().strip()
        active = (ROOT / "current").resolve(strict=True)
        if installed != version or active != ROOT / "releases" / version / "app" or not active.is_dir():
            raise ValueError("Installed or active release differs from terminal operation")
        marker = store.read()
        phase = "committed" if committed else "rolled_back"
        key = "new_config_sha256" if committed else "old_config_sha256"
        if (marker is None or marker["operation"] != operation or marker["phase"] != phase
                or marker["target" if committed else "previous"] != version
                or digest(normal) != marker[key]):
            raise ValueError("Terminal marker differs from gateway plan")
        set_gateway(plan, normal, 200)
        actual = protected(ETC / "gateway.conf").read_bytes()
    except BaseException:
        # Keep the terminal marker for explicit recovery. Never restore the
        # database from the older backup after committing the new release.
        set_gateway(plan, blocked, 503)
        raise
    try:
        store.release(operation, installed, version, actual)
    except BaseException:
        # Unlink may have succeeded before directory fsync failed. If the
        # marker is already absent, the verified normal gateway must remain
        # open; otherwise a closed gateway would have no recovery marker.
        # A crash may resurrect only the terminal marker, not migrate data.
        try:
            remaining = store.read()
        except (OSError, ValueError):
            remaining = marker
        if remaining is not None:
            set_gateway(plan, blocked, 503)
        raise


def staged_bundle(stage, version, source):
    verifier = load_local("install-signed-preview")
    key = protected(ETC / "release.pub")
    der = verifier.run("openssl", "pkey", "-pubin", "-in", str(key), "-outform", "DER")
    fingerprint = hashlib.sha256(der).hexdigest()
    if source is None:
        source = verifier.fetch_release(version, stage / "download.zip")
    verifier.snapshot_zip(source, stage, version)
    archive = verifier.verify(stage, version, fingerprint)
    bundle = stage / "bundle"
    bundle.mkdir(mode=0o700)
    verifier.unpack(archive, bundle, version)
    return bundle


def warn_staging_remnants(releases):
    """Report possible leftovers without following, classifying or removing them."""
    try:
        count = 0
        with os.scandir(releases) as entries:
            for entry in entries:
                if entry.name.startswith(".otkrytie-stage-"):
                    count += 1
                    if count == 1000:
                        break
        if count:
            available = os.statvfs(releases)
            free_bytes = available.f_bavail * available.f_frsize
            suffix = "+" if count == 1000 else ""
            print(f"Внимание: найдено {count}{suffix} объектов с префиксом "
                  f".otkrytie-stage-; свободно {free_bytes} байт. "
                  "Проверьте их вручную; происхождение и безопасность удаления не определены.",
                  file=sys.stderr, flush=True)
    except OSError:
        print("Внимание: не удалось проверить остатки staging или свободное место.",
              file=sys.stderr, flush=True)


STAGING_OWNER = 0


def inspect_staging():
    """Inventory names only. A matching name never proves ownership or safe deletion."""
    releases = protected(ROOT / "releases")
    expected = releases.lstat()
    fd = os.open(releases, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != STAGING_OWNER or info.st_mode & 0o022
                or (info.st_dev, info.st_ino) != (expected.st_dev, expected.st_ino)):
            raise ValueError("Незащищённый каталог выпусков")
        entries = []
        truncated = False
        with os.scandir(fd) as scan:
            for entry in scan:
                if not entry.name.startswith(".otkrytie-stage-"):
                    continue
                if len(entries) == 1000:
                    truncated = True
                    break
                mode = entry.stat(follow_symlinks=False).st_mode
                kind = ("directory" if stat.S_ISDIR(mode) else "symlink" if stat.S_ISLNK(mode)
                        else "file" if stat.S_ISREG(mode) else "other")
                entries.append({"name": entry.name, "type": kind,
                                "name_valid": bool(re.fullmatch(r"[.]otkrytie-stage-[a-f0-9]{32}", entry.name))})
        capacity = os.fstatvfs(fd)
        return {"schema": 1, "ownership": "unverified", "entries": sorted(entries, key=lambda x: x["name"]),
                "truncated": truncated, "free_bytes": capacity.f_bavail * capacity.f_frsize}
    finally:
        os.close(fd)


def preflight_target(version):
    previous = protected(ETC / "VERSION").read_text().strip()
    if version_key(version) <= version_key(previous):
        raise ValueError("Целевая версия должна быть новее установленной")
    store = OperationStore(protected(ETC))
    store.require_idle()
    current = ROOT / "releases" / previous / "app"
    if (ROOT / "current").resolve(strict=True) != current:
        raise ValueError("Текущий каталог выпуска не совпадает с установленной версией")
    active_bootstrap = current.parent / "bootstrap"
    if not active_bootstrap.exists():
        active_bootstrap = ROOT / "bootstrap"
    warn_staging_remnants(ROOT / "releases")
    target = ROOT / "releases" / version
    if target.exists() or target.is_symlink():
        raise ValueError("Каталог целевого выпуска уже существует")
    return previous, store, current, active_bootstrap, target


# Exact, reviewed transition: no changes to the native plugin set or version.
# The published v0.1.0 updater compares these profile bytes before any mutation.
LEGACY_PROFILE_SHA256 = "934b1560ea20cd2bbeab40137fde6d0bbf54ca5cab6cbec5e07b4d9706dc6729"
BRIDGE_PROFILE_SHA256 = "b5cc3dbbe152c9bb79905f95b0f275bf991ad03119dc92037c93e95567b0ae63"
SIGNED_TARGET_UPDATER_FILES = (
    "update-v2.py", "install-signed-preview.py", "api-readiness.py",
    "update_auth.py", "initial_login.py", "gateway_tls_web.py", "gateway_tls.py",
    "gateway.py", "maintenance_gateway.py", "update_operation.py",
    "update_log_access.py", "update_status.py", "start_guard.py", "start_guard_install.py",
    "school-model.py", "domain_period_inventory.py", "school_period_migration.py",
    "period_migration_admission.py",
)


def profile_transition(previous, target):
    """Return whether the exact signed-target bridge contract applies."""
    old_hash = hashlib.sha256(previous).hexdigest()
    new_hash = hashlib.sha256(target).hexdigest()
    if previous == target:
        return new_hash == BRIDGE_PROFILE_SHA256
    if (old_hash, new_hash) == (LEGACY_PROFILE_SHA256, BRIDGE_PROFILE_SHA256):
        return True
    raise ValueError("Требуется отдельная миграция профиля плагинов")


def require_signed_target_updater(bundle, *, source=None):
    """Reject stale updater code before operation/backup/service mutations.

    Called only after independent signature and extracted-inventory checks.
    The trusted launcher runs the target code; this comparison is not a
    replacement for the launcher's trust or a defense against a malicious root.
    """
    source = Path(__file__).absolute().parent if source is None else source
    for name in SIGNED_TARGET_UPDATER_FILES:
        installed = protected(source / name)
        expected = protected(bundle / "v2" / name)
        if (installed.is_symlink() or expected.is_symlink()
                or not installed.is_file() or not expected.is_file()
                or installed.read_bytes() != expected.read_bytes()):
            raise ValueError("Используйте доверенный launcher целевого подписанного выпуска")


def check_compatibility(bundle, active_bootstrap):
    for relative in ("PLATFORM_VERSION", "dependencies/SHA256SUMS"):
        if (bundle / "v2" / relative).read_bytes() != (active_bootstrap / relative).read_bytes():
            raise ValueError("Требуется отдельная миграция версии NocoBase, зависимостей или профиля плагинов")
    bridge = profile_transition((active_bootstrap / "plugin-profile.json").read_bytes(),
                                (bundle / "v2/plugin-profile.json").read_bytes())
    current_node = run("/opt/otkrytie-node/bin/node", "--version", capture_output=True, text=True).stdout.strip()
    if current_node != "v" + (bundle / ".node-version").read_text().strip():
        raise ValueError("Требуется отдельная миграция версии Node.js")
    return bridge


def apply_period_admission(readiness, issue_start_permit):
    """Run the signed offline migration with the app stopped, then admit one restart."""
    run("systemctl", "stop", SERVICE)
    admission = load_local("period_migration_admission")
    if admission.execute() is not True:
        raise ValueError("Offline period admission returned no completion evidence")
    start_with_permit(issue_start_permit)
    ready(readiness)


def prepare_log_access(admin, cleanup):
    """Opt-in, local operator only; no secret in stdout, argv or files."""
    if not admin["old_flags"][2]:
        raise ValueError("Независимый журнал требует уже установленного log socket")
    tty = cleanup.enter_context(io.TextIOWrapper(io.FileIO("/dev/tty", "r+"),
                                                 encoding="utf-8", line_buffering=True))
    if not tty.isatty():
        raise ValueError("Ключ журнала можно показать только в локальном терминале")
    grants = GrantStore()
    grants.directory.mkdir(mode=0o700, exist_ok=True)
    previous = grants.read()
    if previous is not None and int(datetime.now(timezone.utc).timestamp()) < previous["expires"]:
        raise ValueError("Другое разрешение журнала ещё действует")
    return grants, tty


def revoke_log_access(grants, operation):
    try:
        grants.revoke(operation)
    except (OSError, ValueError):
        # Never change database outcome due to an auxiliary log grant.
        print("Log grant revocation failed; expires automatically within one hour",
              file=sys.stderr, flush=True)


def issue_log_access(grants, tty, cleanup, operation):
    # Register before atomic create: replace might have succeeded before fsync
    # raised. Revoke only our operation, never a pre-existing foreign grant.
    cleanup.callback(revoke_log_access, grants, operation)
    try:
        key = grants.create(operation)
        tty.write("Идентификатор операции журнала: " + operation + "\n")
        tty.write("Временный ключ чтения журнала (до 1 часа): " + key + "\n")
        tty.write("Откройте панель обновлений и подключите журнал. Не передавайте ключ другим лицам.\n")
        tty.flush()
    except (OSError, ValueError):
        revoke_log_access(grants, operation)
        print("Независимый журнал недоступен; обновление продолжится без него.",
              file=sys.stderr, flush=True)


INERT_SYSTEMD_DIRS = tuple(Path(path) for path in (
    "/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system", "/lib/systemd/system"))
INERT_RUN_DIRECTORY = Path("/run")
INERT_UNITS = tuple(f"otkrytie-update-{name}.{kind}" for name in ("broker", "verify") for kind in ("service", "socket"))


def refuse_inert_service_conflicts():
    """No existing/loaded service may activate candidate bootstrap code."""
    for name in INERT_UNITS:
        for directory in INERT_SYSTEMD_DIRS:
            for path in (directory / name, directory / (name + ".d")):
                if path.exists() or path.is_symlink():
                    raise ValueError("Conflicting inactive systemd unit")
        result = run("systemctl", "show", name, "--property=LoadState", "--property=ActiveState",
                     capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise ValueError("Cannot inspect inactive systemd unit")
        fields = {}
        for line in result.stdout.splitlines():
            key, sep, value = line.partition("=")
            if not sep or key not in ("LoadState", "ActiveState") or key in fields:
                raise ValueError("Invalid systemd unit state")
            fields[key] = value
        if fields != {"LoadState": "not-found", "ActiveState": "inactive"}:
            raise ValueError("Conflicting or unknown systemd unit")
    for name in ("otkrytie-update-broker.sock", "otkrytie-update-verify.sock"):
        path = INERT_RUN_DIRECTORY / name
        if path.exists() or path.is_symlink():
            raise ValueError("Conflicting inactive socket")


INERT_COMPONENTS = {
    "v2/update_broker.py": "update_broker.py",
    "v2/update_verify_web.py": "update_verify_web.py",
    "deploy/otkrytie-update-broker.service": "units/otkrytie-update-broker.service",
    "deploy/otkrytie-update-broker.socket": "units/otkrytie-update-broker.socket",
    "deploy/otkrytie-update-verify.service": "units/otkrytie-update-verify.service",
    "deploy/otkrytie-update-verify.socket": "units/otkrytie-update-verify.socket",
}


def read_inert_components(bundle):
    """Read a complete verified-bundle inventory before touching the target."""
    result = {}
    for source, target in INERT_COMPONENTS.items():
        path = bundle / source
        parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 1024 * 1024:
                raise ValueError("Invalid inactive component")
            data = stream.read(1024 * 1024 + 1)
            after = os.fstat(stream.fileno())
            if (len(data) != info.st_size or
                    (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) !=
                    (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
                raise ValueError("Inactive component changed while reading")
        result[target] = data
    return result


def stage_inert_components(bootstrap, inventory):
    """Copy curated files into a new release; never register systemd units."""
    if (set(inventory) != set(INERT_COMPONENTS.values()) or
            any(not isinstance(data, bytes) or not data for data in inventory.values())):
        raise ValueError("Incomplete inactive inventory")
    units = bootstrap / "units"
    if units.exists() or units.is_symlink():
        raise ValueError("Inactive unit directory already exists")
    for target in inventory:
        path = bootstrap / target
        if path.exists() or path.is_symlink():
            raise ValueError("Inactive component destination already exists")
    units.mkdir(mode=0o755)
    units.chmod(0o755)
    for target, data in inventory.items():
        path = bootstrap / target
        with path.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o644)
            stream.write(data)


def begin_linked_operation(store, backup, backup_root, previous, target, old_config, new_config):
    """Publish durable backup identity before a schema-1 marker can exist.

    Both updater locks must be held. Orphan backup directories are retained;
    after an ambiguous marker write its presence must be inspected, never
    deleted merely because the write raised.
    """
    store.require_idle()
    record = {"schema": 1, "operation": uuid.uuid4().hex,
              "previous": previous, "target": target, "phase": "prepared",
              "old_config_sha256": digest(old_config), "new_config_sha256": digest(new_config)}
    validate_operation(record)
    durable_replace(backup / "operation-id", (record["operation"] + "\n").encode("ascii"))
    sync_directory(backup_root)
    store.require_idle()
    store.write(record)
    return record["operation"]


def publish_staged_release(staging, target):
    """Atomically publish a same-filesystem release without replacing any path."""
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        renameat2 = libc.renameat2
    except AttributeError as exc:
        raise OSError(errno.ENOSYS, "renameat2 unavailable") from exc
    renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    renameat2.restype = ctypes.c_int
    if renameat2(-100, os.fsencode(staging), -100, os.fsencode(target), 1) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), str(target))
    sync_directory(target.parent)


def update(args):
    previous, store, current, active_bootstrap, target = preflight_target(args.version)
    backup_root = protected(args.backup_dir)
    if not backup_root.is_dir() or any(base == backup_root or base in backup_root.parents for base in (ROOT, ETC, DATA, HISTORY)):
        raise ValueError("Выберите отдельный каталог резервных копий")
    if (DATA / "storage.failed").exists() or (DATA / "storage.failed").is_symlink():
        raise ValueError("Разберите результаты предыдущего отката перед повторной попыткой")
    readiness = load_local("api-readiness")
    with tempfile.TemporaryDirectory(prefix=".otkrytie-update-", dir="/root") as temporary, ExitStack() as cleanup:
        bundle = staged_bundle(Path(temporary), args.version, args.bundle)
        if check_compatibility(bundle, active_bootstrap):
            require_signed_target_updater(bundle)
        # Earlier signed targets did not contain these components.
        inert_inventory = read_inert_components(bundle) if version_key(args.version) >= (0, 1, 4) else None
        if inert_inventory is not None:
            refuse_inert_service_conflicts()
        target_created = False
        try:
            root = Path(tempfile.mkdtemp(prefix=f"before-{previous}-", dir=backup_root))
            admin = prepare_admin_routes(bundle, root)
            # Confirm the current password and native root ACL while the old
            # app is still healthy. Keep the token in process memory only.
            session = (read_session(sys.stdin.buffer) if getattr(args, "session_stdin", False)
                       else session_from_login(args.initial_login, prompt=getattr(args, "prompt_login", False)))
            log_access = None
            if getattr(args, "log_access", False):
                log_access = prepare_log_access(admin, cleanup)
                # Revalidate the live role after local preflight, before any
                # operation marker is written or read capability issued.
                require_root(session)
            # Install and verify the effective systemd guard while the old app
            # is healthy and before a durable marker can block its next start.
            ensure_start_guard(bundle)
            operation = begin_linked_operation(store, root, backup_root, previous, args.version,
                                               admin["old"], admin["candidate"])
            record("started", previous, args.version, root, operation)
            # Publish the recoverable prepared marker before creating the
            # target. A hard interruption at any point while staging leaves
            # the previous release recoverable, even with a partial target.
            staging = target.parent / (".otkrytie-stage-" + operation)
            staging.mkdir(mode=0o755)
            staging.chmod(0o755)
            sync_directory(target.parent)
            run("cp", "-a", "--reflink=auto", str(current), str(staging / "app"))
            boot = staging / "bootstrap"
            boot.mkdir()
            boot.chmod(0o755)
            for name in BOOTSTRAP_FILES:
                src = bundle / "v2" / name
                if src.is_file():
                    shutil.copyfile(src, boot / name)
            if inert_inventory is not None:
                stage_inert_components(boot, inert_inventory)
            deps = boot / "dependencies"
            deps.mkdir()
            deps.chmod(0o755)
            shutil.copyfile(bundle / "v2/dependencies/SHA256SUMS", deps / "SHA256SUMS")
            publish_staged_release(staging, target)
            target_created = True
            boot = target / "bootstrap"
            if log_access is not None:
                issue_log_access(*log_access, cleanup, operation)
            admin_touched = False
            migration_started = False
            try:
                set_gateway(admin, admin["blocked_old"], 503)
                store.advance(operation, "prepared", "isolated")
                record_phase("isolated", previous, args.version, root, operation)
                run("systemctl", "stop", SERVICE)
                backup(root)
                seal_backup(root, store.read())
                store.advance(operation, "isolated", "backed_up")
                record_phase("backed_up", previous, args.version, root, operation)
                admin_touched = True
                quiesce_admin_routes(admin)
                store.advance(operation, "backed_up", "migrating")
                record_phase("migrating", previous, args.version, root, operation)
                # The new application itself can migrate data during startup,
                # even if school-model.py has not yet run.
                if inert_inventory is not None:
                    refuse_inert_service_conflicts()
                migration_started = True
                switch_active(target / "app")
                start_with_permit(issue_start_permit)
                ready(readiness)
                model = boot / "school-model.py"
                if model.exists():
                    run("python3", str(model), "--host", "127.0.0.1", "--port", "13000",
                        "--local-http", "--session-stdin", input=session.encode("ascii"))
                if version_key(args.version) >= PERIOD_ADMISSION_VERSION:
                    admission_file = bundle / "v2/period_migration_admission.py"
                    if (not model.is_file() or model.is_symlink()
                            or not admission_file.is_file() or admission_file.is_symlink()):
                        raise ValueError("Target release lacks required offline period admission components")
                    apply_period_admission(readiness, issue_start_permit)
                activate_admin_routes(admin, maintenance=True)
                wait_for_gateway(admin["host"], admin["port"], admin["certificate"], None,
                                 expected_status=503)
                ready(readiness)
                write_file(ETC / "VERSION", (args.version + "\n").encode(), mode=0o644)
                store.advance(operation, "migrating", "verified")
                record_phase("verified", previous, args.version, root, operation)
            except BaseException:
                # Only pre-commit failures enter here; close the public route
                # before touching data even if the first isolation failed.
                phase = store.read()["phase"]
                store.advance(operation, phase, "rolling_back")
                record_phase("rolling_back", previous, args.version, root, operation)
                try:
                    set_gateway(admin, admin["blocked_old"], 503)
                    run("systemctl", "stop", SERVICE)
                    # os.replace may have succeeded even if the subsequent
                    # fsync raised. Inspect the actual symlink, not a flag.
                    active = (ROOT / "current").resolve(strict=True)
                    if active == target / "app":
                        switch_active(current)
                    elif active != current:
                        raise ValueError("Unknown active release during rollback")
                    if admin_touched:
                        restore_admin_routes(admin, maintenance=True)
                    if migration_started:
                        restore(root)
                    write_file(ETC / "VERSION", (previous + "\n").encode(), mode=0o644)
                    start_with_permit(lambda: issue_rollback_start_permit(
                        root, migration_started=migration_started))
                    ready(readiness)
                except BaseException:
                    store.advance(operation, "rolling_back", "rollback_failed")
                    record("rollback_failed", previous, args.version, root, operation)
                    raise
                store.advance(operation, "rolling_back", "rolled_back")
                record("rolled_back", previous, args.version, root, operation)
                finish_gateway(admin, store, operation, previous, committed=False)
                raise
            # Commit outside the rollback handler. An ambiguous persistence or
            # reopening failure leaves the marker, not an unsafe auto-rollback.
            store.advance(operation, "verified", "committed")
            record_phase("committed", previous, args.version, root, operation)
            record("updated", previous, args.version, root, operation)
            finish_gateway(admin, store, operation, args.version, committed=True)
        except BaseException:
            # Keep evidence/candidate while any operation marker remains.
            if target_created and store.read() is None and (ROOT / "current").resolve() != target / "app":
                shutil.rmtree(target)
            raise


RECOVERY_OWNER = 0


def read_recovery_file(path, limit):
    """Bounded, protected evidence; no symlinks, devices or writable files."""
    protected(path)
    expected = path.lstat()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_uid != RECOVERY_OWNER or info.st_mode & 0o022 or
                (info.st_dev, info.st_ino) != (expected.st_dev, expected.st_ino)):
            raise ValueError("Invalid recovery evidence")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_uid, after.st_mode, after.st_nlink,
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("Recovery evidence changed during reading")
    if len(data) > limit:
        raise ValueError("Recovery evidence exceeds size limit")
    return data


def inspect_recovery(operation, backup):
    """Read-only evidence check under both updater locks. No recovery action.

    Presence of backup files does not prove integrity or restore readiness.
    Never infer safe replay after migration or rollback has begun.
    """
    store = OperationStore(protected(ETC))
    marker = store.read()
    if marker is None or marker["operation"] != operation:
        raise ValueError("Unknown recovery operation")
    backup = protected(backup)
    if not backup.is_dir() or any(base == backup or base in backup.parents for base in (ROOT, ETC, DATA, HISTORY)):
        raise ValueError("Expected separate operation backup directory")
    if read_recovery_file(backup / "operation-id", 64) != (operation + "\n").encode("ascii"):
        raise ValueError("Backup belongs to a different operation")
    configurations = {}
    for label, filename, key in (
            ("previous", "previous-gateway.conf", "old_config_sha256"),
            ("candidate", "gateway-candidate.conf", "new_config_sha256")):
        normal = read_recovery_file(backup / filename, 16384)
        if digest(normal) != marker[key]:
            raise ValueError("Saved gateway digest differs from operation")
        text = normal.decode("ascii")
        _, host, settings, cert = read_gateway(ETC, rendered=text)
        configurations[label + "_normal"] = normal
        configurations[label + "_blocked"] = render(host, settings, cert.parent, text).encode("ascii")
    actual = read_recovery_file(ETC / "gateway.conf", 16384)
    matches = [name for name, value in configurations.items() if value == actual]
    installed = read_recovery_file(ETC / "VERSION", 64).decode("ascii").strip()
    current = ROOT / "current"
    active = current.resolve(strict=True)
    active_version = None
    for version in (marker["previous"], marker["target"]):
        if current.is_symlink() and active == ROOT / "releases" / version / "app" and active.is_dir():
            active_version = version
    files = {}
    for name in ("database.dump", "storage.tar"):
        try:
            path = protected(backup / name)
            info = path.lstat()
            files[name] = "present_unverified" if (
                stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and not info.st_mode & 0o077 and info.st_size > 0) else "invalid"
        except FileNotFoundError:
            files[name] = "absent"
        except (OSError, ValueError):
            files[name] = "invalid"
    try:
        verify_backup(backup, marker)
        integrity = "verified"
    except FileNotFoundError:
        manifest = backup / BACKUP_MANIFEST
        integrity = "invalid" if manifest.exists() or manifest.is_symlink() else "absent"
    except (OSError, ValueError, TypeError, RecursionError):
        integrity = "invalid"
    try:
        progress = restore_state(backup, marker)
        restore_progress = {"availability": "available", "phase": progress["phase"]} if progress else {"availability": "absent", "phase": None}
    except (OSError, ValueError, TypeError, RecursionError):
        restore_progress = {"availability": "invalid", "phase": None}
    resources = (inspect_restore_resources(backup, marker) if restore_progress["availability"] == "available"
                 else {"availability": "unavailable", "database": "unknown", "storage": "unknown",
                       "automatic_replay_allowed": False})
    phase = marker["phase"]
    previous = marker["previous"]
    expected = marker["target"] if phase == "committed" else previous
    known_gateway = bool(matches)
    assessment = "manual_review_required"
    if phase in ("committed", "rolled_back"):
        prefix = "candidate_" if phase == "committed" else "previous_"
        if installed == active_version == expected and any(name.startswith(prefix) for name in matches):
            assessment = "terminal_recovery_candidate"
    elif phase in ("prepared", "isolated", "backed_up"):
        if installed == active_version == previous and any(name.startswith("previous_") for name in matches):
            assessment = "pre_migration_review_candidate"
    return {"schema": 1, "operation": operation, "phase": phase,
            "previous": previous, "target": marker["target"],
            "installed": installed if installed in (previous, marker["target"]) else None,
            "active": active_version, "gateway_matches": matches,
            "gateway_known": known_gateway, "backup_files": files,
            "assessment": assessment, "backup_integrity": integrity, "restore_progress": restore_progress, "restore_resources": resources,
            "restore_reconciliation": plan_restore_reconciliation(
                marker, integrity=integrity, progress=restore_progress, resources=resources,
                installed=installed, active=active_version, gateway_matches=matches),
            "restore_verified": False,
            "automatic_replay_allowed": False}



def verify_previous_admin_inventory(backup, settings):
    flags = legacy_admin_flags(settings)
    evidence = json.loads(read_recovery_file(backup / "previous-admin-units.json", 4096),
                          object_pairs_hook=unique_object)
    names = {name for group, enabled in zip(ADMIN_UNITS, flags) if enabled for name in group}
    if not isinstance(evidence, dict) or set(evidence) != names:
        raise ValueError("Previous administrative unit inventory mismatch")
    for group, enabled in zip(ADMIN_UNITS, flags):
        for name in group:
            path = UNITS / name
            if enabled:
                if digest(read_recovery_file(path, 65536)) != evidence[name]:
                    raise ValueError("Previous administrative unit changed")
            elif path.exists() or path.is_symlink():
                raise ValueError("Unexpected administrative unit before restore reconciliation")
        if enabled:
            run("systemctl", "is-enabled", "--quiet", group[1])
    return flags


def require_stopped_unit(unit, *, allow_absent=False):
    """Do not interpret a failed or transitional systemctl query as stopped."""
    result = run("systemctl", "show", "--property=LoadState,ActiveState",
                 unit, capture_output=True, text=True, check=False)
    fields = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in ("LoadState", "ActiveState") or key in fields:
            raise ValueError("Invalid systemd state evidence")
        fields[key] = value
    if (allow_absent and result.returncode in (0, 1, 4)
            and fields == {"LoadState": "not-found", "ActiveState": "inactive"}):
        return
    if (allow_absent or result.returncode != 0 or fields.get("LoadState") != "loaded"
            or fields.get("ActiveState") not in ("inactive", "failed")):
        raise ValueError("Unit is not confirmed stopped: " + unit)


def require_no_start_permit():
    guard = load_local("start_guard")
    path = guard.RUN / guard.PERMIT
    if path.exists() or path.is_symlink():
        raise ValueError("Outstanding startup permit requires manual review")


def prepare_restore_reconciliation(operation, backup, *, required_action=None):
    """Revalidate every prerequisite before one explicit restore step."""
    report = inspect_recovery(operation, backup)
    if report["restore_reconciliation"]["assessment"] != "explicit_reconciliation_candidate":
        raise ValueError("Restore evidence requires manual review")
    if required_action is not None and report["restore_reconciliation"]["next_step"] != required_action:
        raise ValueError("Restore reconciliation is not complete")
    store = OperationStore(protected(ETC))
    marker = store.read()
    if marker is None or marker["operation"] != operation or marker["phase"] not in ("rolling_back", "rollback_failed"):
        raise ValueError("Restore operation is not recoverable")
    backup = protected(backup)
    verify_backup(backup, marker)
    current = ROOT / "current"
    previous = ROOT / "releases" / marker["previous"] / "app"
    protected(previous)
    if (not current.is_symlink() or current.resolve(strict=True) != previous
            or not previous.is_dir()):
        raise ValueError("Previous release is not active")
    installed = read_recovery_file(ETC / "VERSION", 64).decode("ascii").strip()
    if installed not in (marker["previous"], marker["target"]):
        raise ValueError("Installed version differs from the operation")
    normal = read_recovery_file(backup / "previous-gateway.conf", 16384)
    _, host, settings, cert = read_gateway(ETC, rendered=normal.decode("ascii"))
    blocked = render(host, settings, cert.parent, normal.decode("ascii")).encode("ascii")
    if read_recovery_file(ETC / "gateway.conf", 16384) != blocked:
        raise ValueError("Previous gateway is not in its exact blocked configuration")
    certificate = leaf_der(read_recovery_file(cert, 256 * 1024))
    verify_installed_start_guard()
    require_no_start_permit()
    require_stopped_unit(SERVICE)
    if run("systemctl", "is-active", "--quiet", GATEWAY, check=False).returncode != 0:
        raise ValueError("Blocked gateway must be active during restore reconciliation")
    wait_for_gateway(host, settings[0], certificate, None, expected_status=503)
    flags = verify_previous_admin_inventory(backup, settings)
    # Previous administrative units may have been restarted by systemd after
    # a reboot. Keep the public gateway blocked, then stop the verified old
    # socket/service pairs before touching PostgreSQL or storage.
    for group, enabled in zip(ADMIN_UNITS, flags):
        if enabled:
            stop_admin_group(group)
    require_stopped_unit(SERVICE)
    for group, enabled in zip(ADMIN_UNITS, flags):
        for name in group:
            require_stopped_unit(name, allow_absent=not enabled)
    require_no_start_permit()
    progress = restore_state(backup, marker)
    if progress is None:
        raise ValueError("Restore progress is missing; manual review required")
    resources = inspect_restore_resources(backup, marker)
    if resources["availability"] != "available":
        raise ValueError("Restore resource identities are unavailable")
    action = report["restore_reconciliation"]["next_step"]
    if RESTORE_RECONCILIATION.get((progress["phase"], resources["database"], resources["storage"])) != action:
        raise ValueError("Restore evidence changed during reconciliation preflight")
    return marker, backup, progress, resources, action


def require_restore_resources(backup, marker, database, storage):
    observed = inspect_restore_resources(backup, marker)
    if (observed["availability"] != "available"
            or observed["database"] != database or observed["storage"] != storage):
        raise ValueError("Restore resource identities changed before operation")
    return observed


def apply_restore_reconciliation_step(backup, marker, progress, resources, action):
    """Perform exactly one verified restore step; never start the app."""
    phase = progress["phase"]
    database, storage = resources["database"], resources["storage"]
    transitions = {
        "record_database_switch_intent": ("storage_staged", "database_switch_pending", "switch_database"),
        "acknowledge_database_switch": ("database_switch_pending", "database_switched", "record_storage_move_intent"),
        "record_storage_move_intent": ("database_switched", "storage_move_pending", "move_old_storage"),
        "acknowledge_storage_move": ("storage_move_pending", "storage_moved", "record_storage_install_intent"),
        "record_storage_install_intent": ("storage_moved", "storage_install_pending", "install_restored_storage"),
        "acknowledge_storage_install": ("storage_install_pending", "storage_installed", "finalize_staging"),
    }
    if action in transitions:
        expected, next_phase, next_step = transitions[action]
        if phase != expected:
            raise ValueError("Restore journal changed before reconciliation")
        expected_resources = {
            "record_database_switch_intent": ("before_switch", "before_move"),
            "acknowledge_database_switch": ("after_switch", "before_move"),
            "record_storage_move_intent": ("after_switch", "before_move"),
            "acknowledge_storage_move": ("after_switch", "between_moves"),
            "record_storage_install_intent": ("after_switch", "between_moves"),
            "acknowledge_storage_install": ("after_switch", "after_install"),
        }[action]
        if (database, storage) != expected_resources:
            raise ValueError("Restore resources changed before journal reconciliation")
        # A prior rename may have succeeded just before an fsync failure.
        # Reflush both affected directories before acknowledging its result.
        if action == "acknowledge_storage_move":
            sync_directory(DATA)
        elif action == "acknowledge_storage_install":
            staging = protected(DATA.parent / (".otkrytie-restore-" + marker["operation"]))
            sync_directory(DATA)
            sync_directory(staging)
        advance_restore(backup, marker, expected, next_phase)
        return {"action": action, "restore_phase": next_phase, "next_step": next_step, "data_mutated": False}

    if action == "switch_database":
        if (phase, database, storage) != ("database_switch_pending", "before_switch", "before_move"):
            raise ValueError("Database switch evidence changed")
        require_restore_resources(backup, marker, "before_switch", "before_move")
        sessions = postgres("psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", "postgres", "-c",
                            "SELECT count(*) FROM pg_stat_activity WHERE datname IN "
                            "('otkrytie','otkrytie_restore') AND pid <> pg_backend_pid()",
                            capture_output=True, text=True).stdout.strip()
        if sessions != "0":
            raise ValueError("Database switch refused while application database sessions remain")
        postgres("psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", "postgres", "-c",
                 "BEGIN; ALTER DATABASE otkrytie RENAME TO otkrytie_failed; "
                 "ALTER DATABASE otkrytie_restore RENAME TO otkrytie; COMMIT;")
        observed = inspect_restore_resources(backup, marker)
        if (observed["availability"] != "available" or observed["database"] != "after_switch"
                or observed["storage"] != "before_move"):
            raise ValueError("Database switch result does not match the captured identity")
        return {"action": action, "restore_phase": phase,
                "observed_database": observed["database"], "data_mutated": True,
                "next_step": "acknowledge_database_switch"}

    if action == "move_old_storage":
        if (phase, database, storage) != ("storage_move_pending", "after_switch", "before_move"):
            raise ValueError("Old storage move evidence changed")
        require_restore_resources(backup, marker, "after_switch", "before_move")
        live, failed = DATA / "storage", DATA / "storage.failed"
        if live.is_symlink() or not live.is_dir() or live.is_mount() or failed.exists() or failed.is_symlink():
            raise ValueError("Live storage layout changed before move")
        live.rename(failed)
        sync_directory(DATA)
        observed = inspect_restore_resources(backup, marker)
        if (observed["availability"] != "available" or observed["database"] != "after_switch"
                or observed["storage"] != "between_moves"):
            raise ValueError("Old storage move result does not match the captured identity")
        return {"action": action, "restore_phase": phase,
                "observed_storage": observed["storage"], "data_mutated": True,
                "next_step": "acknowledge_storage_move"}

    if action == "install_restored_storage":
        if (phase, database, storage) != ("storage_install_pending", "after_switch", "between_moves"):
            raise ValueError("Restored storage installation evidence changed")
        require_restore_resources(backup, marker, "after_switch", "between_moves")
        staging = DATA.parent / (".otkrytie-restore-" + marker["operation"])
        source, live = staging / "storage", DATA / "storage"
        if (staging.is_symlink() or not staging.is_dir() or source.is_symlink()
                or not source.is_dir() or source.is_mount() or live.exists() or live.is_symlink()):
            raise ValueError("Restored storage staging layout changed")
        source.rename(live)
        sync_directory(DATA)
        sync_directory(staging)
        observed = inspect_restore_resources(backup, marker)
        if (observed["availability"] != "available" or observed["database"] != "after_switch"
                or observed["storage"] != "after_install"):
            raise ValueError("Restored storage result does not match the captured identity")
        return {"action": action, "restore_phase": phase,
                "observed_storage": observed["storage"], "data_mutated": True,
                "next_step": "acknowledge_storage_install"}

    if action == "finalize_staging":
        if (phase, database, storage) != ("storage_installed", "after_switch", "after_install"):
            raise ValueError("Restore staging finalization evidence changed")
        require_restore_resources(backup, marker, "after_switch", "after_install")
        staging = DATA.parent / (".otkrytie-restore-" + marker["operation"])
        if staging.exists() or staging.is_symlink():
            protected(staging)
            info = staging.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != BACKUP_OWNER
                    or info.st_mode & 0o077 or staging.is_mount() or any(staging.iterdir())):
                raise ValueError("Restore staging is not an empty protected directory")
            staging.rmdir()
        # Also flush an already absent directory: previous rmdir may have
        # succeeded before its parent fsync failed.
        sync_directory(DATA.parent)
        advance_restore(backup, marker, "storage_installed", "complete")
        return {"action": action, "restore_phase": "complete", "next_step": "verify_rollback_start_readiness", "data_mutated": False}

    if action == "verify_rollback_start_readiness":
        check_rollback_start_readiness(backup, marker, migration_started=True)
        return {"action": action, "restore_phase": "complete",
                "restore_complete": True, "application_started": False,
                "requires_explicit_rollback_completion": True, "data_mutated": False,
                "next_step": "complete_rollback"}

    raise ValueError("Unsupported restore reconciliation action")


def reconcile_restore(operation, backup):
    """Explicit one-step restore reconciliation. No application start or gateway reopen."""
    marker, backup, progress, resources, action = prepare_restore_reconciliation(operation, backup)
    result = apply_restore_reconciliation_step(backup, marker, progress, resources, action)
    result.update({"operation": operation,
                   "next_invocation_required": result.get("next_step") != "complete_rollback"})
    return result


def complete_reconciled_rollback(operation, backup):
    """Start the old release only after explicit, fully reconciled restore.

    Caller holds both locks. No database or storage mutation is performed.
    Failed rollback markers can be re-entered only here, after the exact
    completed restore and stopped services have been revalidated; the
    stable guard's transition graph and immutable files remain unchanged.
    """
    marker, backup, _, _, action = prepare_restore_reconciliation(
        operation, backup, required_action="verify_rollback_start_readiness")
    if action != "verify_rollback_start_readiness":
        raise ValueError("Restore reconciliation is not complete")
    check_rollback_start_readiness(backup, marker, migration_started=True)
    store = OperationStore(protected(ETC))
    if store.read() != marker:
        raise ValueError("Rollback marker changed during completion preflight")
    previous, target = marker["previous"], marker["target"]
    normal = read_recovery_file(backup / "previous-gateway.conf", 16384)
    if digest(normal) != marker["old_config_sha256"]:
        raise ValueError("Previous gateway digest differs from operation")
    _, host, settings, cert = read_gateway(ETC, rendered=normal.decode("ascii"))
    blocked = render(host, settings, cert.parent, normal.decode("ascii")).encode("ascii")
    if read_recovery_file(ETC / "gateway.conf", 16384) != blocked:
        raise ValueError("Previous gateway is not blocked")
    flags = verify_previous_admin_inventory(backup, settings)
    plan = {"host": host, "port": settings[0],
            "certificate": leaf_der(read_recovery_file(cert, 256 * 1024)),
            "old": normal, "blocked_old": blocked}
    require_no_start_permit()
    # No generic retry transition or force-clear exists. Re-enter only the
    # exact failed rollback whose restore completion was proved above.
    if marker["phase"] == "rollback_failed":
        store.write(dict(marker, phase="rolling_back"))
        record_phase("rollback_reentered", previous, target, backup, operation)
    try:
        write_file(ETC / "VERSION", (previous + "\n").encode("ascii"), mode=0o644)
        start_with_permit(lambda: issue_rollback_start_permit(backup, migration_started=True))
        ready(load_local("api-readiness"))
        for group, enabled in zip(ADMIN_UNITS, flags):
            if enabled:
                run("systemctl", "start", group[1])
        probe_admin_routes(plan, flags)
        wait_for_gateway(host, settings[0], plan["certificate"], None, expected_status=503)
        ready(load_local("api-readiness"))
    except BaseException:
        # Keep gateway closed. Stop the app and verified admin routes on
        # failure; even failed cleanup must retain the rollback marker.
        try:
            run("systemctl", "stop", SERVICE)
            for group, enabled in zip(ADMIN_UNITS, flags):
                if enabled:
                    stop_admin_group(group)
        finally:
            store.advance(operation, "rolling_back", "rollback_failed")
            record_phase("rollback_failed", previous, target, backup, operation)
        raise
    # A failure persisting terminal state is ambiguous. Never re-enter
    # restoration or roll back data again after this boundary.
    store.advance(operation, "rolling_back", "rolled_back")
    record("rolled_back", previous, target, backup, operation)
    finish_gateway(plan, store, operation, previous, committed=False)
    print("Reconciled rollback completed; previous release verified and reopened", flush=True)


def recover_before_migration(operation, backup):
    """Explicitly restore availability of the OLD app, never restore data.

    Only phases durably recorded before candidate startup qualify. A crash
    during this recovery leaves rolling_back for manual review; never replay
    an ambiguous rollback. Both locks are held by the CLI.
    """
    report = inspect_recovery(operation, backup)
    if report["assessment"] != "pre_migration_review_candidate":
        raise ValueError("Operation is not a pre-migration recovery candidate")
    store = OperationStore(protected(ETC))
    marker = store.read()
    phase = marker["phase"]
    previous = marker["previous"]
    normal = read_recovery_file(backup / "previous-gateway.conf", 16384)
    _, host, settings, cert = read_gateway(ETC, rendered=normal.decode("ascii"))
    blocked = render(host, settings, cert.parent, normal.decode("ascii")).encode("ascii")
    flags = legacy_admin_flags(settings)
    # Evidence is produced before the marker by signed updater preflight.
    # No adoption, deletion or rewriting of units during recovery.
    evidence = json.loads(read_recovery_file(backup / "previous-admin-units.json", 4096),
                          object_pairs_hook=unique_object)
    names = {name for group, enabled in zip(ADMIN_UNITS, flags) if enabled for name in group}
    if not isinstance(evidence, dict) or set(evidence) != names:
        raise ValueError("Previous administrative unit inventory mismatch")
    for group, enabled in zip(ADMIN_UNITS, flags):
        for name in group:
            path = UNITS / name
            if enabled:
                if digest(read_recovery_file(path, 65536)) != evidence[name]:
                    raise ValueError("Previous administrative unit changed")
            elif path.exists() or path.is_symlink():
                raise ValueError("Unexpected administrative unit before migration")
        if enabled:
            run("systemctl", "is-enabled", "--quiet", group[1])
    plan = {"host": host, "port": settings[0],
            "certificate": leaf_der(read_recovery_file(cert, 256 * 1024)),
            "old": normal, "blocked_old": blocked}
    # Never start a service until the old config, old version and all
    # previously installed units have been matched. No restore, rename,
    # candidate removal or VERSION/current change anywhere in this path.
    # Refuse to enter recovery if a configured guard was changed.
    verify_installed_start_guard()
    set_gateway(plan, blocked, 503)
    store.advance(operation, phase, "rolling_back")
    record_phase("rolling_back", previous, marker["target"], backup, operation)
    try:
        for group, enabled in zip(ADMIN_UNITS, flags):
            if enabled:
                run("systemctl", "start", group[1])
        # The old app may still be running. Do not issue a permit for an
        # already active service: stop it explicitly under the closed gateway.
        run("systemctl", "stop", SERVICE)
        start_with_permit(lambda: issue_rollback_start_permit(backup, migration_started=False))
        ready(load_local("api-readiness"))
        probe_admin_routes(plan, flags)
    except BaseException:
        store.advance(operation, "rolling_back", "rollback_failed")
        record_phase("rollback_failed", previous, marker["target"], backup, operation)
        raise
    store.advance(operation, "rolling_back", "rolled_back")
    record("rolled_back", previous, marker["target"], backup, operation)
    finish_gateway(plan, store, operation, previous, committed=False)
    print("Pre-migration recovery complete; database and storage not restored. Candidate retained for review.", flush=True)


def recover_terminal(operation, backup):
    """Explicitly reopen a verified terminal release, without touching data.

    Interrupted migration/rollback cannot be replayed by this command.
    Caller holds both updater locks. Backup is the actual operation directory.
    """
    store = OperationStore(protected(ETC))
    marker = store.read()
    if marker is None or marker["operation"] != operation:
        raise ValueError("Unknown recovery operation")
    if marker["phase"] not in ("committed", "rolled_back"):
        raise ValueError("Nonterminal operation requires manual recovery")
    committed = marker["phase"] == "committed"
    version = marker["target" if committed else "previous"]
    backup = protected(backup)
    if not backup.is_dir() or any(base == backup or base in backup.parents for base in (ROOT, ETC, DATA, HISTORY)):
        raise ValueError("Expected separate operation backup directory")
    if read_recovery_file(backup / "operation-id", 64) != (operation + "\n").encode("ascii"):
        raise ValueError("Backup belongs to a different operation")
    name = "gateway-candidate.conf" if committed else "previous-gateway.conf"
    key = "new_config_sha256" if committed else "old_config_sha256"
    normal = read_recovery_file(backup / name, 16384)
    if digest(normal) != marker[key]:
        raise ValueError("Saved gateway digest differs from operation")
    text = normal.decode("ascii")
    _, host, settings, cert = read_gateway(ETC, rendered=text)
    flags = legacy_admin_flags(settings)
    blocked = render(host, settings, cert.parent, text).encode("ascii")
    if read_recovery_file(ETC / "gateway.conf", 16384) not in (normal, blocked):
        raise ValueError("Current gateway differs from terminal operation")
    installed = protected(ETC / "VERSION").read_text().strip()
    active = (ROOT / "current").resolve(strict=True)
    if installed != version or active != ROOT / "releases" / version / "app" or not active.is_dir():
        raise ValueError("Installed or active release differs from terminal operation")
    plan = {"host": host, "port": settings[0],
            "certificate": leaf_der(read_recovery_file(cert, 256 * 1024)),
            "old": normal, "candidate": normal,
            "blocked_old": blocked, "blocked_new": blocked}
    # A terminal marker can survive a reboot. Start only the already
    # verified release, behind the closed gateway, without restoring data.
    if run("systemctl", "is-active", "--quiet", SERVICE, check=False).returncode != 0:
        verify_installed_start_guard()
        set_gateway(plan, blocked, 503)
        start_with_permit(issue_start_permit)
    ready(load_local("api-readiness"))
    # A dead gateway must not prevent recovery. Establish the known closed
    # configuration before probing admin routes, then reopen normally.
    if run("systemctl", "is-active", "--quiet", GATEWAY, check=False).returncode != 0:
        set_gateway(plan, blocked, 503)
    probe_admin_routes(plan, flags)
    finish_gateway(plan, store, operation, version, committed=committed)
    print("Terminal update recovered; application data unchanged", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", nargs="?")
    recovery = parser.add_mutually_exclusive_group()
    recovery.add_argument("--recover-terminal", metavar="OPERATION_ID")
    recovery.add_argument("--inspect-recovery", metavar="OPERATION_ID", help="Read-only recovery evidence check")
    recovery.add_argument("--recover-before-migration", metavar="OPERATION_ID", help="Explicit recovery of old release before migration only")
    recovery.add_argument("--reconcile-restore", metavar="OPERATION_ID", help="Perform exactly one evidence-checked restore reconciliation step")
    recovery.add_argument("--complete-rollback", metavar="OPERATION_ID", help="Start the previous release after completed restore reconciliation")
    recovery.add_argument("--inspect-staging", action="store_true", help="Read-only unverified staging inventory")
    parser.add_argument("--backup-dir", type=Path)
    parser.add_argument("--bundle", type=Path, help="Local signed ZIP, instead of GitHub Releases")
    parser.add_argument("--log-access", action="store_true", help="Show a temporary read-only log key in the controlling terminal")
    login = parser.add_mutually_exclusive_group()
    login.add_argument("--initial-login", type=Path)
    login.add_argument("--prompt-login", action="store_true", help="Read current administrator credentials without echo")
    login.add_argument("--session-stdin", action="store_true", help="Read a live root session from stdin (panel update)")
    args = parser.parse_args()
    recovery_mode = args.recover_terminal or args.inspect_recovery or args.recover_before_migration or args.reconcile_restore or args.complete_rollback or args.inspect_staging
    if bool(args.version) == bool(recovery_mode) or (recovery_mode and (args.bundle or args.initial_login or args.prompt_login or args.log_access or args.session_stdin)):
        parser.error("Choose a version to update or exactly one recovery command")
    if (args.inspect_staging and args.backup_dir is not None) or (not args.inspect_staging and args.backup_dir is None):
        parser.error("--backup-dir is required except for --inspect-staging")
    if os.geteuid() != 0:
        parser.exit(2, "Обновление требует root\n")
    # An interactive signed launcher also inherits the controlling terminal.
    # Noninteractive callers retain the explicitly protected login-file path.
    if args.version and args.initial_login is None and not args.session_stdin:
        args.prompt_login = args.prompt_login or sys.stdin.isatty()
    args.initial_login = args.initial_login or ETC / "initial-login.txt"
    os.umask(0o077)
    try:
        with install_lock(), gateway_lock():
            if args.inspect_staging:
                print(json.dumps(inspect_staging(), ensure_ascii=True, indent=2))
            elif args.inspect_recovery:
                print(json.dumps(inspect_recovery(args.inspect_recovery, args.backup_dir),
                                 ensure_ascii=False, indent=2))
            elif args.recover_before_migration:
                recover_before_migration(args.recover_before_migration, args.backup_dir)
            elif args.reconcile_restore:
                print(json.dumps(reconcile_restore(args.reconcile_restore, args.backup_dir),
                                 ensure_ascii=False, indent=2))
            elif args.complete_rollback:
                complete_reconciled_rollback(args.complete_rollback, args.backup_dir)
            elif args.recover_terminal:
                recover_terminal(args.recover_terminal, args.backup_dir)
            else:
                update(args)
    except (ValueError, OSError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        sys.exit(f"Обновление завершилось ошибкой: {exc}")


if __name__ == "__main__":
    main()
