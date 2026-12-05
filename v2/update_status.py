"""Read-only host update status, independent of the NocoBase application.

No package installation, writes, network requests or arbitrary commands.
Only the authenticated HTTPS adapter may expose the snapshot.
"""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from update_operation import validate as validate_operation, unique_object

ETC = Path("/etc/otkrytie")
ROOT = Path("/opt/otkrytie")
DATA = Path("/var/lib/otkrytie")
HISTORY = Path("/var/lib/otkrytie-updates")
VERIFICATION = Path("/var/cache/otkrytie-update-preflight/verification-state.json")
VERIFICATION_STATES = frozenset({"running", "interrupted", "timeout", "denied", "busy", "invalid_request",
                                 "verification_refused", "insufficient_staging_space", "verified_compatible"})
OWNER = 0
HISTORY_BYTES = 65536
HISTORY_LIMIT = 30
STAGING_SCAN_LIMIT = 10000
SERVICES = ("otkrytie.service", "otkrytie-gateway.service", "postgresql.service")
SERVICE_STATES = {"active", "inactive", "failed", "activating", "deactivating",
                  "reloading", "maintenance", "refreshing"}
EVENTS = {"started", "updated", "rolled_back", "rollback_failed"}
VERSION = re.compile(r"0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?\+00:00")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": "/root"}


def version_key(value):
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        raise ValueError("Invalid release version")
    return tuple(map(int, value.split(".")))


def read_protected(path, limit, tail=False, *, private=False):
    """Read a fixed root-owned regular file, never follow symlinks.

    Parent traversal uses directory fds to avoid check/open races. A writable
    parent or non-root owner fails closed. The caller supplies only fixed paths.
    """
    if not path.is_absolute() or ".." in path.parts or limit <= 0:
        raise ValueError("Invalid protected path")
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path.parts[1:-1]:
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                          os.O_CLOEXEC, dir_fd=directory)
            os.close(directory)
            directory = new
            info = os.fstat(directory)
            if info.st_uid != OWNER or info.st_mode & 0o022:
                raise ValueError("Unprotected directory")
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     os.O_CLOEXEC, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER or
                    info.st_mode & (0o077 if private else 0o022) or (private and info.st_nlink != 1)):
                raise ValueError("Unprotected file")
            if tail:
                start = max(0, info.st_size - limit)
                stream.seek(start)
                data = stream.read(limit)
                # Only return complete newline-terminated records. The first
                # record of a truncated tail may be incomplete; discard it.
                if start:
                    data = data.partition(b"\n")[2]
                if data and not data.endswith(b"\n"):
                    data = data.rpartition(b"\n")[0] + b"\n" if b"\n" in data else b""
                return data
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise ValueError("Protected file exceeds limit")
            return data
    finally:
        os.close(directory)


def validate_verification_state(data):
    if (not isinstance(data, dict) or set(data) != {"schema", "job", "target", "state", "started_at", "finished_at"}
            or type(data["schema"]) is not int or data["schema"] != 1
            or not isinstance(data["job"], str) or not re.fullmatch(r"[a-f0-9]{32}", data["job"])
            or not isinstance(data["state"], str) or data["state"] not in VERIFICATION_STATES):
        raise ValueError("Invalid verification state")
    if version_key(data["target"]) < (0, 1, 0):
        raise ValueError("Invalid preview target")
    for name in ("started_at", "finished_at"):
        value = data[name]
        if name == "finished_at" and data["state"] == "running":
            if value is not None:
                raise ValueError("Invalid running state")
            continue
        if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00", value):
            raise ValueError("Invalid verification timestamp")
        datetime.fromisoformat(value)
    return data



def read_state_projection(path, validator, keys):
    """Only fixed schemas/paths; never disclose raw state, hashes or paths."""
    try:
        raw = read_protected(path, 4096, private=True)
        record = validator(json.loads(raw, object_pairs_hook=unique_object))
    except FileNotFoundError:
        return {"availability": "absent", "record": None}
    except (ValueError, OSError, TypeError, RecursionError):
        return {"availability": "unavailable", "record": None}
    return {"availability": "available", "record": {key: record[key] for key in keys}}


def operation_status():
    return read_state_projection(ETC / "update-operation.json", validate_operation,
                                 ("previous", "target", "phase"))


def verification_status():
    return read_state_projection(VERIFICATION, validate_verification_state,
                                 ("target", "state", "started_at", "finished_at"))


def installed_version():
    value = read_protected(ETC / "VERSION", 64).decode("ascii").strip()
    version_key(value)
    return value


def clean_history(data):
    """Never return paths, arbitrary message fields or raw journal contents."""
    result = []
    for line in data.splitlines():
        try:
            record = json.loads(line)
            if not isinstance(record, dict) or record.get("event") not in EVENTS:
                continue
            stamp = record["time"]
            if not isinstance(stamp, str) or not STAMP.fullmatch(stamp):
                continue
            datetime.fromisoformat(stamp)
            previous, target = record["previous"], record["target"]
            if version_key(target) <= version_key(previous):
                continue
            result.append({"time": stamp, "event": record["event"],
                           "previous": previous, "target": target})
        except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
            continue
    return result[-HISTORY_LIMIT:][::-1]


def history_status():
    try:
        data = read_protected(HISTORY / "history.jsonl", HISTORY_BYTES, tail=True)
    except FileNotFoundError:
        return {"state": "absent", "entries": []}
    except (ValueError, OSError):
        return {"state": "unavailable", "entries": []}
    return {"state": "available", "entries": clean_history(data)}


def service_status(unit):
    if unit not in SERVICES:
        raise ValueError("Unknown service")
    try:
        response = subprocess.run(
            ["/usr/bin/systemctl", "is-active", unit], capture_output=True,
            text=True, timeout=3, check=False, env=ENV)
        state = response.stdout.strip()
        return state if state in SERVICE_STATES else "unknown"
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return "unknown"


def disk_status(path):
    try:
        info = os.statvfs(path)
        return {"total_bytes": info.f_blocks * info.f_frsize,
                "available_bytes": info.f_bavail * info.f_frsize}
    except OSError:
        return None


def staging_status():
    """Report only whether unverified staging-like names exist, not their names.

    Open each fixed path component without following symlinks; never inspect
    the entries themselves. Bound the scan so status requests remain short.
    """
    path = ROOT / "releases"
    if not path.is_absolute() or ".." in path.parts:
        return {"state": "unavailable"}
    fd = None
    try:
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        for component in path.parts[1:]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid != OWNER or info.st_mode & 0o022:
                raise ValueError("Unprotected release directory")
        with os.scandir(fd) as entries:
            for index, entry in enumerate(entries):
                if index >= STAGING_SCAN_LIMIT:
                    return {"state": "unavailable"}
                if entry.name.startswith(".otkrytie-stage-"):
                    return {"state": "present"}
        return {"state": "none"}
    except (OSError, ValueError):
        return {"state": "unavailable"}
    finally:
        if fd is not None:
            os.close(fd)


def snapshot():
    """A whitelisted public schema; only an authorized handler may expose it."""
    try:
        installed = installed_version()
    except (ValueError, OSError, UnicodeError):
        installed = None
    consistent = False
    if installed is not None:
        try:
            active = (ROOT / "current").resolve(strict=True)
            consistent = active == ROOT / "releases" / installed / "app" and active.is_dir()
        except (ValueError, OSError, RuntimeError):
            pass
    return {
        "schema": 1,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "installed_version": installed,
        "runtime_consistent": consistent,
        "channel": "preview",
        "stable_enabled": False,
        "apply_enabled": False,
        "services": {unit: service_status(unit) for unit in SERVICES},
        "disk": {"application": disk_status(ROOT), "data": disk_status(DATA)},
        "history": history_status(),
        "operation": operation_status(),
        "verification": verification_status(),
        "staging": staging_status(),
    }
