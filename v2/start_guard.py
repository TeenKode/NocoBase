"""One-shot start admission during an unfinished update.

Privileged systemd ExecCondition; no network access. A boot without the
volatile permit cannot start the app while a durable operation marker exists.
"""
import json
import os
from pathlib import Path
import stat
import time

from maintenance_gateway import durable_replace
from update_operation import OperationStore, unique_object

ETC = Path("/etc/otkrytie")
ROOT = Path("/opt/otkrytie")
RUN = Path("/run")
PERMIT = "otkrytie-start-permit.json"
OWNER = 0
PERMIT_LIFETIME = 30


def protected_directory(path):
    if path.resolve(strict=True) != path:
        raise ValueError("Noncanonical directory")
    for part in (path, *path.parents):
        info = part.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != OWNER or info.st_mode & 0o022:
            raise ValueError("Unprotected directory")


def marker_and_active():
    protected_directory(ETC)
    marker = OperationStore(ETC).read()
    if marker is None:
        return None, None
    if marker["phase"] not in ("migrating", "rolling_back", "committed", "rolled_back"):
        raise ValueError("Operation phase does not admit application startup")
    expected = marker["target"] if marker["phase"] in ("migrating", "committed") else marker["previous"]
    protected_directory(ROOT)
    current = ROOT / "current"
    active = ROOT / "releases" / expected / "app"
    if not current.is_symlink() or current.resolve(strict=True) != active:
        raise ValueError("Unexpected active release")
    protected_directory(active)
    return marker, expected


def read_permit():
    protected_directory(RUN)
    fd = os.open(RUN / PERMIT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER
                or info.st_nlink != 1 or info.st_mode & 0o077 or not 0 < info.st_size <= 2048):
            raise ValueError("Unprotected permit")
        data = stream.read(2049)
    if len(data) > 2048:
        raise ValueError("Oversized permit")
    return json.loads(data, object_pairs_hook=unique_object)


def expected_permit(marker, version):
    return {"schema": 1, "operation": marker["operation"], "phase": marker["phase"],
            "version": version}


def issue(*, rollback_check=None):
    """Trusted updater only, under both locks, immediately before start.

    Rollback admission additionally needs an operation-bound verifier from
    the updater; phase/current alone cannot prove that restore completed.
    """
    marker, version = marker_and_active()
    if marker is None:
        raise ValueError("No update operation")
    if marker["phase"] == "rolling_back":
        if rollback_check is None:
            raise ValueError("Rollback startup requires restore readiness verification")
        rollback_check(marker)
        if marker_and_active() != (marker, version):
            raise ValueError("Operation changed during rollback verification")
    elif rollback_check is not None:
        raise ValueError("Rollback verification requires rolling_back phase")
    protected_directory(RUN)
    path = RUN / PERMIT
    if path.exists() or path.is_symlink():
        raise ValueError("Existing permit requires explicit review")
    permit = {**expected_permit(marker, version), "issued_ns": time.monotonic_ns()}
    try:
        durable_replace(path, (json.dumps(permit, sort_keys=True) + "\n").encode("ascii"))
    except BaseException:
        # Publication may have succeeded before directory fsync failed.
        revoke(permit)
        raise
    return permit


def revoke(permit):
    """Remove only this exact unconsumed permit, never a foreign one."""
    try:
        current = read_permit()
        if current != permit:
            raise ValueError("Unexpected outstanding start permit")
        (RUN / PERMIT).unlink()
        return True
    except FileNotFoundError:
        return False


def admit():
    """Consume before admitting exactly one start; fail closed on errors."""
    marker, version = marker_and_active()
    if marker is None:
        return True
    permit = read_permit()
    if not isinstance(permit, dict) or type(permit.get("schema")) is not int:
        return False
    issued = permit.pop("issued_ns", None)
    if (type(issued) is not int or not 0 <= time.monotonic_ns() - issued <= PERMIT_LIFETIME * 10**9
            or permit != expected_permit(marker, version)):
        return False
    # Concurrent invocations cannot both unlink the one protected file.
    # No persistent permit survives reboot. No permit is issued by this hook.
    (RUN / PERMIT).unlink()
    return True


def main():
    try:
        if os.geteuid() == 0 and admit():
            return 0
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    # ExecCondition exit 1 skips service start without a restart loop.
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
