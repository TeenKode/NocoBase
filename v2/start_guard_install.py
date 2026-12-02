"""Prepare a stable, protected startup guard; does not activate a unit.

Only call from trusted signed-bundle code under both updater locks.
Existing installations must match exactly; do not replace an unknown guard.
"""
import os
from pathlib import Path
import shutil
import stat
import tempfile

import start_guard

DIRECTORY = Path("/etc/otkrytie/start-guard")
MODULES = ("start_guard.py", "update_operation.py", "maintenance_gateway.py", "gateway.py")
LAUNCHER = b'''import sys
sys.path.insert(0, "/etc/otkrytie/start-guard")
from start_guard import main
raise SystemExit(main())
'''
CONDITION = "ExecCondition=+/usr/bin/python3 -I -B /etc/otkrytie/start-guard/launch.py"
MAX_SOURCE = 1024 * 1024


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_regular(path, *, installed=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or not 0 < info.st_size <= MAX_SOURCE):
            raise ValueError("Invalid guard source or installed file")
        if installed and (info.st_uid != start_guard.OWNER or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("Unprotected installed guard file")
        data = stream.read(MAX_SOURCE + 1)
        if len(data) != info.st_size:
            raise ValueError("Guard file changed while reading")
        return data


def expected_files(source):
    return {**{name: read_regular(source / name) for name in MODULES},
            "launch.py": LAUNCHER}


def verify(directory, expected):
    start_guard.protected_directory(directory)
    if stat.S_IMODE(directory.lstat().st_mode) != 0o700:
        raise ValueError("Guard directory must be root-only")
    if {path.name for path in directory.iterdir()} != set(expected):
        raise ValueError("Unexpected installed guard inventory")
    for name, contents in expected.items():
        if read_regular(directory / name, installed=True) != contents:
            raise ValueError("Installed guard differs from trusted candidate")


def stage(source, directory=DIRECTORY):
    """Stage the complete fixed inventory atomically; never modify systemd.

    The caller supplies the already authenticated source directory, holds both
    locks and must separately validate the active unit before writing a marker.
    An existing different bootstrap is a refusal, not an implicit upgrade.
    """
    source, directory = Path(source), Path(directory)
    start_guard.protected_directory(directory.parent)
    expected = expected_files(source)
    if directory.exists() or directory.is_symlink():
        verify(directory, expected)
        return
    temporary = Path(tempfile.mkdtemp(prefix=".start-guard-", dir=directory.parent))
    try:
        for name, contents in expected.items():
            fd = os.open(temporary / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(contents)
                stream.flush()
                os.fsync(stream.fileno())
        verify(temporary, expected)
        sync_dir(temporary)
        # All trusted callers serialize with the installer and gateway locks.
        if directory.exists() or directory.is_symlink():
            raise ValueError("Guard appeared during staging")
        temporary.rename(directory)
        sync_dir(directory.parent)
        verify(directory, expected)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)
