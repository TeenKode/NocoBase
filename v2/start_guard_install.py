"""Install the fixed root-only start guard and a systemd ExecCondition.

Call only from the authenticated installer/updater while holding its locks.
The helper never edits an existing guard or systemd drop-in with unknown bytes.
"""
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile

import start_guard

DIRECTORY = Path("/etc/otkrytie/start-guard")
SYSTEMD = Path("/etc/systemd/system")
MODULES = ("start_guard.py", "update_operation.py", "maintenance_gateway.py", "gateway.py")
LAUNCHER = b'''import sys
sys.path.insert(0, "/etc/otkrytie/start-guard")
from start_guard import main
raise SystemExit(main())
'''
LAUNCHER_PATH = "/etc/otkrytie/start-guard/launch.py"
PYTHON = "/usr/bin/python3"
DROPIN_NAME = "10-otkrytie-start-guard.conf"
MAX_SOURCE = 1024 * 1024

# Baseline gateway module bundled with the first stable guard, reviewed at
# main d15d916ae60fccf9b3b3c457a0d08c6a668cdacc. Guard admission uses
# durable_replace, not gateway rendering. Only this exact legacy dependency
# can be retained when the signed candidate changes gateway.py.
LEGACY_SHA256 = {
    "start_guard.py": "70166d2d124a218642d27d5f4b145d1f1de3a9a15b859ca96704786e3e5c18b1",
    "update_operation.py": "aab4b537b5654f0883ac22167580b5950e5669bb2662c57211299b7a4b50d43a",
    "maintenance_gateway.py": "b91e4b87867c94c2492592da321053a73311c75683d7bac19ab63acf87f31d50",
    "gateway.py": "754b8948391627492929899285e109b1d17fec51e5261c883cd82f891ed4c236",
    "launch.py": "a84cb6303c25cb3a62d844f104b7ab4980225295d612e2a051e5ef60dea65e13",
}


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_regular(path, *, installed=False, expected_mode=0o600):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or not 0 < info.st_size <= MAX_SOURCE):
            raise ValueError("Invalid guard source or installed file")
        if stat.S_IMODE(info.st_mode) & 0o022:
            raise ValueError("Writable guard source")
        if installed and (info.st_uid != start_guard.OWNER
                          or stat.S_IMODE(info.st_mode) != expected_mode):
            raise ValueError("Unprotected installed guard file")
        data = stream.read(MAX_SOURCE + 1)
        if len(data) != info.st_size:
            raise ValueError("Guard file changed while reading")
        return data


def expected_files(source):
    source = Path(source)
    if source.is_symlink() or not source.is_dir():
        raise ValueError("Invalid trusted guard source directory")
    return {**{name: read_regular(source / name) for name in MODULES},
            "launch.py": LAUNCHER}


def read_installed(directory, expected):
    start_guard.protected_directory(directory)
    if stat.S_IMODE(directory.lstat().st_mode) != 0o700:
        raise ValueError("Guard directory must be root-only")
    if {path.name for path in directory.iterdir()} != set(expected):
        raise ValueError("Unexpected installed guard inventory")
    return {name: read_regular(directory / name, installed=True) for name in expected}


def verify(directory, expected):
    if read_installed(directory, expected) != expected:
        raise ValueError("Installed guard differs from trusted candidate")


def verify_compatible(directory, expected):
    """Recognize the exact candidate or the pinned legacy rendering dependency.

    No compatibility exception for the launcher, admission code, operation
    protocol or durability helper. Never replace the installed guard here.
    A new protocol or unknown installed snapshot requires a separate upgrade.
    """
    actual = read_installed(directory, expected)
    if actual == expected:
        return "exact"
    if (set(expected) == {*MODULES, "launch.py"}
            and {name: hashlib.sha256(data).hexdigest() for name, data in actual.items()} == LEGACY_SHA256
            and all(actual[name] == expected[name] for name in expected if name != "gateway.py")):
        return "legacy_gateway"
    raise ValueError("Installed guard differs from trusted compatible inventory")


def stage(source, directory=DIRECTORY):
    """Stage the complete fixed inventory atomically; never modify systemd.

    The caller supplies the already authenticated source directory and holds
    both locks. Reuse only the exact or explicitly compatible inventory.
    """
    source, directory = Path(source), Path(directory)
    start_guard.protected_directory(directory.parent)
    expected = expected_files(source)
    if directory.exists() or directory.is_symlink():
        verify_compatible(directory, expected)
        return
    temporary = Path(tempfile.mkdtemp(prefix=".start-guard-", dir=directory.parent))
    try:
        for name, contents in expected.items():
            fd = os.open(temporary / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(contents)
                stream.flush()
                os.fsync(stream.fileno())
        verify(temporary, expected)
        sync_dir(temporary)
        if directory.exists() or directory.is_symlink():
            raise ValueError("Guard appeared during staging")
        temporary.rename(directory)
        sync_dir(directory.parent)
        verify(directory, expected)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def dropin_contents(launcher=LAUNCHER_PATH):
    if (not isinstance(launcher, str) or not re.fullmatch(r"/[A-Za-z0-9_./-]+", launcher)
            or ".." in Path(launcher).parts):
        raise ValueError("Invalid start guard launcher path")
    return ("[Service]" + chr(10) + f"ExecCondition=+{PYTHON} -I -B {launcher}" + chr(10)).encode("ascii")


def install_dropin(unit="otkrytie.service", *, systemd_dir=SYSTEMD,
                   launcher=LAUNCHER_PATH):
    """Create one immutable systemd drop-in without replacing foreign config."""
    if not isinstance(unit, str) or not re.fullmatch(r"[A-Za-z0-9_.@-]+[.]service", unit):
        raise ValueError("Invalid systemd service name")
    systemd_dir = Path(systemd_dir)
    start_guard.protected_directory(systemd_dir)
    directory = systemd_dir / (unit + ".d")
    if directory.exists() or directory.is_symlink():
        start_guard.protected_directory(directory)
    else:
        os.mkdir(directory, 0o755)
        sync_dir(systemd_dir)
    if stat.S_IMODE(directory.lstat().st_mode) & 0o022:
        raise ValueError("Writable systemd drop-in directory")
    path = directory / DROPIN_NAME
    expected = dropin_contents(launcher)
    if path.exists() or path.is_symlink():
        if read_regular(path, installed=True, expected_mode=0o644) != expected:
            raise ValueError("Existing systemd start guard drop-in differs")
        return path
    fd, temporary_name = tempfile.mkstemp(prefix=".start-guard-", dir=directory)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o644)
            stream.write(expected)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            # link() is an atomic no-replace publication on the same filesystem.
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            if read_regular(path, installed=True, expected_mode=0o644) != expected:
                raise ValueError("Existing systemd start guard drop-in differs")
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    sync_dir(directory)
    if read_regular(path, installed=True, expected_mode=0o644) != expected:
        raise ValueError("Systemd start guard drop-in verification failed")
    return path


def verify_effective_condition(output, launcher=LAUNCHER_PATH):
    """Require one exact command, not a substring in a foreign command."""
    if not isinstance(output, str):
        raise ValueError("Invalid effective systemd start guard")
    command = f"{PYTHON} -I -B {launcher}"
    records = re.findall(r"[{]([^{}]*)[}]", output)
    if (len(records) != 1 or output.count(launcher) != 1
            or not re.search(r"(?:^|;) *path=" + re.escape(PYTHON) + r" *(?:;|$)", records[0])
            or not re.search(r"(?:^|;) *argv\[\]=" + re.escape(command) + r" *(?:;|$)", records[0])
            or not re.search(r"(?:^|;) *flags=privileged *(?:;|$)", records[0])):
        raise ValueError("Effective systemd unit does not contain exactly one exact start guard")
    return True
