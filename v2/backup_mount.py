"""BAK-02 preparation: read-only admission of a dedicated backup mount.

Linux only. Never creates directories, mounts storage, writes a probe, or
falls back to the container filesystem. Keep the returned directory fd open
and use relative dir_fd operations in a future writer; a pathname reopened
later is not covered by this check.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import stat

OWNER = 0
FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
        matches = [line.strip().split()[1] for line in stream
                   if re.fullmatch(r"mnt_id:\s+[0-9]+\s*", line)]
    if len(matches) != 1 or int(matches[0]) <= 0:
        raise ValueError("Mount identity unavailable")
    return int(matches[0])


def checked_directory(fd, *, private=False):
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != OWNER
            or info.st_mode & (0o077 if private else 0o022)):
        raise ValueError("Unprotected backup directory")
    return info


@contextmanager
def open_backup_mount(path, *, local_data=Path("/var/lib/otkrytie")):
    """Pin a distinct protected mount, including full or read-only media."""
    if not isinstance(path, (str, Path)):
        raise ValueError("Invalid backup configuration")
    path = Path(path)
    if not path.is_absolute() or path == Path("/") or ".." in path.parts:
        raise ValueError("Expected absolute dedicated mount path")
    fd = os.open("/", FLAGS)
    try:
        root = checked_directory(fd)
        root_mount = mount_id(fd)
        parent_mount = root_mount
        for part in path.parts[1:]:
            parent_mount = mount_id(fd)
            child = os.open(part, FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            checked_directory(fd)
        target = checked_directory(fd, private=True)
        target_mount = mount_id(fd)
        # Refuse an ordinary subdirectory or a bind mount of the local
        # filesystem. This intentionally excludes ambiguous layouts.
        local_fd = os.open(local_data, FLAGS)
        try:
            local = os.fstat(local_fd)
            if (target_mount in (root_mount, parent_mount, mount_id(local_fd))
                    or target.st_dev in (root.st_dev, local.st_dev)):
                raise ValueError("Backup target is not a distinct mounted filesystem")
        finally:
            os.close(local_fd)
        # Confirm that the path still resolves to the same mount and inode.
        # A future writer must additionally recheck before publication and
        # never reopen its output directory by absolute path.
        check = os.open(path, FLAGS)
        try:
            current = os.fstat(check)
            if (mount_id(check), current.st_dev, current.st_ino) != (
                    target_mount, target.st_dev, target.st_ino):
                raise ValueError("Backup mount changed")
        finally:
            os.close(check)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def admit_mount(path, *, required_bytes, local_data=Path("/var/lib/otkrytie")):
    """Pin a writable mount with available space for a new archive."""
    if type(required_bytes) is not int or required_bytes <= 0:
        raise ValueError("Invalid backup configuration")
    with open_backup_mount(path, local_data=local_data) as fd:
        capacity = os.fstatvfs(fd)
        if capacity.f_flag & os.ST_RDONLY:
            raise ValueError("Backup mount is read-only")
        if capacity.f_bavail * capacity.f_frsize < required_bytes:
            raise ValueError("Insufficient backup space")
        yield fd
