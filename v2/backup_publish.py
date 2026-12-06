"""Publish a completed, privately staged backup archive without overwriting.

Preparation only: the caller must prove that the native backup completed and
stage its bytes in a protected root-owned file. No database or backup-manager
calls, retention, scheduling, or automatic restoration here.
"""
import hashlib
import os
import re
import stat
import uuid

from backup_mount import admit_mount, checked_directory, mount_id, FLAGS

OWNER = 0
CHUNK = 1024 * 1024


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_uid, info.st_mode, info.st_nlink)


def source_info(fd, size):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER
            or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size != size):
        raise ValueError("Unprotected or changed staged archive")
    return info


def check_mount(path, fd):
    other = os.open(path, FLAGS)
    try:
        actual = checked_directory(other, private=True)
        expected = checked_directory(fd, private=True)
        if (mount_id(other), actual.st_dev, actual.st_ino) != (
                mount_id(fd), expected.st_dev, expected.st_ino):
            raise ValueError("Backup mount changed")
    finally:
        os.close(other)


def publish_archive(source_fd, path, *, size, sha256):
    """Copy and verify a single opaque archive, then atomically publish its name.

    The final digest-based name is never replaced. On an exception after link
    publication, the final name may exist; this does not report success. The
    caller must independently inspect it before retrying. No deletion policy.
    """
    if (type(size) is not int or size <= 0 or not isinstance(sha256, str)
            or not re.fullmatch(r"[a-f0-9]{64}", sha256)):
        raise ValueError("Invalid archive evidence")
    before = source_info(source_fd, size)
    final = sha256 + ".nbdata"
    temporary = ".incoming-" + uuid.uuid4().hex
    with admit_mount(path, required_bytes=size) as directory:
        checked_directory(directory, private=True)
        check_mount(path, directory)
        fd = os.open(temporary, os.O_RDWR | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "w+b") as stream:
                os.fchmod(stream.fileno(), 0o600)
                checksum = hashlib.sha256()
                offset = 0
                while offset < size:
                    block = os.pread(source_fd, min(CHUNK, size - offset), offset)
                    if not block:
                        raise ValueError("Staged archive ended early")
                    if stream.write(block) != len(block):
                        raise OSError("Short backup write")
                    checksum.update(block)
                    offset += len(block)
                if (checksum.hexdigest() != sha256 or
                        identity(source_info(source_fd, size)) != identity(before)):
                    raise ValueError("Staged archive integrity mismatch")
                stream.flush()
                os.fsync(stream.fileno())
                stream.seek(0)
                if hashlib.file_digest(stream, "sha256").hexdigest() != sha256:
                    raise ValueError("Copied archive integrity mismatch")
                check_mount(path, directory)
                # link is atomic and fails if final already exists, including
                # a symlink. Unsupported filesystems fail without fallback.
                os.link(temporary, final, src_dir_fd=directory,
                        dst_dir_fd=directory, follow_symlinks=False)
        finally:
            # Only the uniquely named file created by this invocation.
            os.unlink(temporary, dir_fd=directory)
        os.fsync(directory)
        check_mount(path, directory)
        return final


def verify_archive(directory, *, size, sha256):
    """Check a previously published archive on a pinned, admitted directory.

    No writes, cleanup, or restore authorization. A residual second hardlink
    after interruption is deliberately refused for explicit operator review.
    The expected size and digest must come from trusted independent evidence.
    """
    if (type(size) is not int or size <= 0 or not isinstance(sha256, str)
            or not re.fullmatch(r"[a-f0-9]{64}", sha256)):
        raise ValueError("Invalid archive evidence")
    checked_directory(directory, private=True)
    name = sha256 + ".nbdata"
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                 os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        before = source_info(stream.fileno(), size)
        if hashlib.file_digest(stream, "sha256").hexdigest() != sha256:
            raise ValueError("Published archive integrity mismatch")
        after = source_info(stream.fileno(), size)
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if identity(before) != identity(after) or identity(after) != identity(current):
            raise ValueError("Published archive changed during verification")
    return True
