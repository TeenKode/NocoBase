"""BAK-02/04: protected, independent archive inventory. No restore authority.

Caller owns a separate trusted catalog directory fd and holds the backup lock.
Record publication follows successful archive publication and verification.
An orphan archive is never admitted from its filename alone. This module does
not prove snapshot completeness, successful database restore or off-host safety.
"""
import json
import os
import re
import stat
import uuid
from datetime import datetime

OWNER = 0
LIMIT = 4096
FIELDS = {"schema", "backup_id", "created_at", "product_version",
          "platform_version", "archive_bytes", "archive_sha256"}
HEX = re.compile(r"[0-9a-f]{64}")
ID = re.compile(r"[0-9a-f]{32}")
VERSION = re.compile(r"(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}")
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00")


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def validate(record):
    if (not isinstance(record, dict) or set(record) != FIELDS
            or type(record["schema"]) is not int or record["schema"] != 1
            or not matches(ID, record["backup_id"])
            or not matches(VERSION, record["product_version"])
            or not matches(VERSION, record["platform_version"])
            or not matches(HEX, record["archive_sha256"])
            or type(record["archive_bytes"]) is not int
            or not 0 < record["archive_bytes"] <= 2**63-1
            or not matches(TIME, record["created_at"])):
        raise ValueError("Invalid backup record")
    datetime.fromisoformat(record["created_at"])
    return record


def encode(record):
    return (json.dumps(validate(record), sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate backup field")
        result[key] = value
    return result


def decode(raw):
    if not isinstance(raw, bytes) or len(raw) > LIMIT:
        raise ValueError("Invalid backup record size")
    try:
        record = validate(json.loads(raw.decode("ascii"), object_pairs_hook=unique))
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError("Invalid backup record") from exc
    if raw != encode(record):
        raise ValueError("Noncanonical backup record")
    return record


def check_directory(directory):
    info = os.fstat(directory)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != OWNER or info.st_mode & 0o077:
        raise ValueError("Unprotected catalog directory")


def filename(backup_id):
    if not matches(ID, backup_id):
        raise ValueError("Invalid backup ID")
    return backup_id + ".json"


def file_identity(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER
            or info.st_mode & 0o077 or info.st_nlink != 1 or not 0 < info.st_size <= LIMIT):
        raise ValueError("Unprotected catalog record")
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_uid, info.st_mode, info.st_nlink)


def read(directory, backup_id):
    name = filename(backup_id)
    check_directory(directory)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                 dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        before = file_identity(os.fstat(stream.fileno()))
        raw = stream.read(LIMIT + 1)
        after = file_identity(os.fstat(stream.fileno()))
        current = file_identity(os.stat(name, dir_fd=directory, follow_symlinks=False))
        if before != after or after != current:
            raise ValueError("Catalog record changed")
    record = decode(raw)
    if record["backup_id"] != backup_id:
        raise ValueError("Backup ID mismatch")
    return record


def publish(directory, record, *, verify):
    """Require caller-provided archive integrity check before durable publication.

    Never replace a record. A failure after linking may leave a final record;
    no success is reported, and explicit read/verification is required.
    """
    raw = encode(record)
    # Use validated immutable bytes instead of the caller's mutable dictionary.
    snapshot = decode(raw)
    final = filename(snapshot["backup_id"])
    check_directory(directory)
    if verify(size=snapshot["archive_bytes"], sha256=snapshot["archive_sha256"]) is not True:
        raise ValueError("Archive verification not confirmed")
    temporary = ".catalog-" + uuid.uuid4().hex
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                 os.O_CLOEXEC, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, final, src_dir_fd=directory, dst_dir_fd=directory,
                follow_symlinks=False)
    finally:
        os.unlink(temporary, dir_fd=directory)
    os.fsync(directory)
    if read(directory, snapshot["backup_id"]) != snapshot:
        raise ValueError("Catalog publication verification failed")
    return final


def verify_record(directory, backup_id, *, verify):
    """Read independent evidence, verify archive bytes, return metadata only."""
    record = read(directory, backup_id)
    if verify(size=record["archive_bytes"], sha256=record["archive_sha256"]) is not True:
        raise ValueError("Archive verification not confirmed")
    if read(directory, backup_id) != record:
        raise ValueError("Catalog record changed during archive verification")
    return record
