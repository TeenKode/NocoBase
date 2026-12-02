"""Durable, fail-closed operation marker for the future signed updater.

All callers must hold the same installation and gateway locks and supply a
protected root-owned directory. No automatic replay, shell commands or web
access. A marker (including a damaged one) blocks a new update until an
explicitly verified terminal operation is released.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import uuid

from maintenance_gateway import durable_replace

OWNER = 0
MARKER = "update-operation.json"
MAX_BYTES = 4096
VERSION = re.compile(r"0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
HEX = re.compile(r"[a-f0-9]{64}")
ID = re.compile(r"[a-f0-9]{32}")
FIELDS = {"schema", "operation", "previous", "target", "phase",
          "old_config_sha256", "new_config_sha256"}
# Rollback failures and interrupted operations require explicit recovery.
TRANSITIONS = {
    "prepared": {"isolated", "rolling_back"},
    "isolated": {"backed_up", "rolling_back"},
    "backed_up": {"migrating", "rolling_back"},
    "migrating": {"verified", "rolling_back"},
    "verified": {"committed", "rolling_back"},
    "rolling_back": {"rolled_back", "rollback_failed"},
    "committed": set(),
    "rolled_back": set(),
    "rollback_failed": set(),
}


def version(value):
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        raise ValueError("Invalid operation version")
    return tuple(map(int, value.split(".")))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validate(record):
    if not isinstance(record, dict) or set(record) != FIELDS or type(record["schema"]) is not int or record["schema"] != 1:
        raise ValueError("Invalid operation marker schema")
    if not isinstance(record["operation"], str) or not ID.fullmatch(record["operation"]):
        raise ValueError("Invalid operation id")
    if version(record["target"]) <= version(record["previous"]):
        raise ValueError("Operation target must be newer")
    if not isinstance(record["phase"], str) or record["phase"] not in TRANSITIONS:
        raise ValueError("Invalid operation phase")
    for key in ("old_config_sha256", "new_config_sha256"):
        if not isinstance(record[key], str) or not HEX.fullmatch(record[key]):
            raise ValueError("Invalid configuration digest")
    return record


def unique_object(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError("Duplicate operation field")
        data[key] = value
    return data


class OperationStore:
    def __init__(self, directory):
        self.directory = Path(directory)
        # The installation caller checks protected ancestors as well. Reject
        # symlinked or writable directories here before every operation.
        self.path = self.directory / MARKER

    def check_directory(self):
        if not self.directory.is_absolute() or self.directory.resolve(strict=True) != self.directory:
            raise ValueError("Operation directory must be canonical")
        info = self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != OWNER or info.st_mode & 0o022:
            raise ValueError("Operation directory is not protected")

    def read(self):
        self.check_directory()
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER or
                    info.st_mode & 0o077 or info.st_nlink != 1):
                raise ValueError("Operation marker is not protected")
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("Operation marker too large")
        try:
            return validate(json.loads(data, object_pairs_hook=unique_object))
        except (ValueError, TypeError, RecursionError) as error:
            raise ValueError("Invalid operation marker; manual review required") from error

    def require_idle(self):
        if self.read() is not None:
            raise ValueError("Previous update requires explicit review or completion")

    def write(self, record):
        self.check_directory()
        validate(record)
        durable_replace(self.path, (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii"))

    def begin(self, previous, target, old_config, new_config):
        self.require_idle()
        record = {"schema": 1, "operation": uuid.uuid4().hex,
                  "previous": previous, "target": target, "phase": "prepared",
                  "old_config_sha256": digest(old_config), "new_config_sha256": digest(new_config)}
        self.write(record)
        return record["operation"]

    def advance(self, operation, expected, next_phase):
        record = self.read()
        if record is None or record["operation"] != operation or record["phase"] != expected:
            raise ValueError("Unexpected update operation or phase")
        if next_phase not in TRANSITIONS[expected]:
            raise ValueError("Invalid operation transition")
        record["phase"] = next_phase
        self.write(record)
        return record

    def release(self, operation, installed, active, normal_config):
        """Called only AFTER successful service/HTTPS checks by the updater.

        A matching terminal record and current config/version are necessary
        but do not prove health by themselves. Never release rollback_failed,
        intermediate states or an unknown operation. No force-clear API.
        """
        record = self.read()
        if record is None or record["operation"] != operation:
            raise ValueError("Unexpected update operation")
        phase = record["phase"]
        if phase not in ("committed", "rolled_back"):
            raise ValueError("Operation is not releasable")
        expected = record["target"] if phase == "committed" else record["previous"]
        expected_hash = record["new_config_sha256"] if phase == "committed" else record["old_config_sha256"]
        if installed != expected or active != expected or digest(normal_config) != expected_hash:
            raise ValueError("Installed release or gateway differs from terminal operation")
        self.path.unlink()
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
