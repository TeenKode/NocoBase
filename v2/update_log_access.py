"""Pure read-only log grant and projection; not an HTTP handler or installer.

The caller must authenticate native root, bind an actual operation, persist
only the grant record in a protected file, and revoke it on completion.
No authority to apply updates, access other operations or run commands.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import re
import secrets
import time
from datetime import datetime

from maintenance_gateway import durable_replace
from update_status import read_protected

TTL = 3600
OWNER = 0
GRANT_DIRECTORY = Path('/run/otkrytie-update-log')
GRANT_FILE = 'grant.json'
ID = re.compile(r"[a-f0-9]{32}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
DIGEST = re.compile(r"[a-f0-9]{64}")
VERSION = re.compile(r"0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?\+00:00")
FIELDS = {"schema", "scope", "operation", "issued", "expires", "digest"}
EVENTS = frozenset({"started", "isolated", "backed_up", "migrating", "verified", "committed",
                    "rolling_back", "updated", "rolled_back", "rollback_failed"})


def valid(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def issue(operation, *, now=None):
    if not valid(ID, operation):
        raise ValueError("Invalid operation")
    now = int(time.time()) if now is None else now
    if type(now) is not int or now < 0:
        raise ValueError("Invalid clock")
    token = secrets.token_urlsafe(32)
    return token, {"schema": 1, "scope": "update-log:read", "operation": operation,
                   "issued": now, "expires": now + TTL,
                   "digest": hashlib.sha256(token.encode("ascii")).hexdigest()}


def validate_grant(record):
    if (not isinstance(record, dict) or set(record) != FIELDS
            or type(record["schema"]) is not int or record["schema"] != 1
            or record["scope"] != "update-log:read" or not valid(ID, record["operation"])
            or not valid(DIGEST, record["digest"])
            or type(record["issued"]) is not int or type(record["expires"]) is not int
            or record["issued"] < 0 or record["expires"] - record["issued"] != TTL):
        raise ValueError("Invalid log grant")
    return record


def allows(record, token, operation, *, now=None):
    now = int(time.time()) if now is None else now
    if (not isinstance(record, dict) or set(record) != FIELDS
            or type(record["schema"]) is not int or record["schema"] != 1
            or record["scope"] != "update-log:read"
            or not valid(ID, operation) or record["operation"] != operation
            or not valid(TOKEN, token) or not valid(DIGEST, record["digest"])
            or type(now) is not int or type(record["issued"]) is not int
            or type(record["expires"]) is not int
            or not 0 <= record["issued"] <= now < record["expires"]
            or record["expires"] - record["issued"] != TTL):
        return False
    return hmac.compare_digest(record["digest"], hashlib.sha256(token.encode("ascii")).hexdigest())


def unique(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError("Duplicate journal field")
        data[key] = value
    return data


def project(raw, operation):
    """Project a bounded, complete JSONL tail for exactly one operation."""
    if not valid(ID, operation) or not isinstance(raw, bytes) or len(raw) > 65536:
        raise ValueError("Invalid journal input")
    result = []
    for line in raw.split(b"\n")[:-1]:
        try:
            row = json.loads(line, object_pairs_hook=unique)
            if not isinstance(row, dict) or row.get("operation") != operation:
                continue
            event, stamp = row["event"], row["time"]
            previous, target = row["previous"], row["target"]
            if (not isinstance(event, str) or event not in EVENTS or not valid(STAMP, stamp)
                    or not valid(VERSION, previous) or not valid(VERSION, target)
                    or tuple(map(int, target.split("."))) <= tuple(map(int, previous.split(".")))):
                continue
            datetime.fromisoformat(stamp)
            result.append({"time": stamp, "event": event, "previous": previous, "target": target})
        except (ValueError, TypeError, KeyError, RecursionError):
            continue
    return result[-100:]


class GrantStore:
    """One protected grant on tmpfs. Callers serialize writes with admission.

    An actual root-authorized operation admission must create the directory
    (root:root 0700) and bind the grant to its server-generated operation ID.
    No automatic replacement of a live grant, and no persisted bearer token.
    Host reboot deliberately revokes this capability.
    """
    def __init__(self, directory=None):
        self.directory = GRANT_DIRECTORY if directory is None else Path(directory)
        self.path = self.directory / GRANT_FILE

    def check_directory(self):
        if not self.directory.is_absolute() or self.directory.resolve(strict=True) != self.directory:
            raise ValueError("Invalid log grant directory")
        for path in (self.directory, *self.directory.parents):
            info = path.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != OWNER
                    or info.st_mode & (0o077 if path == self.directory else 0o022)):
                raise ValueError("Unprotected log grant directory")

    def read(self):
        self.check_directory()
        try:
            raw = read_protected(self.path, 4096, private=True)
        except FileNotFoundError:
            return None
        try:
            return validate_grant(json.loads(raw, object_pairs_hook=unique))
        except (ValueError, TypeError, RecursionError) as error:
            raise ValueError("Invalid persisted log grant") from error

    def create(self, operation, *, now=None):
        now = int(time.time()) if now is None else now
        token, record = issue(operation, now=now)
        previous = self.read()
        if previous is not None and now < previous["expires"]:
            raise ValueError("A log grant is already active")
        durable_replace(self.path, (json.dumps(record, sort_keys=True) + "\n").encode("ascii"))
        return token

    def revoke(self, operation):
        if not valid(ID, operation):
            raise ValueError("Invalid operation")
        record = self.read()
        if record is None or record["operation"] != operation:
            return False
        self.path.unlink()
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return True

    def read_log(self, token, operation, *, now=None):
        """No native ACL dependency; only previously authorized scope.

        A revoked/expired/malformed grant fails closed before any journal
        read. Fixed history path and explicit projection, never raw output.
        """
        from update_status import HISTORY
        try:
            record = self.read()
            if not allows(record, token, operation, now=now):
                return None
            try:
                raw = read_protected(HISTORY / "history.jsonl", 65536, tail=True, private=True)
            except FileNotFoundError:
                raw = b""
            entries = project(raw, operation)
            # Check again after reading, so replacement/revocation cannot
            # accidentally authorize a different operation's output.
            if self.read() != record or not allows(record, token, operation, now=now):
                return None
            return entries
        except (OSError, ValueError, TypeError, RecursionError):
            return None
