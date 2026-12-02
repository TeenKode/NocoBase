"""Pure read-only log grant and projection; not an HTTP handler or installer.

The caller must authenticate native root, bind an actual operation, persist
only the grant record in a protected file, and revoke it on completion.
No authority to apply updates, access other operations or run commands.
"""
import hashlib
import hmac
import json
import re
import secrets
import time
from datetime import datetime

TTL = 3600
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
