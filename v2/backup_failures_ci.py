"""CF-02: observe native backup with a password and with a missing storage.

Disposable fixture only. Platform behaviour is reported, not assumed; settings
are always returned to their initial values.
"""
import re
import time
import urllib.parse
import urllib.request
import zipfile

from backup_attachment_ci import BASE
from backup_modes_ci import LIMIT, UPDATE, settings

ENCRYPTED = "cf02-encrypted.nbdata"
PASSWORD = "synthetic-ci-backup-password"
MISSING_STORAGE = 999999999
NAME = r"backup_[A-Za-z0-9_-]{1,150}\.nbdata"


def create(call, token):
    """Return (name, outcome); outcome is completed, failed or rejected."""
    created = call("backup:create", token=token, post=True, expected=(200, 201, 400, 404, 422, 500))
    name = created.get("name") if isinstance(created, dict) else None
    if not isinstance(name, str) or not re.fullmatch(NAME, name):
        return None, "rejected"
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        state = call("backup:status", token=token, query={"name": name}).get(name)
        if not isinstance(state, dict):
            return name, "failed"
        if state.get("message"):
            return name, "failed"
        if state.get("inProgress") is False:
            return name, "completed"
        time.sleep(1)
    raise ValueError("Native backup task timed out")


def readable_without_password(path):
    try:
        with zipfile.ZipFile(path) as z, z.open("data") as dump:
            return dump.read(5) == b"PGDMP"
    except (zipfile.BadZipFile, KeyError, RuntimeError, NotImplementedError):
        return False


def exercise(call, opener, base, token, work):
    if base != BASE or not isinstance(token, str) or not token:
        raise ValueError("Expected authenticated loopback fixture")
    settings(call, token)  # refuses a non-isolated policy

    try:
        call(UPDATE, token=token, values={"encryptionPassword": PASSWORD}, expected=(200, 204))
        name, outcome = create(call, token)
        if outcome != "completed":
            raise ValueError("Native backup with a password did not complete")
        request = urllib.request.Request(base + "backup:download?" + urllib.parse.urlencode({"name": name}), headers={
            "Authorization": "Bearer " + token, "X-Authenticator": "basic"})
        with opener.open(request, timeout=30) as response:
            raw = response.read(LIMIT + 1)
        if not 0 < len(raw) <= LIMIT:
            raise ValueError("Unexpected archive size")
        target = work / ENCRYPTED
        with target.open("xb") as stream:
            stream.write(raw)
        if readable_without_password(target):
            raise ValueError("Backup with a password is readable without it")
        print("CF-02: native backup with a password is not readable as a plain archive")
    finally:
        call(UPDATE, token=token, values={"encryptionPassword": ""}, expected=(200, 204))

    try:
        changed = call(UPDATE, token=token, values={"storageId": MISSING_STORAGE},
                       expected=(200, 204, 400, 404, 422, 500))
        if call("backupSettings:get/1", token=token).get("storageId") is None:
            print("CF-02 OBSERVED: missing storageId was not accepted")
        else:
            _, outcome = create(call, token)
            print(f"CF-02 OBSERVED: backup with missing storage outcome={outcome}")
    finally:
        call(UPDATE, token=token, values={"storageId": None}, expected=(200, 204))
    settings(call, token)
