"""CF-02: compare native backup with files disabled on a disposable fixture."""
import io
import json
import re
import time
import urllib.parse
import urllib.request
import zipfile

from backup_attachment_ci import BASE

LIMIT = 128 * 1024 * 1024
SETTINGS = "backupSettings:get/1"
UPDATE = "backupSettings:update/1"


def settings(call, token):
    result = call(SETTINGS, token=token)
    if not isinstance(result, dict) or type(result.get("enableFilesBackup")) is not bool:
        raise ValueError("Unexpected native backup settings")
    if result.get("scheduled") is not False or result.get("storageId") is not None or result.get("encryptionPassword") not in (None, ""):
        raise ValueError("Expected isolated unencrypted backup fixture")
    return result


def archive_without_files(opener, base, token, name):
    if base != BASE or not re.fullmatch(r"backup_[A-Za-z0-9_-]{1,150}\.nbdata", name):
        raise ValueError("Unexpected native backup fixture")
    request = urllib.request.Request(base + "backup:download?" + urllib.parse.urlencode({"name": name}), headers={
        "Authorization": "Bearer " + token, "X-Authenticator": "basic"})
    with opener.open(request, timeout=30) as response:
        if response.status != 200:
            raise ValueError("Native backup download failed")
        raw = response.read(LIMIT + 1)
    if not 0 < len(raw) <= LIMIT:
        raise ValueError("Unexpected archive size")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = z.namelist()
        if (len(names) != len(set(names)) or "data" not in names or "_metadata.json" not in names
                or any(n == "uploads" or n.startswith("uploads/") for n in names)
                or sum(x.file_size for x in z.infolist()) > 2 * LIMIT
                or z.testzip() is not None):
            raise ValueError("Unexpected backup without files")
        metadata = json.loads(z.read("_metadata.json"))
        if metadata.get("enableFilesBackup") is not False or metadata.get("version") != "2.2.53":
            raise ValueError("Native backup metadata differs")
        with z.open("data") as dump:
            if dump.read(5) != b"PGDMP":
                raise ValueError("Missing native database dump")
    return True


def exercise(call, opener, base, token):
    if base != BASE or not isinstance(token, str) or not token:
        raise ValueError("Expected authenticated loopback fixture")
    original = settings(call, token)
    if original["enableFilesBackup"] is not True:
        raise ValueError("Expected initial file backup enabled")
    keep = original.get("keep")
    if type(keep) is not int or not 1 <= keep <= 1000:
        raise ValueError("Unexpected retention setting")
    # The pinned Community plugin validates keep in [1, 1000]. Confirm
    # rejection does not change the policy on this disposable database.
    for invalid in (0, 1001):
        call(UPDATE, token=token, values={"keep": invalid}, expected=(400, 422))
        if settings(call, token).get("keep") != keep:
            raise ValueError("Invalid retention setting was applied")
    try:
        call(UPDATE, token=token, values={"enableFilesBackup": False}, expected=(200, 204))
        if settings(call, token)["enableFilesBackup"] is not False:
            raise ValueError("Native backup setting did not change")
        created = call("backup:create", token=token, post=True, expected=(200, 201))
        name = created.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"backup_[A-Za-z0-9_-]{1,150}\.nbdata", name) or created.get("inProgress") is not True:
            raise ValueError("Unexpected native backup creation response")
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            state = call("backup:status", token=token, query={"name": name}).get(name)
            if not isinstance(state, dict) or type(state.get("inProgress")) is not bool or state.get("message"):
                raise ValueError("Native backup task failed")
            if state["inProgress"] is False:
                break
            time.sleep(1)
        else:
            raise ValueError("Native backup task timed out")
        archive_without_files(opener, base, token, name)
    finally:
        call(UPDATE, token=token, values={"enableFilesBackup": True}, expected=(200, 204))
        if settings(call, token)["enableFilesBackup"] is not True:
            raise ValueError("Native backup settings were not restored")
    print("CF-02: native no-files backup mode verified; original setting restored")
