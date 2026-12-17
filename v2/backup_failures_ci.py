"""CF-02: native password and missing-storage checks, disposable fixture only."""
import hashlib
import json
import re
import shutil
import time
import urllib.parse
import urllib.request
import zipfile

from backup_attachment_ci import BASE
from backup_modes_ci import LIMIT, SETTINGS, UPDATE, settings

ENCRYPTED = "cf02-encrypted.nbdata"
EVIDENCE = ENCRYPTED + ".json"
PASSWORD = "synthetic-ci-backup-password"
MISSING_STORAGE = 999999999
NAME = r"backup_[A-Za-z0-9_-]{1,150}\.nbdata"
POLICY = ("scheduled", "keep", "enableFilesBackup", "storageId", "encryptionPassword")


def create(call, token):
    """Report the platform status separately from proof of a restorable archive."""
    status, created = call("backup:create", token=token, post=True, with_status=True,
                           expected=(200, 201, 400, 404, 422))
    if status in (400, 404, 422):
        return None, "rejected"
    name = created.get("name") if isinstance(created, dict) else None
    if not isinstance(name, str) or not re.fullmatch(NAME, name) or created.get("inProgress") is not True:
        raise ValueError("Unexpected native backup creation response")
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        response = call("backup:status", token=token, query={"name": name})
        state = response.get(name) if isinstance(response, dict) else None
        if not isinstance(state, dict) or type(state.get("inProgress")) is not bool:
            raise ValueError("Missing native backup status")
        if not state["inProgress"]:
            return name, "failed" if state.get("message") else "completed"
        time.sleep(1)
    raise ValueError("Native backup task timed out")


def download(opener, token, name, work):
    request = urllib.request.Request(BASE + "backup:download?" + urllib.parse.urlencode({"name": name}),
                                     headers={"Authorization": "Bearer " + token, "X-Authenticator": "basic"})
    with opener.open(request, timeout=30) as response:
        if response.status != 200:
            raise ValueError("Native password backup download failed")
        raw = response.read(LIMIT + 1)
    if not 0 < len(raw) <= LIMIT:
        raise ValueError("Unexpected archive size")
    target = work / ENCRYPTED
    with target.open("xb") as stream:
        stream.write(raw)
    if zipfile.is_zipfile(target):
        raise ValueError("Expected a password-protected native backup, not a plain ZIP")
    # Opaque bytes do NOT prove encryption. The offline clone must also recover
    # the original rows and attachment with the pinned native RestoreManager.
    with (work / EVIDENCE).open("x", encoding="ascii") as stream:
        json.dump({"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}, stream)


def copy_encrypted(work, root):
    source, proof = work / ENCRYPTED, work / EVIDENCE
    if (not source.is_file() or source.is_symlink() or not proof.is_file() or proof.is_symlink()
            or proof.stat().st_size > 256):
        raise ValueError("Missing password backup or evidence")
    record = json.loads(proof.read_bytes())
    if (not isinstance(record, dict) or set(record) != {"size", "sha256"}
            or type(record["size"]) is not int or not 0 < record["size"] <= LIMIT
            or not isinstance(record["sha256"], str) or not re.fullmatch("[0-9a-f]{64}", record["sha256"])
            or source.stat().st_size != record["size"]):
        raise ValueError("Invalid password backup evidence")
    target = root / ENCRYPTED
    with source.open("rb") as src, target.open("xb") as dst:
        shutil.copyfileobj(src, dst)
    with target.open("rb") as stream:
        if target.stat().st_size != record["size"] or hashlib.file_digest(stream, "sha256").hexdigest() != record["sha256"]:
            raise ValueError("Password backup changed")
    return target


def policy(record):
    if not isinstance(record, dict) or not all(field in record for field in POLICY):
        raise ValueError("Incomplete backup policy")
    return {field: record[field] for field in POLICY}


def exercise(call, opener, base, token, work):
    if base != BASE or not isinstance(token, str) or not token:
        raise ValueError("Expected authenticated loopback fixture")
    original = policy(settings(call, token))
    if original["enableFilesBackup"] is not True:
        raise ValueError("Expected attachments enabled")

    def reset(field):
        call(UPDATE, token=token, values={field: original[field]}, expected=(200, 204))
        if policy(settings(call, token)) != original:
            raise ValueError("Native backup policy was not restored")

    try:
        call(UPDATE, token=token, values={"encryptionPassword": PASSWORD}, expected=(200, 204))
        if policy(call(SETTINGS, token=token)) != dict(original, encryptionPassword=PASSWORD):
            raise ValueError("Password backup policy was not applied")
        name, outcome = create(call, token)
        if outcome != "completed":
            raise ValueError("Native backup with a password did not complete")
        download(opener, token, name, work)
    finally:
        reset("encryptionPassword")

    try:
        status, _ = call(UPDATE, token=token, values={"storageId": MISSING_STORAGE},
                         expected=(200, 204, 400, 404, 422), with_status=True)
        current = policy(call(SETTINGS, token=token))
        if status in (400, 404, 422) and current == original:
            print("CF-02 OBSERVED: missing storageId was rejected")
        elif (status in (200, 204) and type(current["storageId"]) in (str, int)
              and str(current["storageId"]) == str(MISSING_STORAGE)
              and current == dict(original, storageId=current["storageId"])):
            _, outcome = create(call, token)
            print(f"CF-02 OBSERVED: backup with missing storage API outcome={outcome}; external copy unproven")
        else:
            raise ValueError("Inconsistent missing-storage setting")
    finally:
        reset("storageId")
