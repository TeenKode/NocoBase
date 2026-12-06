"""Synthetic attachment round-trip evidence for the native Backup Manager."""
import hashlib
import json
import re
import urllib.request
import uuid

PAYLOAD = b"Synthetic CF-02 attachment\x00\x01\xff\n"
BASE = "http://127.0.0.1:13000/api/"


def upload(opener, base, token):
    if base != BASE or not isinstance(token, str) or not token:
        raise ValueError("Expected authenticated loopback fixture")
    boundary = "cf02-" + uuid.uuid4().hex
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
            "filename=\"cf02-synthetic.txt\"\r\nContent-Type: text/plain\r\n\r\n").encode("ascii")
    body += PAYLOAD + f"\r\n--{boundary}--\r\n".encode("ascii")
    request = urllib.request.Request(base + "attachments:create", data=body, headers={
        "Authorization": "Bearer " + token, "X-Authenticator": "basic",
        "Content-Type": "multipart/form-data; boundary=" + boundary,
        "Accept": "application/json",
    })
    with opener.open(request, timeout=20) as response:
        if response.status not in (200, 201):
            raise ValueError("Native attachment upload failed")
        raw = response.read(65537)
    if len(raw) > 65536:
        raise ValueError("Oversized attachment response")
    data = json.loads(raw)["data"]
    # The fixture uses the default local storage at its root. Do not accept an
    # arbitrary remote URI or silently normalize an unexpected path.
    filename = data.get("filename")
    if (not isinstance(filename, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,180}\.txt", filename)
            or data.get("path") not in (None, "") or data.get("size") != len(PAYLOAD)):
        raise ValueError("Unexpected native attachment metadata")
    return "uploads/" + filename


def verify(archive, name):
    if not isinstance(name, str) or not re.fullmatch(r"uploads/[A-Za-z0-9_-]{1,180}\.txt", name):
        raise ValueError("Unexpected archive member")
    if archive.namelist().count(name) != 1:
        raise ValueError("Native backup omitted or duplicated attachment")
    if archive.getinfo(name).file_size != len(PAYLOAD):
        raise ValueError("Native backup attachment size differs")
    with archive.open(name) as stream:
        data = stream.read(len(PAYLOAD) + 1)
    if hashlib.sha256(data).digest() != hashlib.sha256(PAYLOAD).digest():
        raise ValueError("Native backup attachment integrity mismatch")
    return True
