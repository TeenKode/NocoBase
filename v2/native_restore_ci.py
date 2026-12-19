"""CF-02: verify native restore on the isolated CF-03 clone, never the source."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil

from backup_attachment_ci import PAYLOAD
from backup_failures_ci import copy_encrypted

TABLES = ("departments", "roles", "users", "attachments")
ARCHIVE = "core-first-backup.nbdata"
EVIDENCE = "core-first-backup-evidence.json"


def query(table):
    if table not in TABLES:
        raise ValueError("Unexpected fixture table")
    return f'SELECT count(*), md5(coalesce(string_agg(row_to_json(t)::text, \'|\' ORDER BY row_to_json(t)::text), \'\')) FROM public."{table}" t'


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def member_name(value):
    if not isinstance(value, str) or not re.fullmatch(r"uploads/[A-Za-z0-9_-]{1,180}\.txt", value):
        raise ValueError("Unexpected fixture attachment path")
    return value


def snapshot(pg):
    # pg is a caller-pinned function for the synthetic backup/clone database.
    return {table: hashlib.sha256(pg(query(table))).hexdigest() for table in TABLES}


def private_output(path):
    # Do not depend on inherited storage/directory defaults for these two
    # CI-only receipts. Do not replace, chmod or follow an existing file.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    return os.fdopen(os.open(path, flags, 0o600), "wb")


def save_evidence(work, member, pg):
    work = Path(work)
    archive = work / ARCHIVE
    record = {"schema": 1, "archive_sha256": digest(archive),
              "attachment": member_name(member), "tables": snapshot(pg)}
    with private_output(work / EVIDENCE) as stream:
        stream.write(json.dumps(record, sort_keys=True).encode("ascii"))


def read_evidence(work):
    work = Path(work)
    raw = (work / EVIDENCE).read_bytes()
    if len(raw) > 4096:
        raise ValueError("Oversized fixture evidence")
    record = json.loads(raw)
    if (not isinstance(record, dict) or set(record) != {"schema", "archive_sha256", "attachment", "tables"}
            or type(record["schema"]) is not int or record["schema"] != 1
            or not isinstance(record["tables"], dict) or set(record["tables"]) != set(TABLES)
            or not all(isinstance(x, str) and re.fullmatch(r"[a-f0-9]{64}", x)
                       for x in [record["archive_sha256"], *record["tables"].values()])):
        raise ValueError("Invalid fixture evidence")
    member_name(record["attachment"])
    if digest(work / ARCHIVE) != record["archive_sha256"]:
        raise ValueError("Fixture archive changed")
    return record


def exercise(work, root, *, pg, cli, password_restore):
    """Caller proved the clone configuration; callbacks are scoped to it."""
    work, root = Path(work), Path(root)
    if root != work / "core-first-activation" or root.resolve(strict=True) != root:
        raise ValueError("Unexpected isolated clone directory")
    evidence = read_evidence(work)
    archive = root / ARCHIVE
    # Copy only the exact tested, complete native archive.
    with (work / ARCHIVE).open("rb") as source, archive.open("xb") as target:
        shutil.copyfileobj(source, target)
    if digest(archive) != evidence["archive_sha256"]:
        raise ValueError("Cloned archive changed")
    sealed = copy_encrypted(work, root)
    attachment = root / "storage" / evidence["attachment"]

    def has_attachment():
        return (not attachment.is_symlink() and attachment.is_file()
                and attachment.resolve(strict=True) == attachment and attachment.read_bytes() == PAYLOAD)

    def invalidate_clone():
        if not has_attachment():
            raise ValueError("Unexpected cloned attachment")
        changed = pg("WITH changed AS (UPDATE public.departments SET title='cf-restore-sentinel' "
                     "WHERE title='Переименованный корпус' RETURNING id) SELECT count(*) FROM changed")
        if changed.strip() != b"1":
            raise ValueError("Synthetic department mutation did not affect exactly one row")
        attachment.unlink()
        modified = snapshot(pg)
        if modified["departments"] == evidence["tables"]["departments"]:
            raise ValueError("Restore fixture was not changed")
        return modified

    def unchanged():
        if snapshot(pg) != modified or attachment.exists() or attachment.is_symlink():
            raise ValueError("Rejected restore changed the clone")

    def recovered():
        if snapshot(pg) != evidence["tables"] or not has_attachment():
            raise ValueError("Native restore did not recover expected database and attachment bytes")

    modified = invalidate_clone()
    bad = root / "invalid-restore.nbdata"
    with bad.open("xb") as stream:
        stream.write(b"not a native backup")
    rejected = cli("restore", str(bad), expected=None)
    if rejected.returncode == 0:
        print("CF-02 GAP: malformed native restore returned exit zero; verify actual restored state")
    unchanged()
    refused = cli("restore", str(sealed), expected=None)
    print(f"CF-02 OBSERVED: restore of password backup without password exit={refused.returncode}")
    unchanged()
    password_restore(wrong=True)
    unchanged()
    password_restore(wrong=False)
    recovered()
    print("CF-02: native manager rejected wrong password and recovered four tables and attachment with correct password")

    # Force another real recovery: the earlier success may not satisfy the CLI test.
    modified = invalidate_clone()
    cli("restore", str(archive))
    recovered()
    print("CF-02: offline native restore recovered synthetic database and attachment; corrupt archive left clone unchanged")
