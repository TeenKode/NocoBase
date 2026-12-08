"""CF-02: verify native restore on the isolated CF-03 clone, never the source."""
import hashlib
import json
from pathlib import Path
import re
import shutil

from backup_attachment_ci import PAYLOAD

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


def save_evidence(work, member, pg):
    work = Path(work)
    archive = work / ARCHIVE
    record = {"schema": 1, "archive_sha256": digest(archive),
              "attachment": member_name(member), "tables": snapshot(pg)}
    with (work / EVIDENCE).open("x", encoding="ascii") as stream:
        json.dump(record, stream, sort_keys=True)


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


def exercise(work, root, *, pg, cli):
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
    storage = root / "storage"
    attachment = storage / evidence["attachment"]
    if attachment.is_symlink() or attachment.resolve(strict=True) != attachment or attachment.read_bytes() != PAYLOAD:
        raise ValueError("Unexpected cloned attachment")
    # Modify only known synthetic data inside the clone; no source writes.
    changed = pg("WITH changed AS (UPDATE public.departments SET title='cf-restore-sentinel' WHERE title='Переименованный корпус' RETURNING id) SELECT count(*) FROM changed")
    if changed.strip() != b"1":
        raise ValueError("Synthetic department mutation did not affect exactly one row")
    attachment.unlink()
    modified = snapshot(pg)
    if modified["departments"] == evidence["tables"]["departments"]:
        raise ValueError("Restore fixture was not changed")
    bad = root / "invalid-restore.nbdata"
    bad.write_bytes(b"not a native backup")
    rejected = cli("restore", str(bad), expected=None)
    if rejected.returncode == 0:
        print("CF-02 GAP: malformed native restore returned exit zero; verify actual restored state")
    if snapshot(pg) != modified or attachment.exists():
        raise ValueError("Invalid archive changed the clone")
    encrypted = work / "cf02-encrypted.nbdata"
    if encrypted.is_file():
        sealed = root / encrypted.name
        shutil.copyfile(encrypted, sealed)
        refused = cli("restore", str(sealed), expected=None)
        print(f"CF-02 OBSERVED: restore of password backup without password exit={refused.returncode}")
        if snapshot(pg) != modified or attachment.exists():
            raise ValueError("Password backup was restored without a password")
    cli("restore", str(archive))
    # Native tolerant restore may swallow errors. Exit 0 is not evidence.
    if snapshot(pg) != evidence["tables"] or attachment.is_symlink() or not attachment.is_file() or attachment.read_bytes() != PAYLOAD:
        raise ValueError("Native restore did not recover expected database and attachment bytes")
    print("CF-02: offline native restore recovered synthetic database and attachment; corrupt archive left clone unchanged")
