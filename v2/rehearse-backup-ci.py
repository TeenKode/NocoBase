"""CI-only restore rehearsal using the existing disposable native PostgreSQL.

Never executes on a user installation. The stopped synthetic CI database is
read only. A random rehearsal database is created, verified and removed.
No real school data, no application version switch or database rename.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import uuid

SOURCE = "otkrytie_v2_ci"
ROLE = SOURCE
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": "/root"}
SPEC = importlib.util.spec_from_file_location("updater", Path(__file__).with_name("update-v2.py"))
updater = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(updater)

# Use ordered row hashes rather than exporting row contents. This deliberately
# scans the small synthetic CI database, not a production-sized database.
INVENTORY = r"""
BEGIN READ ONLY;
SELECT format(
 'SELECT %L, count(*), md5(coalesce(string_agg(md5(to_jsonb(t)::text), '''' ORDER BY md5(to_jsonb(t)::text)), '''')) FROM %I.%I t;',
 schemaname || '.' || tablename, schemaname, tablename)
FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema')
ORDER BY schemaname, tablename
\gexec
SELECT format('SELECT %L, last_value, is_called FROM %I.%I;',
 schemaname || '.' || sequencename, schemaname, sequencename)
FROM pg_sequences WHERE schemaname NOT IN ('pg_catalog','information_schema')
ORDER BY schemaname, sequencename
\gexec
COMMIT;
"""


def pg(*args, stdin=None, stdout=subprocess.PIPE):
    return subprocess.run(["runuser", "-u", "postgres", "--", *args],
                          env=ENV, stdin=stdin, stdout=stdout,
                          stderr=subprocess.PIPE, timeout=300, check=True).stdout


def schema(db):
    raw = pg("pg_dump", "--schema-only", "--no-owner", "--no-privileges", "--dbname=" + db)
    # Recent PostgreSQL versions generate a random psql restrict key per dump.
    return b"\n".join(line for line in raw.splitlines()
                      if not re.fullmatch(rb"\\(?:un)?restrict [A-Za-z0-9]+", line))


def inventory(db, work):
    with (work / "inventory.sql").open("rb") as query:
        return pg("psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-d", db, stdin=query)


def rehearsal(work):
    operation = uuid.uuid4().hex
    target = "otkrytie_rehearsal_" + operation[:16]
    if not re.fullmatch(r"otkrytie_rehearsal_[0-9a-f]{16}", target):
        raise ValueError("Invalid rehearsal name")
    marker = {"schema": 1, "operation": operation, "previous": "0.1.0",
              "target": "0.1.2", "phase": "isolated",
              "old_config_sha256": "a"*64, "new_config_sha256": "b"*64}
    backup = work / "backup"
    backup.mkdir(mode=0o700)
    (backup / "operation-id").write_text(operation + "\n", encoding="ascii")
    (work / "inventory.sql").write_text(INVENTORY, encoding="utf-8")
    # Reject an accidental rehearsal while the source still has clients.
    sessions = pg("psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", "postgres",
                  "-c", "SELECT count(*) FROM pg_stat_activity WHERE datname='otkrytie_v2_ci'")
    if sessions.strip() != b"0":
        raise ValueError("Synthetic source still has active sessions")
    print("Backup rehearsal: inspect stopped synthetic source", flush=True)
    original_schema = schema(SOURCE)
    original_inventory = inventory(SOURCE, work)
    if not original_schema or not original_inventory:
        raise ValueError("Empty source evidence")
    with (backup / "database.dump").open("xb") as out:
        pg("pg_dump", "-Fc", "--no-owner", "--no-privileges", "--dbname=" + SOURCE, stdout=out)
        out.flush()
        os.fsync(out.fileno())
    # Synthetic attachments, including Cyrillic filename and binary payload.
    # Do not copy or disclose any real application's attachments.
    storage = work / "storage"
    storage.mkdir()
    fixtures = {"пример.txt": "Проверка восстановления\n".encode(),
                "nested/data.bin": bytes(range(256))}
    for name, data in fixtures.items():
        path = storage / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    with tarfile.open(backup / "storage.tar", "x") as archive:
        archive.add(storage, arcname="storage")
    with (backup / "storage.tar").open("rb") as archive:
        os.fsync(archive.fileno())
    updater.sync_directory(backup)
    updater.seal_backup(backup, marker)
    updater.verify_backup(backup, marker)
    updater.validate_storage_archive(backup / "storage.tar")
    created = False
    try:
        print("Backup rehearsal: restore into unique temporary database", flush=True)
        pg("createdb", "--template=template0", "--encoding=UTF8", "--owner=" + ROLE, target)
        created = True
        with (backup / "database.dump").open("rb") as archive:
            pg("pg_restore", "--exit-on-error", "--single-transaction", "--no-owner",
               "--no-privileges", "--role=" + ROLE, "--dbname=" + target, stdin=archive)
        print("Backup rehearsal: compare schema, records and sequences", flush=True)
        if schema(target) != original_schema:
            raise ValueError("Rehearsal schema mismatch")
        if inventory(target, work) != original_inventory:
            raise ValueError("Rehearsal record or sequence mismatch")
        restored = work / "restored"
        restored.mkdir()
        with tarfile.open(backup / "storage.tar", "r:") as archive:
            for member in archive.getmembers():
                if not (member.isfile() or member.isdir()):
                    raise ValueError("Unsupported synthetic archive member")
            archive.extractall(restored, filter="data")
        actual = {str(path.relative_to(restored / "storage")): path.read_bytes()
                  for path in (restored / "storage").rglob("*") if path.is_file()}
        if actual != fixtures:
            raise ValueError("Rehearsal attachment mismatch")
        if schema(SOURCE) != original_schema or inventory(SOURCE, work) != original_inventory:
            raise ValueError("Source database changed during rehearsal")
    finally:
        if created:
            pg("dropdb", target)
    # Recheck the backup itself after rehearsal.
    updater.verify_backup(backup, marker)


def main():
    if (os.geteuid() != 0 or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("Disposable native GitHub runner only")
    os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix=".otkrytie-rehearsal-", dir="/root") as directory:
            rehearsal(Path(directory))
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError):
        raise SystemExit("Native backup rehearsal failed; no source database replacement") from None
    print("Verified native backup rehearsal: schema, row fingerprints, sequences, synthetic attachments and unchanged source", flush=True)


if __name__ == "__main__":
    main()
