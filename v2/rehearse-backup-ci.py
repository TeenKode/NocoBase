"""CI-only restore rehearsal using the existing disposable native PostgreSQL.

Never executes on a user installation. The stopped synthetic CI database is
read only. A random rehearsal database is created, verified and removed.
No real school data or application version switch. Separate synthetic fixture
DBs exercise real rename/reconciliation after injected journal interruptions.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import uuid
from contextlib import redirect_stdout
from unittest.mock import patch

import period_restore_ci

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


def rehearsal(work, *, source=SOURCE, verify_restored=None):
    source = period_restore_ci.validate_rehearsal_source(source, verify_restored)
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
    owner = pg("psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", "postgres",
               "-c", f"SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='{source}'")
    if owner.strip() != ROLE.encode("ascii"):
        raise ValueError("Unexpected rehearsal source database owner")
    sessions = pg("psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", "postgres",
                  "-c", f"SELECT count(*) FROM pg_stat_activity WHERE datname='{source}'")
    if sessions.strip() != b"0":
        raise ValueError("Synthetic source still has active sessions")
    print("Backup rehearsal: inspect stopped synthetic source", flush=True)
    original_schema = schema(source)
    original_inventory = inventory(source, work)
    if not original_schema or not original_inventory:
        raise ValueError("Empty source evidence")
    with (backup / "database.dump").open("xb") as out:
        pg("pg_dump", "-Fc", "--no-owner", "--no-privileges", "--dbname=" + source, stdout=out)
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
        if source == SOURCE:
            # This fixed stock-tree witness runs only after the original
            # restore checks. The established source/callback admission
            # still forbids arbitrary callbacks for this primary source.
            import department_hierarchy_ci
            department_hierarchy_ci.verify_restored(pg, source, target, work, schema=schema, inventory=inventory)
        elif verify_restored is not None:
            verify_restored(source, target)
        if schema(source) != original_schema or inventory(source, work) != original_inventory:
            raise ValueError("Source database changed during rehearsal")
    finally:
        if created:
            pg("dropdb", target)
    # Recheck the backup itself after rehearsal.
    updater.verify_backup(backup, marker)



class InjectedInterruption(Exception):
    """Simulate loss of control after a mutation, before its durable ack."""


def require_disposable_restore_names():
    # Production updater uses fixed DB names. On the hosted runner only,
    # reserve those names after proving that none of them exists.
    names = pg("psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", "postgres", "-c",
               "SELECT datname FROM pg_database WHERE datname IN "
               "('otkrytie','otkrytie_restore','otkrytie_failed')")
    role = pg("psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", "postgres", "-c",
              "SELECT rolname FROM pg_roles WHERE rolname='otkrytie'")
    if names.strip() or role.strip():
        raise ValueError("Fixed restore fixture names already exist")


def cleanup_restore_fixture():
    # Only databases owned by the newly created fixture role may be removed.
    # Never force-drop, terminate sessions, or delete unknown resources.
    rows = pg("psql", "-XAt", "-F", "|", "-v", "ON_ERROR_STOP=1", "-d", "postgres", "-c",
              "SELECT datname, pg_get_userbyid(datdba) FROM pg_database WHERE datname IN "
              "('otkrytie','otkrytie_restore','otkrytie_failed')")
    names = []
    for row in rows.decode("ascii").splitlines():
        name, sep, owner = row.partition("|")
        if not sep or name not in updater.RESTORE_DATABASES or owner != "otkrytie":
            raise ValueError("Unknown restore fixture database; cleanup refused")
        names.append(name)
    for name in names:
        pg("dropdb", name)
    pg("dropuser", "otkrytie")


def interruption_scenario(work, failure_phase, boundary, expected_first):
    work.mkdir(mode=0o700)
    etc, data, backup = (work / name for name in ("etc", "data", "backup"))
    for directory in (etc, data, backup):
        directory.mkdir(mode=0o700)
    storage = data / "storage"
    storage.mkdir()
    original = b"original synthetic attachment\n"
    changed = b"changed synthetic attachment\n"
    (storage / "example.txt").write_bytes(original)
    require_disposable_restore_names()
    pg("createuser", "--no-login", "--no-superuser", "--no-createdb", "--no-createrole", "otkrytie")
    try:
        pg("createdb", "--template=template0", "--encoding=UTF8", "--owner=otkrytie", "otkrytie")
        pg("psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", "otkrytie", "-c",
           "SET ROLE otkrytie; CREATE TABLE fixture (id integer PRIMARY KEY, value text); "
           "INSERT INTO fixture VALUES (1,'original');")
        with patch.object(updater, "ETC", etc), patch.object(updater, "DATA", data):
            store = updater.OperationStore(etc)
            operation = store.begin("0.1.0", "0.1.2", b"old", b"new")
            (backup / "operation-id").write_text(operation + "\n", encoding="ascii")
            store.advance(operation, "prepared", "isolated")
            updater.backup(backup)
            updater.seal_backup(backup, store.read())
            store.advance(operation, "isolated", "backed_up")
            store.advance(operation, "backed_up", "migrating")
            pg("psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", "otkrytie", "-c",
               "UPDATE fixture SET value='changed' WHERE id=1")
            (storage / "example.txt").write_bytes(changed)
            store.advance(operation, "migrating", "rolling_back")
            real_advance = updater.advance_restore
            def interrupt(directory, marker, expected, phase):
                if phase == failure_phase and boundary == "before":
                    raise InjectedInterruption(phase)
                result = real_advance(directory, marker, expected, phase)
                if phase == failure_phase and boundary == "after":
                    raise InjectedInterruption(phase)
                return result
            with patch.object(updater, "advance_restore", side_effect=interrupt):
                try:
                    updater.restore(backup)
                except InjectedInterruption:
                    pass
                else:
                    raise ValueError("Expected restore interruption did not occur")
            store.advance(operation, "rolling_back", "rollback_failed")
            marker = store.read()
            captured = updater.read_restore_identity(backup, marker)
            actions = []
            for _ in range(len(updater.RESTORE_RECONCILIATION) + 1):
                updater.verify_backup(backup, marker)
                progress = updater.restore_state(backup, marker)
                resources = updater.inspect_restore_resources(backup, marker)
                plan = updater.plan_restore_reconciliation(
                    marker, integrity="verified",
                    progress={"availability": "available", "phase": progress["phase"]},
                    resources=resources, installed="0.1.0", active="0.1.0",
                    gateway_matches=["previous_blocked"])
                action = plan["next_step"]
                if plan["assessment"] != "explicit_reconciliation_candidate" or action is None:
                    raise ValueError("Interrupted restore evidence was not reconciled")
                actions.append(action)
                result = updater.apply_restore_reconciliation_step(backup, marker, progress, resources, action)
                if result.get("next_step") == "complete_rollback":
                    break
            else:
                raise ValueError("Restore reconciliation did not terminate")
            if actions[0] != expected_first or len(actions) != len(set(actions)):
                raise ValueError("Unexpected or repeated reconciliation action")
            if actions[-1] != "verify_rollback_start_readiness":
                raise ValueError("Restore readiness was not verified")
            if updater.restore_state(backup, marker)["phase"] != "complete":
                raise ValueError("Restore journal incomplete")
            if store.read() != marker:
                raise ValueError("Reconciliation modified the operation marker")
            if updater.read_restore_identity(backup, marker) != captured:
                raise ValueError("Reconciliation modified captured resource identities")
            observed = updater.observe_restore_resources(operation)
            if observed["databases"] != dict(zip(updater.RESTORE_DATABASES,
                    (captured["restored_database"], None, captured["old_database"]))):
                raise ValueError("Final database OIDs differ from captured identity")
            if observed["storage"] != {"live": captured["restored_storage"],
                    "failed": captured["old_storage"], "staged": None}:
                raise ValueError("Final storage identities differ from captured identity")
            actual = pg("psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", "otkrytie",
                        "-c", "SELECT id,value FROM fixture ORDER BY id")
            failed = pg("psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", "otkrytie_failed",
                        "-c", "SELECT id,value FROM fixture ORDER BY id")
            if actual.strip() != b"1|original" or failed.strip() != b"1|changed":
                raise ValueError("Reconciled database contents differ")
            if ((data / "storage/example.txt").read_bytes() != original
                    or (data / "storage.failed/example.txt").read_bytes() != changed
                    or (data.parent / (".otkrytie-restore-" + operation)).exists()):
                raise ValueError("Reconciled storage contents or staging differ")
            updater.verify_backup(backup, marker)
            print("Verified native restore interruption: " + boundary + " " + failure_phase, flush=True)
    finally:
        cleanup_restore_fixture()


def rehearse_interrupted_restore(work):
    for index, (phase, boundary, action) in enumerate((
            ("database_switch_pending", "before", "record_database_switch_intent"),
            ("database_switch_pending", "after", "switch_database"),
            ("database_switched", "before", "acknowledge_database_switch"),
            ("storage_move_pending", "after", "move_old_storage"),
            ("storage_moved", "before", "acknowledge_storage_move"),
            ("storage_install_pending", "after", "install_restored_storage"),
            ("storage_installed", "before", "acknowledge_storage_install"),
            ("complete", "before", "finalize_staging"))):
        interruption_scenario(work / ("interrupt-" + str(index)), phase, boundary, action)


def school_rehearsal(work, *, project_workbook):
    from period_migration_ci import DOMAIN_CATALOG, DOMAIN_CHECKS, check_catalog, table_snapshot
    import edu_class_ci
    import edu_form_readiness_ci
    import edu_graduation_roster_ci
    import edu_graduation_batch_ci
    import edu_transfer_rehearsal_ci
    import edu_transfer_workflow_ci
    import hr_assignment_ci
    import hr_workload_ci
    import hr_workload_change_ci
    import person_external_id_overlap_ci
    import pre_as_of_ci
    import pre_report_cell_ci
    import report_snapshot_ci
    import representation_evidence_ci
    import soc_meal_coverage_ci

    projection = None

    def verify_school_restored(source, target):
        nonlocal projection
        period_restore_ci.verify_restored(
            pg, source, target, names=DOMAIN_CHECKS, catalog_query=DOMAIN_CATALOG,
            check_catalog=check_catalog, snapshot=table_snapshot)
        period_restore_ci.verify_report_restored(pg, source, target)
        before_schema, before_inventory = schema(target), inventory(target, work)
        projection = pre_as_of_ci.verify_restored(pg, target, project_workbook=project_workbook)
        pre_report_cell_ci.verify_restored(pg, source, target)
        if project_workbook:
            from pre_review_xlsx_ci import verify_restored as verify_private_review_xlsx
            verify_private_review_xlsx(pg, source, target)
        edu_class_ci.verify_restored(pg, target)
        edu_form_readiness_ci.verify_restored(pg, target)
        edu_graduation_roster_ci.verify_restored(pg, source, target, work, schema=schema, inventory=inventory)
        edu_graduation_batch_ci.verify_restored(pg, source, target)
        edu_transfer_rehearsal_ci.verify_restored(pg, target)
        edu_transfer_workflow_ci.verify_restored(pg, source, target)
        hr_assignment_ci.verify_restored(pg, target)
        hr_workload_ci.verify_restored(pg, source, target, work, schema=schema, inventory=inventory)
        hr_workload_change_ci.verify_restored(pg, source, target)
        soc_meal_coverage_ci.verify_restored(pg, target)
        representation_evidence_ci.verify_restored(pg, source, target, work, schema=schema, inventory=inventory)
        hr_assignment_ci.verify_masked_backend(pg, target)
        report_snapshot_ci.verify_masked_backends(pg, target, project_workbook=project_workbook)
        person_external_id_overlap_ci.verify_independent_fixture(
            pg, target, work, schema=schema, inventory=inventory)
        if schema(target) != before_schema or inventory(target, work) != before_inventory:
            raise ValueError("School read-only commands changed restored snapshot")

    rehearsal(work, source=period_restore_ci.SOURCE, verify_restored=verify_school_restored)
    print("Verified offline restore of school lifecycle clone", flush=True)
    return projection


def main():
    if (os.geteuid() != 0 or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("Disposable native GitHub runner only")
    args = sys.argv[1:]
    if args not in ([], ["--period-lifecycle"], ["--period-lifecycle", "--pre-workbook"]):
        raise SystemExit("Unexpected rehearsal mode")
    os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix=".otkrytie-rehearsal-", dir="/root") as directory:
            work = Path(directory)
            if args:
                if args[-1] == "--pre-workbook":
                    from pre_workbook_ci import checked_rows
                    # The parent captures stdout, never the receipts or selectors.
                    # No projection leaves this process before restore checks finish.
                    with redirect_stdout(sys.stderr):
                        projected = checked_rows(school_rehearsal(work, project_workbook=True))
                    print(json.dumps(projected, sort_keys=True))
                else:
                    school_rehearsal(work, project_workbook=False)
                return
            rehearsal(work)
            original_schema = schema(SOURCE)
            original_inventory = inventory(SOURCE, work)
            rehearse_interrupted_restore(work)
            if schema(SOURCE) != original_schema or inventory(SOURCE, work) != original_inventory:
                raise ValueError("Synthetic NocoBase source changed during interrupted restore rehearsal")
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError):
        raise SystemExit("Native backup or interrupted restore rehearsal failed; inspect synthetic fixture") from None
    print("Verified native backup rehearsal: schema, row fingerprints, sequences, synthetic attachments and unchanged source", flush=True)
    print("Verified interrupted restore with real PostgreSQL renames and directory identities; no application startup", flush=True)


if __name__ == "__main__":
    main()
