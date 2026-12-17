"""Run the production admission helper against a disposable clone of the real CI school schema.

This is a GitHub-hosted runner fixture only. The source database contains synthetic
NocoBase records; all mutations target a fresh clone with fixed names and a disposable
unprivileged owner. No application service or gateway is started.
"""
import os
from pathlib import Path
import subprocess
import sys

from domain_period_inventory import REPORT_PAIR, REPORT_REFS, REPORT_SELECTIONS
import report_selection_ci as report_links
from period_migration_ci import DOMAIN_CATALOG as CATALOG, DOMAIN_CHECKS, check_catalog, table_snapshot
import period_migration_admission as admission

SOURCE_DB = "otkrytie_v2_ci"
TARGET_DB = "otkrytie"
TARGET_ROLE = "otkrytie"
UNIT = "otkrytie-ci-period-admission.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT


def run(args, *, timeout=150):
    result = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError("Disposable period admission command failed: " + args[0])
    return result.stdout


def psql(database, sql):
    return run([
        "/usr/sbin/runuser", "-u", "postgres", "--", "/usr/bin/psql",
        "-XqAt", "-v", "ON_ERROR_STOP=1", "--dbname=" + database, "-c", sql,
    ])


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main(work):
    if (os.environ.get("GITHUB_ACTIONS"), os.environ.get("RUNNER_ENVIRONMENT")) != (
            "true", "github-hosted") or os.geteuid() != 0:
        raise ValueError("Disposable privileged GitHub runner only")
    work = Path(work).resolve(strict=True)
    if work.parent != Path("/opt") or not work.name.startswith("otkrytie-v2-ci.") or Path.cwd() != work / "app":
        raise ValueError("Unexpected synthetic NocoBase work directory")
    for port in (13000, 13002):
        if run(["/usr/bin/ss", "-H", "-ltn", f"sport = :{port}"]).strip():
            raise ValueError("NocoBase listeners must be stopped before offline admission")
    require(psql("postgres", "SELECT EXISTS(SELECT FROM pg_database WHERE datname='otkrytie_v2_ci');").strip() == b"t",
            "Synthetic source database is missing")
    require(psql("postgres", "SELECT EXISTS(SELECT FROM pg_database WHERE datname='otkrytie') OR "
                             "EXISTS(SELECT FROM pg_roles WHERE rolname='otkrytie');").strip() == b"f",
            "Refusing to touch a pre-existing fixed database or role")
    if UNIT_PATH.exists() or UNIT_PATH.is_symlink():
        raise ValueError("Refusing to replace a pre-existing systemd unit")

    role_created = False
    database_created = False
    unit_created = False
    try:
        psql("postgres", "CREATE ROLE otkrytie LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                         "NOREPLICATION NOBYPASSRLS;")
        role_created = True
        run([
            "/usr/sbin/runuser", "-u", "postgres", "--", "/usr/bin/createdb",
            "--template=" + SOURCE_DB, "--owner=" + TARGET_ROLE, "--encoding=UTF8", TARGET_DB,
        ])
        database_created = True
        psql(TARGET_DB, """DO $owner$
        DECLARE item record;
        BEGIN
            FOR item IN SELECT schemaname, tablename FROM pg_tables WHERE schemaname='public'
            LOOP
                EXECUTE format('ALTER TABLE %I.%I OWNER TO otkrytie',
                               item.schemaname, item.tablename);
            END LOOP;
        END;
        $owner$;""")
        source_snapshot = table_snapshot(lambda sql: psql(SOURCE_DB, sql))
        before = table_snapshot(lambda sql: psql(TARGET_DB, sql))
        require(before == source_snapshot, "Synthetic clone rows differ from the NocoBase source")
        check_catalog(psql(TARGET_DB, CATALOG), ())
        source_report = psql(SOURCE_DB, report_links.CATALOG)
        expected_report = report_links.constraint_definitions(source_report)
        source_report_rows = report_links.report_snapshot(lambda sql: psql(SOURCE_DB, sql))
        require(report_links.report_snapshot(lambda sql: psql(TARGET_DB, sql)) == source_report_rows,
                "Report link/parent rows differ before offline admission")
        # The HTTPS source fixture was guarded to test actual API errors.
        # Rehearse first physical admission on the cloned *native* shape,
        # dropping only the exact three constraints in this fresh clone.
        exact = tuple(name for _, _, name in REPORT_REFS) + (REPORT_PAIR,)
        removals = ', '.join(f'DROP CONSTRAINT "{name}"' for name in exact)
        psql(TARGET_DB, f'ALTER TABLE public."{REPORT_SELECTIONS}" {removals};')
        require(psql(TARGET_DB, report_links.CATALOG) == b'', "Report template was not reset in disposable clone")

        fd = os.open(UNIT_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o644)
        unit_created = True
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write("""[Unit]
Description=Disposable offline period admission state fixture
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/true
""")
            stream.flush()
            os.fsync(stream.fileno())
        run(["/usr/bin/systemctl", "daemon-reload"])
        admission.SERVICE = UNIT

        require(admission.execute() is True, "Native apply/verify did not complete")
        installed = psql(TARGET_DB, CATALOG)
        check_catalog(installed, DOMAIN_CHECKS)
        installed_report = psql(TARGET_DB, report_links.CATALOG)
        require(report_links.constraint_definitions(installed_report) == expected_report,
                "Actual offline admission differs from verified report definitions")
        require(table_snapshot(lambda sql: psql(TARGET_DB, sql)) == before,
                "Native admission changed synthetic school records")
        require(admission.execute(verify_only=True) is True, "Independent verify-only failed")
        require(admission.execute() is True, "Idempotent repeat admission failed")
        require(psql(TARGET_DB, CATALOG) == installed,
                "Repeated admission changed constraint OIDs or definitions")
        require(table_snapshot(lambda sql: psql(TARGET_DB, sql)) == before,
                "Repeated admission changed synthetic school records")
        require(table_snapshot(lambda sql: psql(SOURCE_DB, sql)) == source_snapshot,
                "Admission changed the original NocoBase CI database")
        require(psql(TARGET_DB, report_links.CATALOG) == installed_report
                and psql(SOURCE_DB, report_links.CATALOG) == source_report
                and report_links.report_snapshot(lambda sql: psql(TARGET_DB, sql)) == source_report_rows
                and report_links.report_snapshot(lambda sql: psql(SOURCE_DB, sql)) == source_report_rows,
                "Actual offline admission changed original report data or repeated FK identities")
        print(f"Native offline admission: actual NocoBase schema, {len(DOMAIN_CHECKS)} CHECKs and report links/pair, "
              "systemd stopped-state gate, unchanged rows/OIDs and repeat verified")
    finally:
        if unit_created:
            subprocess.run(["/usr/bin/systemctl", "stop", UNIT], capture_output=True, timeout=30)
            UNIT_PATH.unlink(missing_ok=True)
            subprocess.run(["/usr/bin/systemctl", "daemon-reload"], capture_output=True, timeout=30)
        if database_created:
            run(["/usr/sbin/runuser", "-u", "postgres", "--", "/usr/bin/dropdb", "--if-exists", TARGET_DB])
        if role_created:
            psql("postgres", "DROP ROLE otkrytie;")


if __name__ == "__main__":
    main(sys.argv[1])
