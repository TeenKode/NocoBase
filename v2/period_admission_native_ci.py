"""Hosted-runner-only rehearsal of exact offline admission SQL, never production.

Uses the fixed production-shaped database and role names only if both are absent.
Does not simulate that systemd/gateway/backup orchestration has been verified.
"""
import os
import subprocess
import time

from domain_period_inventory import PERIOD_TABLES, REPORT_PAIR, REPORT_REFS, REPORT_SELECTIONS, validate_inventory, validate_report_inventory
from report_selection_ci import CATALOG as REPORT_CATALOG, constraint_definitions, report_snapshot
from period_migration_admission import HERE, PSQL, SENTINEL, scoped_sql
from period_migration_ci import DOMAIN_CATALOG as CATALOG, DOMAIN_CHECKS, PEOPLE_LINKS, check_catalog, table_snapshot

TARGET = ['sudo', '-n', *PSQL[:-1], '-v', 'VERBOSITY=verbose', PSQL[-1]]
ADMIN = TARGET[:-1] + ['--dbname=postgres']


def run(sql, *, admin=False, expected=None):
    result = subprocess.run(ADMIN if admin else TARGET, input=sql.encode(),
                            capture_output=True, timeout=190, check=False)
    if expected is not None:
        if isinstance(expected, tuple):
            state, message = expected
            matched = f'ERROR:  {state}:'.encode() in result.stderr and message.encode() in result.stderr
        else:
            matched = expected.encode() in result.stderr
        if result.returncode != 3 or not matched:
            raise RuntimeError('Expected precise synthetic admission refusal: ' + str(expected))
        if SENTINEL in result.stdout:
            raise RuntimeError('Refusal returned a success sentinel')
        return result.stdout
    if result.returncode != 0:
        raise RuntimeError('Synthetic PostgreSQL admission command failed')
    return result.stdout


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def fixture_sql():
    setup = ['SET ROLE otkrytie;']
    for name in PERIOD_TABLES:
        other = dict(PEOPLE_LINKS).get(name)
        fields = f', "personId" bigint, "{other}" bigint' if other else ''
        ids = ', 101, 102' if other else ''
        empty = ', NULL, NULL' if other else ''
        setup.extend([f'CREATE TABLE public."{name}" ("startsOn" date, "endsBefore" date{fields});',
                      f"""INSERT INTO public."{name}" VALUES (DATE '2026-09-01', DATE '2027-01-11'{ids}),
                          (NULL, NULL{empty});"""])
    setup.extend([
        'CREATE TABLE public."schoolReportDrafts" (id bigint PRIMARY KEY);',
        'CREATE TABLE public."schoolReportFormVersions" (id bigint PRIMARY KEY);',
        f'CREATE TABLE public."{REPORT_SELECTIONS}" (id bigint PRIMARY KEY, "draftId" bigint NOT NULL, '
        '"formDefinitionId" bigint NOT NULL);',
        'INSERT INTO public."schoolReportDrafts" VALUES (101),(102);',
        'INSERT INTO public."schoolReportFormVersions" VALUES (901),(902);',
        f'INSERT INTO public."{REPORT_SELECTIONS}" VALUES (501,101,901),(502,101,902),(503,102,901);',
    ])
    return '\n'.join(setup)


def exercise():
    require(os.environ.get('GITHUB_ACTIONS') == 'true'
            and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted',
            'Only the disposable hosted runner is supported')
    validate_inventory(HERE / 'school-model.py')
    validate_report_inventory(HERE / 'school-model.py')
    require(run("SELECT current_setting('server_version_num')::integer BETWEEN 170000 AND 179999;", admin=True) == b't\n',
            'Expected native PostgreSQL 17')
    require(run("SELECT EXISTS(SELECT FROM pg_database WHERE datname='otkrytie') OR "
                "EXISTS(SELECT FROM pg_roles WHERE rolname='otkrytie');", admin=True) == b'f\n',
            'Refusing to touch an existing database or role')
    role_created = db_created = False
    try:
        run('CREATE ROLE otkrytie LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;', admin=True)
        role_created = True
        run("CREATE DATABASE otkrytie OWNER otkrytie TEMPLATE template0 ENCODING 'UTF8';", admin=True)
        db_created = True
        run(fixture_sql())
        baseline = table_snapshot(run)
        empty = run(CATALOG)
        check_catalog(empty, ())
        report_empty = run(REPORT_CATALOG)
        report_base = report_snapshot(run)
        require(report_empty == b'', 'Fixture must not have foreign keys before admission')
        apply = scoped_sql(verify_only=False)
        verify = scoped_sql(verify_only=True)

        def unchanged():
            require(run(CATALOG) == empty and table_snapshot(run) == baseline
                    and run(REPORT_CATALOG) == report_empty and report_snapshot(run) == report_base,
                    'Rejected admission modified synthetic data or catalog')

        run(verify, expected='Missing required constraint "ck_school_period"')
        unchanged()
        run(verify, admin=True, expected='Unexpected period migration database or PostgreSQL version')
        unchanged()

        run('ALTER DATABASE otkrytie OWNER TO postgres;', admin=True)
        try:
            run(apply, expected='Unexpected period migration database owner')
            unchanged()
        finally:
            run('ALTER DATABASE otkrytie OWNER TO otkrytie;', admin=True)

        run('ALTER ROLE otkrytie CREATEROLE;', admin=True)
        try:
            run(apply, expected='Unexpected period migration database owner')
            unchanged()
        finally:
            run('ALTER ROLE otkrytie NOCREATEROLE;', admin=True)

        run('GRANT pg_read_all_data TO otkrytie;', admin=True)
        try:
            run(apply, expected='Unexpected period migration database owner')
            unchanged()
        finally:
            run('REVOKE pg_read_all_data FROM otkrytie;', admin=True)

        # Real independent client, held open by stdin; no backend termination.
        with subprocess.Popen(TARGET, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as client:
            try:
                client.stdin.write(b"SET application_name='otkrytie_period_admission_ci';\n")
                client.stdin.flush()
                for _ in range(50):
                    if run("SELECT count(*) FROM pg_stat_activity WHERE datname='otkrytie' "
                           "AND application_name='otkrytie_period_admission_ci';", admin=True) == b'1\n':
                        break
                    time.sleep(0.1)
                else:
                    raise RuntimeError('Synthetic client was not observed')
                run(apply, expected='Period migration database has active clients')
                # Check after the client has closed, before successful apply.
            finally:
                client.stdin.close()
                try:
                    client.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    client.kill()
                    client.wait(timeout=5)
                    raise
        unchanged()
        # A bad legacy link in the last table must roll back ALL newly
        # installed constraints, not clean the old row or leave partial DDL.
        run('SET ROLE otkrytie; UPDATE public."schoolRepresentationPeriods" '
            'SET "representativeId"="personId" WHERE "personId"=101;')
        invalid = table_snapshot(run)
        require(invalid != baseline, 'Missing invalid synthetic link')
        run(apply, expected='ck_school_distinct_people')
        require(run(CATALOG) == empty and table_snapshot(run) == invalid,
                'Invalid link was modified or left partial DDL')
        # Only this known synthetic test row is put back by the harness.
        run('SET ROLE otkrytie; UPDATE public."schoolRepresentationPeriods" '
            'SET "representativeId"=102 WHERE "personId"=101;')
        unchanged()
        # Second FK and pair are late checks: neither failure may leave
        # earlier period/person checks or the first FK installed.
        alter = f'SET ROLE otkrytie; ALTER TABLE public."{REPORT_SELECTIONS}" '
        wrong = REPORT_REFS[1][2]
        target = 'FOREIGN KEY ("formDefinitionId") REFERENCES public."schoolReportFormVersions"(id)'
        for definition in ('CHECK (true)', target + ' ON DELETE CASCADE', target + ' ON DELETE RESTRICT NOT VALID'):
            run(alter + f'ADD CONSTRAINT {wrong} {definition};')
            conflict = run(REPORT_CATALOG)
            run(apply, expected='Unknown or unvalidated report foreign key: ' + wrong)
            require(run(REPORT_CATALOG) == conflict and run(CATALOG) == empty
                    and table_snapshot(run) == baseline and report_snapshot(run) == report_base,
                    'Conflicting report constraint left partial changes')
            run(alter + f'DROP CONSTRAINT {wrong};')
            unchanged()
        run(alter + f'ADD CONSTRAINT {REPORT_PAIR} CHECK (true);')
        conflict = run(REPORT_CATALOG)
        run(apply, expected='Unknown or unvalidated report pair constraint: ' + REPORT_PAIR)
        require(run(REPORT_CATALOG) == conflict and run(CATALOG) == empty
                and table_snapshot(run) == baseline and report_snapshot(run) == report_base,
                'Conflicting report pair left partial changes')
        run(alter + f'DROP CONSTRAINT {REPORT_PAIR};')
        unchanged()
        change = f'SET ROLE otkrytie; UPDATE public."{REPORT_SELECTIONS}" SET '
        for key, invalid, original, state, name in (
            ('formDefinitionId', 999, 902, '23503', wrong),
            ('formDefinitionId', 901, 902, '23505', REPORT_PAIR),
        ):
            run(change + f'"{key}"={invalid} WHERE id=502;')
            invalid_rows = report_snapshot(run)
            require(invalid_rows != report_base, 'Missing report conflict fixture')
            run(apply, expected=(state, name))
            require(run(CATALOG) == empty and run(REPORT_CATALOG) == report_empty
                    and report_snapshot(run) == invalid_rows and table_snapshot(run) == baseline,
                    'Invalid report link was repaired or left partial DDL')
            run(change + f'"{key}"={original} WHERE id=502;')
            unchanged()
        require(run(apply) == SENTINEL, 'Missing apply sentinel')
        installed = run(CATALOG)
        check_catalog(installed, DOMAIN_CHECKS)
        installed_report = run(REPORT_CATALOG)
        constraint_definitions(installed_report)
        for sql in (verify, apply, verify):
            require(run(sql) == SENTINEL, 'Missing repeat/verification sentinel')
            require(run(CATALOG) == installed and table_snapshot(run) == baseline
                    and run(REPORT_CATALOG) == installed_report and report_snapshot(run) == report_base,
                    'Admission changed records or constraint identities')
        print(f'Offline admission SQL: {len(DOMAIN_CHECKS)} period/person checks, report physical FKs and pair identity; atomic refusal and repeat verified')
    finally:
        if db_created:
            run('DROP DATABASE otkrytie;', admin=True)
        if role_created:
            run('DROP ROLE otkrytie;', admin=True)


if __name__ == '__main__':
    exercise()
