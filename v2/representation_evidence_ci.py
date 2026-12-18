"""CORE-02 evidence on the native restore and independent synthetic PG fixtures."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

from period_restore_ci import RESTORED, SOURCE
from representation_restrict_ci import A, B, C, HISTORY


ROLE = 'otkrytie_v2_ci'
SCRIPTS = ('representation_evidence_as_of.py', 'representation_evidence_as_of.sql', 'pre_enrollment_as_of.py')
DAY = '2028-02-01'
START, END = DAY, '2028-02-11'
BASIS = 'private synthetic basis, never exported'
MISSING = 2**63 - 1
# These two exact representative IDs collide as JS Numbers; PostgreSQL must
# still count two. The exact queried subject also has a Number alias.
FIRST, SECOND = 9007199254772200, 9007199254772201
(MAIN, OTHER, FUTURE, EMPTY, PAST_PARTIAL, OPEN_END, OPEN_START, BOTH_NULL, EQUAL, REVERSED, INFINITE_START,
 INFINITE_END, NULL_BASIS, EMPTY_BASIS, BLANK_BASIS, NULL_REP, DANGLING_REP, SELF_REP, INVALID_REP,
 BAD_PAST, EXCESSIVE) = range(7_400_000_000_000_000_000, 7_400_000_000_000_000_021)


DDL = '''
CREATE TABLE public."schoolPeople"(id bigint PRIMARY KEY, title varchar(255) NOT NULL);
CREATE TABLE public."schoolRepresentationPeriods"(
    id bigint PRIMARY KEY, "personId" bigint, "representativeId" bigint,
    "startsOn" date, "endsBefore" date, "basisReference" varchar(255)
);
'''


def synthetic_fixture():
    people, periods = set(), []

    def person(key):
        people.add(key)

    def recorded(subject, rep=FIRST, start=START, end=END, basis=BASIS):
        person(subject)
        periods.append((len(periods) + 1, subject, rep, start, end, basis))

    person(0)  # Deliberately non-positive representative exists in the isolated malformed fixture.
    for key in (FIRST, SECOND, EMPTY, EXCESSIVE):
        person(key)

    recorded(MAIN)
    recorded(MAIN, start='2028-01-20', end='2028-02-10')
    recorded(MAIN, SECOND, start=DAY, end='2028-02-03')
    recorded(MAIN, SECOND, start='2028-01-15', end=DAY)  # Exact exclusive end.
    recorded(MAIN, SECOND, start='2028-02-03', end='2028-09-01')
    recorded(MAIN, None, start=None, end=DAY, basis=None)  # Definitely past despite missing facts.
    recorded(MAIN, MISSING, start='2029-01-01', end=None, basis=None)  # Definitely future at DAY.
    recorded(OTHER, start='infinity')  # Wrong represented ID, even though it aliases MAIN as Number.

    recorded(FUTURE, start='2028-02-02')
    recorded(PAST_PARTIAL, start=None, end=DAY)
    recorded(OPEN_END, end=None)
    recorded(OPEN_END)  # An incomplete relevant row suppresses otherwise qualifying counts.
    recorded(OPEN_START, start=None)
    recorded(BOTH_NULL, start=None, end=None)
    recorded(EQUAL, start='2028-02-02', end='2028-02-02')
    recorded(REVERSED, start='2028-02-02', end='2028-01-31')
    recorded(INFINITE_START, start='-infinity', end='2028-01-31')
    recorded(INFINITE_END, start='2028-02-02', end='infinity')
    for key, basis in ((NULL_BASIS, None), (EMPTY_BASIS, ''), (BLANK_BASIS, ' \t\n\r\u00a0\u2003\u3000')):
        recorded(key)
        recorded(key, basis=basis)  # One complete active row must not mask the gap.
    recorded(NULL_REP, rep=None)
    recorded(DANGLING_REP)
    recorded(DANGLING_REP, rep=MISSING)
    recorded(SELF_REP, rep=SELF_REP)
    recorded(INVALID_REP, rep=0)
    recorded(BAD_PAST, end=DAY, start='2028-01-01', basis=None)

    def values(rows):
        def literal(value):
            if value is None:
                return 'NULL'
            if type(value) is int:
                return str(value)
            return "'" + value.replace("'", "''") + "'"
        return ',\n'.join('(' + ','.join(literal(value) for value in row) + ')' for row in rows)

    return ('BEGIN; SET LOCAL ROLE ' + ROLE + ';' + DDL
            + 'INSERT INTO public."schoolPeople" VALUES\n'
            + values((key, 'private synthetic namesake') for key in sorted(people)) + ';\n'
            + 'INSERT INTO public."schoolRepresentationPeriods" VALUES\n' + values(periods) + ';\n'
            + f'INSERT INTO public."schoolRepresentationPeriods" '
              f"SELECT n+100,{EXCESSIVE},{FIRST},DATE '{START}',DATE '{END}','synthetic' "
              'FROM generate_series(1,10001) n;\nCOMMIT;').encode('utf-8')


NO_HISTORY = 'no_recorded_representation_history'
UNKNOWN = 'unknown_person'
HEALTHY_CASES = (
    ('native inclusive start', A, HISTORY['startsOn'], (1, 1)),
    ('native exclusive end', A, HISTORY['endsBefore'], (0, 0)),
    ('native before recorded history', A, '2026-08-31', NO_HISTORY),
    ('native reverse-only', B, HISTORY['startsOn'], NO_HISTORY),
    ('native removed unlinked namesake', C, HISTORY['startsOn'], UNKNOWN),
)
SYNTHETIC_CASES = (
    ('three periods, two representatives', MAIN, DAY, (3, 2)),
    ('complete historical zero', MAIN, '2028-09-01', (0, 0)),
    ('other subject', OTHER, DAY, 'invalid_representation_period'),
    ('future only', FUTURE, DAY, NO_HISTORY),
    ('no history', EMPTY, DAY, NO_HISTORY),
    ('outside partial history', PAST_PARTIAL, DAY, NO_HISTORY),
    ('past row with absent basis', BAD_PAST, DAY, NO_HISTORY),
    ('missing represented person', MISSING, DAY, UNKNOWN),
    ('inventory cap', EXCESSIVE, DAY, 'representation_inventory_limit'),
    *[(label, key, DAY, 'incomplete_representation_period') for label, key in (
        ('unknown end', OPEN_END), ('unknown start', OPEN_START), ('both dates absent', BOTH_NULL))],
    *[(label, key, DAY, 'invalid_representation_period') for label, key in (
        ('equal dates', EQUAL), ('reversed dates', REVERSED), ('infinite start', INFINITE_START),
        ('infinite end', INFINITE_END))],
    *[(label, key, DAY, 'missing_basis_reference') for label, key in (
        ('missing basis', NULL_BASIS), ('empty basis', EMPTY_BASIS), ('Unicode whitespace basis', BLANK_BASIS))],
    *[(label, key, DAY, 'unresolved_representative') for label, key in (
        ('missing representative', NULL_REP), ('dangling representative', DANGLING_REP),
        ('self reference', SELF_REP), ('non-positive representative', INVALID_REP))],
)
WRONG_SHAPE = ('BEGIN; SET LOCAL ROLE ' + ROLE + ';' +
               DDL.replace('"endsBefore" date', '"endsBefore" text') + 'COMMIT;').encode('ascii')


def expected(result):
    if isinstance(result, str):
        return 1, '', f'CORE representation evidence unavailable: {result}\n'
    periods, representatives = result
    return 0, json.dumps({'status': 'recorded_active' if periods else 'recorded_inactive',
                          'qualifiedPeriods': periods, 'distinctRepresentatives': representatives},
                         sort_keys=True) + '\n', ''


def verify_restored(pg, source, healthy, work, *, schema, inventory):
    if (os.geteuid() != 0 or os.environ.get('GITHUB_ACTIONS') != 'true'
            or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'
            or source != SOURCE or not RESTORED.fullmatch(healthy)):
        raise ValueError('Expected the fixed hosted school lifecycle restore')

    def fingerprint(db):
        return schema(db), inventory(db, work)

    @contextmanager
    def created(prefix):
        name = prefix + uuid.uuid4().hex[:16]
        pg('createdb', '--template=template0', '--encoding=UTF8', '--owner=' + ROLE, name)
        try:
            yield name
        finally:
            # Drop only the newly created synthetic database, never force.
            pg('dropdb', '--no-password', name)

    scripts = Path(__file__).resolve().parents[1] / 'scripts'
    with tempfile.TemporaryDirectory(prefix='core-representation-ci-', dir='/tmp') as stage:
        stage = Path(stage)
        stage.chmod(0o755)
        for name in SCRIPTS:
            local = stage / name
            shutil.copyfile(scripts / name, local)
            local.chmod(0o644)

        def check(db, cases):
            from report_snapshot_ci import await_restore_idle
            if not RESTORED.fullmatch(db):
                raise ValueError('Representation check requires a verified isolated restore')
            for label, person, day, want in cases:
                await_restore_idle(pg, db)
                command = ['runuser', '-u', 'postgres', '--', '/usr/bin/python3', '-B',
                           str(stage / SCRIPTS[0]), '--snapshot-db', db,
                           '--person-id', str(person), '--observed-on', day]
                actual = subprocess.run(command, cwd=stage, capture_output=True, text=True,
                                        timeout=45, check=False)
                if (actual.returncode, actual.stdout, actual.stderr) != expected(want):
                    raise ValueError('Unexpected native synthetic representation result: ' + label)

        def fixture(sql, cases):
            # Malformed inputs live only in a separately owned minimal native
            # shape; never insert these rows or weaken checks on the main restore.
            with created('otkrytie_ci_rep_source_') as seed:
                with tempfile.TemporaryFile() as selection:
                    selection.write(sql)
                    selection.seek(0)
                    pg('psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1', '-d', seed, stdin=selection)
                seeded = fingerprint(seed)
                with tempfile.TemporaryFile() as archive, created('otkrytie_rehearsal_') as target:
                    pg('pg_dump', '-Fc', '--no-owner', '--no-privileges', '--dbname=' + seed, stdout=archive)
                    archive.seek(0)
                    digest = hashlib.file_digest(archive, 'sha256').digest()
                    archive.seek(0)
                    pg('pg_restore', '--exit-on-error', '--single-transaction', '--no-owner', '--no-privileges',
                       '--role=' + ROLE, '--dbname=' + target, stdin=archive)
                    if fingerprint(target) != seeded:
                        raise ValueError('Synthetic representation fixture did not restore exactly')
                    check(target, cases)
                    archive.seek(0)
                    if (hashlib.file_digest(archive, 'sha256').digest() != digest or fingerprint(target) != seeded
                            or fingerprint(seed) != seeded):
                        raise ValueError('Representation diagnostic modified a synthetic fixture')

        # The enclosing rehearsal already proves the native archive equality
        # and rechecks both the original source and this healthy restore.
        check(healthy, HEALTHY_CASES)
        fixture(synthetic_fixture(), SYNTHETIC_CASES)
        fixture(WRONG_SHAPE, (('incompatible column', MAIN, DAY, 'snapshot_not_admitted'),))
    print('CORE-02: native representation evidence, boundaries, distinct people and fail-closed cases verified on unchanged restores',
          flush=True)
