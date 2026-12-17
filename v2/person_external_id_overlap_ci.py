"""CORE person-ID diagnostic on a separate synthetic fixture and its verified restore."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

from period_restore_ci import RESTORED


HEALTHY_SOURCE_CODE = 'ci-source'
HEALTHY_START, HEALTHY_END = '2026-12-01', '2027-01-01'
HEALTHY_METRICS = {'qualifiedMappings': 1, 'observedKeys': 1, 'ambiguousKeys': 0}
START, END = '2028-02-01', '2028-02-11'
BASE = 7000000000000000000
MAIN, OTHER, CLIPPED, BAD_PERSON, BAD_KEY, BAD_PERIOD, HISTORY, EMPTY = (BASE + i for i in range(1, 9))
FIRST, SECOND, THIRD = (BASE + i for i in range(20, 23))
MISSING = 9223372036854775807


def fixture_sql():
    def values(rows):
        # Only source-code constants from this synthetic fixture, never
        # filenames, operator input, or records copied out of the database.
        def literal(value):
            if value is None:
                return 'NULL'
            if type(value) is int:
                return str(value)
            return "'" + value.replace("'", "''") + "'"
        return ',\n'.join('(' + ','.join(literal(x) for x in row) + ')' for row in rows)

    rows = []

    def mapping(source, key, person=FIRST, start=START, end=END):
        rows.append((BASE + 100 + len(rows), 'synthetic mapping test row', source, person, key, start, end))

    # Three distinct people really overlap. Repeat records for FIRST are not
    # extra people; an affected key is counted just once across all dates.
    mapping(MAIN, 'conflict', start='2028-01-25', end='2028-02-16')
    mapping(MAIN, 'conflict', start='2028-02-04', end='2028-02-06')
    mapping(MAIN, 'conflict', SECOND, '2028-02-02', '2028-02-04')
    mapping(MAIN, 'conflict', THIRD, '2028-02-03', '2028-02-07')
    mapping(MAIN, 'adjacent', start='2028-01-25', end='2028-02-05')
    mapping(MAIN, 'adjacent', SECOND, '2028-02-05', '2028-02-16')
    mapping(MAIN, 'same-person', start='2028-02-02', end='2028-02-07')
    mapping(MAIN, 'same-person', start='2028-02-04', end='2028-02-08')

    for key, person in [('case', FIRST), ('CASE', SECOND), ('007', FIRST), ('7', SECOND),
                        ('pad', FIRST), (' pad', SECOND), ('pad ', THIRD),
                        ('é', FIRST), ('e\u0301', SECOND), (' ', FIRST), ('  ', SECOND)]:
        mapping(MAIN, key, person)
    mapping(MAIN, '   ')  # one exact whitespace-only key, separately ambiguous
    mapping(MAIN, '   ', SECOND)
    mapping(MAIN, 'boundary', start='2028-01-25', end=START)
    mapping(MAIN, 'boundary', SECOND)
    mapping(MAIN, 'boundary', THIRD, END, '2028-02-20')
    mapping(MAIN, 'early', start='2028-01-25', end='2028-02-05')
    mapping(MAIN, 'early', SECOND, '2028-01-26', START)
    mapping(MAIN, 'late', start='2028-02-10', end='2028-02-20')
    mapping(MAIN, 'late', SECOND, END, '2028-02-20')
    mapping(MAIN, 'cross-source')
    mapping(OTHER, 'cross-source', SECOND)
    mapping(CLIPPED, 'clipped-contrast', start='2028-01-29', end='2028-02-04')
    mapping(CLIPPED, 'clipped-contrast', SECOND, START, '2028-02-14')

    # A relevant bad fact must not be discarded to report a clear result,
    # even though a separately complete mapping exists for its source.
    for source in (BAD_PERSON, BAD_KEY, BAD_PERIOD):
        mapping(source, 'separate-observed-key')
    mapping(BAD_PERSON, 'no-person', None, START, '2028-02-03')
    mapping(BAD_PERSON, 'dangling-person', MISSING, '2028-02-03', '2028-02-05')
    mapping(BAD_KEY, '', end='2028-02-03')
    mapping(BAD_KEY, None, start='2028-02-03', end='2028-02-05')
    mapping(BAD_PERIOD, 'incomplete-period', start='2028-02-07', end=None)
    mapping(BAD_PERIOD, 'non-finite-period', start='-infinity', end='2028-02-03')
    mapping(HISTORY, 'only-historical', start='2028-01-01', end=START)
    mapping(HISTORY, 'only-future', start=END, end='2028-03-01')

    # Unattributable source rows are global to possibly intersecting windows.
    mapping(None, 'provably-before', start=None, end='2028-01-20')
    mapping(MAIN, 'otherwise-observed', start='2028-04-01', end='2028-06-01')
    mapping(MISSING, 'dangling-source', start='2028-04-01', end='2028-05-01')
    mapping(None, 'no-source', start='2028-05-01', end='2028-06-01')

    # The actual pinned native schema is copied before these test rows are
    # appended. The legacy shared EXCLUDE experiment never sees this fixture.
    return '\n'.join([
        'BEGIN;',
        'INSERT INTO public."schoolIdentifierSources" (id,title,code) VALUES\n'
        + values((s, 'synthetic namesake source', 'ci-overlap-fixture') for s in
                 (MAIN, OTHER, CLIPPED, BAD_PERSON, BAD_KEY, BAD_PERIOD, HISTORY, EMPTY)) + ';',
        'INSERT INTO public."schoolPeople" (id,title) VALUES\n'
        + values((p, 'synthetic namesake person') for p in (FIRST, SECOND, THIRD)) + ';',
        'INSERT INTO public."schoolPersonExternalIds" '
        '(id,title,"sourceId","personId","externalId","startsOn","endsBefore") VALUES\n'
        + values(rows) + ';',
        'COMMIT;',
    ]).encode('utf-8')


def verify_fixture_restore(pg, database, *, runner=subprocess.run):
    if not isinstance(database, str) or not RESTORED.fullmatch(database):
        raise ValueError('CORE ID diagnostic requires the verified isolated fixture restore')
    from report_snapshot_ci import await_restore_idle

    scripts = Path(__file__).resolve().parents[1] / 'scripts'
    with tempfile.TemporaryDirectory(prefix='core-person-id-ci-', dir='/tmp') as stage:
        staging = Path(stage)
        staging.chmod(0o755)
        for name in ('pre_enrollment_as_of.py', 'person_external_id_overlap.py', 'person_external_id_overlap.sql'):
            dest = staging / name
            shutil.copyfile(scripts / name, dest)
            dest.chmod(0o644)

        def check(source, *, start=START, end=END, counts=None, blockers=None):
            await_restore_idle(pg, database)
            result = runner(['runuser', '-u', 'postgres', '--', 'python3', str(staging / 'person_external_id_overlap.py'),
                             '--snapshot-db', database, '--source-id', str(source), '--window-start', start,
                             '--window-end', end], cwd=staging, capture_output=True, text=True, timeout=45)
            if blockers:
                if (result.returncode, result.stdout, result.stderr) != (
                        1, '', f'CORE ID overlap unavailable: {blockers}\n'):
                    raise ValueError('Unexpected refusal for the synthetic CORE ID overlap case')
                return
            rows, keys, ambiguous = counts
            expected = {'basis': 'internal-core-person-external-id-overlap-v1',
                        'status': 'overlap_observed' if ambiguous else 'no_overlap_observed',
                        'qualifiedMappings': rows, 'observedKeys': keys, 'ambiguousKeys': ambiguous}
            if result.returncode or result.stderr or json.loads(result.stdout) != expected:
                raise ValueError('Unexpected totals for the synthetic CORE ID overlap case')

        check(MAIN, counts=(25, 19, 2))
        check(OTHER, counts=(1, 1, 0))
        check(CLIPPED, start='2028-01-29', end=START, counts=(1, 1, 0))
        check(CLIPPED, end='2028-02-04', counts=(2, 1, 1))
        check(CLIPPED, start='2028-02-04', counts=(1, 1, 0))
        for start, end in ((START, '2028-02-03'), ('2028-02-03', '2028-02-05')):
            check(BAD_PERSON, start=start, end=end, blockers='unresolved_mapping_person')
            check(BAD_KEY, start=start, end=end, blockers='missing_mapping_key')
        check(BAD_PERIOD, end='2028-02-03', blockers='incomplete_mapping_period')
        check(BAD_PERIOD, start='2028-02-07', end='2028-02-08', blockers='incomplete_mapping_period')
        check(HISTORY, blockers='no_qualified_identifier_observations')
        check(EMPTY, blockers='no_qualified_identifier_observations')
        check(MAIN, start='2028-04-02', end='2028-04-03', blockers='unresolved_mapping_source')
        check(MAIN, start='2028-05-02', end='2028-05-03', blockers='unresolved_mapping_source')
        check(MISSING, start='2028-04-02', end='2028-04-03', blockers='unknown_identifier_source')
    print('CORE/INT: exact opaque keys, clipped overlaps, complete/unknown/no-evidence cases verified on synthetic restore')


def verify_independent_fixture(pg, healthy, work, *, schema, inventory, runner=subprocess.run):
    """Never put deliberately overlapping mappings into the old EXCLUDE source."""
    if not isinstance(healthy, str) or not RESTORED.fullmatch(healthy):
        raise ValueError('CORE fixture derivation requires the already verified healthy restore')
    backup = work / 'backup' / 'database.dump'  # already sealed/verified by the enclosing CI rehearsal
    if not backup.is_file():
        raise ValueError('Missing healthy synthetic lifecycle archive')
    fixture_dir = work / 'person-id-overlap'
    fixture_dir.mkdir(mode=0o700)
    fixture_archive = fixture_dir / 'database.dump'
    source = 'otkrytie_ci_person_id_source_' + uuid.uuid4().hex[:16]
    target = 'otkrytie_rehearsal_' + uuid.uuid4().hex[:16]
    if target == healthy:
        raise ValueError('Synthetic diagnostic databases must be distinct')

    @contextmanager
    def restored(db, archive_path):
        # Only the two unique names created by this fixture can be dropped,
        # and only after successful creation. Never change the healthy DB.
        pg('createdb', '--template=template0', '--encoding=UTF8', '--owner=otkrytie_v2_ci', db)
        try:
            with archive_path.open('rb') as archive:
                pg('pg_restore', '--exit-on-error', '--single-transaction', '--no-owner', '--no-privileges',
                   '--role=otkrytie_v2_ci', '--dbname=' + db, stdin=archive)
            yield
        finally:
            pg('dropdb', db)

    def fingerprint(db):
        return schema(db), inventory(db, work)

    def archive_digest(path):
        with path.open('rb') as archive:
            return hashlib.file_digest(archive, 'sha256').digest()

    original = fingerprint(healthy)
    with restored(source, backup):
        if fingerprint(source) != original:
            raise ValueError('Synthetic diagnostic derivative did not start from the healthy archive')
        # Only this independently created test source receives the cases.
        # Its later archive is NOT the healthy lifecycle archive.
        with tempfile.TemporaryFile() as rows:
            rows.write(fixture_sql())
            rows.seek(0)
            pg('psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1', '-d', source, stdin=rows)
        expected = fingerprint(source)
        if expected[0] != original[0] or expected[1] == original[1]:
            raise ValueError('Expected only synthetic diagnostic fixture data additions')
        with fixture_archive.open('xb') as out:
            pg('pg_dump', '-Fc', '--no-owner', '--no-privileges', '--dbname=' + source, stdout=out)
            out.flush()
            os.fsync(out.fileno())
        archive_before = archive_digest(fixture_archive)
        with restored(target, fixture_archive):
            if fingerprint(target) != expected:
                raise ValueError('Separate CORE diagnostic archive did not restore exactly')
            verify_fixture_restore(pg, target, runner=runner)
            if fingerprint(target) != expected:
                raise ValueError('CORE diagnostic changed the restored fixture')
        if archive_digest(fixture_archive) != archive_before:
            raise ValueError('CORE diagnostic changed its synthetic fixture archive')
        if fingerprint(source) != expected:
            raise ValueError('CORE diagnostic changed its independent synthetic source')
    if fingerprint(healthy) != original:
        raise ValueError('CORE diagnostic changed the healthy restore')
    print('CORE/INT: separate synthetic conflict archive restored exactly; healthy and diagnostic fixtures unchanged')
