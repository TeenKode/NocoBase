"""CI-only postconditions for restoring school period constraints.

The existing offline rehearsal checks all schema/rows/sequences. This helper
adds definition equality (not OID equality across databases) and precise
rejected mutations on the newly restored fixture, never on the source.
"""
import re
import subprocess

from period_migration_ci import BAD_LINKS
import report_selection_ci as report_links

BASE_SOURCE = 'otkrytie_v2_ci'
SOURCE = 'otkrytie_v2_period_lifecycle'
RESTORED = re.compile(r'otkrytie_rehearsal_[0-9a-f]{16}')
BAD_UPDATE = '''SET ROLE otkrytie_v2_ci;
UPDATE public."schoolEnrollments" SET "endsBefore"="startsOn" WHERE title='Первый период';'''


def validate_rehearsal_source(source, verify_restored):
    if source == BASE_SOURCE and verify_restored is None:
        return source
    if source == SOURCE and callable(verify_restored):
        return source
    raise ValueError('Unexpected offline rehearsal source or verifier')


def definitions(raw, *, names, check_catalog):
    check_catalog(raw, names)
    # pg_restore is allowed to assign new OIDs, but constraint validation and
    # the definitions must be unchanged. Keep the exact table/flag/definition.
    return tuple(sorted(line.split(b'|', 1)[1] for line in raw.splitlines()))


def verify_restored(pg, source, restored, *, names, catalog_query, check_catalog, snapshot):
    if source != SOURCE or not isinstance(restored, str) or not RESTORED.fullmatch(restored):
        raise ValueError('Expected isolated period restore databases')

    def query(db, sql):
        return pg('psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-v', 'VERBOSITY=verbose',
                  '-d', db, '-c', sql).strip()

    source_catalog = query(source, catalog_query)
    expected = definitions(source_catalog, names=names, check_catalog=check_catalog)
    target_catalog = query(restored, catalog_query)
    if definitions(target_catalog, names=names, check_catalog=check_catalog) != expected:
        raise ValueError('Restored CHECK definitions differ')
    before = snapshot(lambda sql: query(restored, sql))
    # No generic nonzero status or missing table counts as constraint evidence.
    checks = [(BAD_UPDATE, b'"ck_school_period"')]
    checks.extend((sql, b'"ck_school_distinct_people"') for sql in BAD_LINKS)
    for sql, constraint in checks:
        try:
            query(restored, sql)
        except subprocess.CalledProcessError as error:
            if (error.returncode == 0 or not isinstance(error.stderr, bytes)
                    or not re.search(rb'ERROR:\s+23514:', error.stderr)
                    or constraint not in error.stderr):
                raise ValueError('Expected exact restored school constraint rejection') from None
        else:
            raise ValueError('Restored database accepted invalid period or self-link')
    if (query(restored, catalog_query) != target_catalog
            or snapshot(lambda sql: query(restored, sql)) != before
            or query(source, catalog_query) != source_catalog):
        raise ValueError('Restored period check changed evidence')
    print('CORE/EDU/HR/SOC: offline restore preserved CHECK definitions and rejected invalid period and self-links')


def verify_report_restored(pg, source, restored):
    if source != SOURCE or not isinstance(restored, str) or not RESTORED.fullmatch(restored):
        raise ValueError('Expected isolated report restore databases')

    def query(db, sql):
        return pg('psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-v', 'VERBOSITY=verbose',
                  '-d', db, '-c', sql).strip()

    def on_restored(sql, *, expected=None):
        if expected is None:
            return query(restored, sql)
        state, evidence = expected
        try:
            query(restored, sql)
        except subprocess.CalledProcessError as error:
            if (error.returncode == 0 or not isinstance(error.stderr, bytes)
                    or not re.search(rb'ERROR:\s+' + state.encode() + rb':', error.stderr)
                    or ('"' + evidence + '"').encode() not in error.stderr):
                raise ValueError('Expected exact restored report constraint refusal') from None
        else:
            raise ValueError('Restored database allowed a forbidden report operation')

    previous = query(source, report_links.CATALOG)
    rows = report_links.report_snapshot(lambda sql: query(source, sql))
    if report_links.report_snapshot(on_restored) != rows:
        raise ValueError('Restored report link or parent rows differ')
    got = report_links.verify_physical(on_restored)
    if (report_links.constraint_definitions(got) != report_links.constraint_definitions(previous)
            or query(source, report_links.CATALOG) != previous
            or report_links.report_snapshot(lambda sql: query(source, sql)) != rows):
        raise ValueError('Restored report constraint definitions or source evidence differ')
    print('REPORT: offline restore preserved link rows, parents and physical constraint behavior')
