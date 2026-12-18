"""Verify the read-only forest diagnostic on native synthetic restored databases."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import uuid

from period_restore_ci import RESTORED


BASIS = 'internal-core-native-department-hierarchy-v1'
DDL = '''CREATE TABLE public.departments (
    id bigint PRIMARY KEY, "parentId" bigint, title text
);'''
MIXED = DDL + '''
INSERT INTO public.departments VALUES
 (9007199254740992, NULL, 'synthetic name never exported'),
 (9007199254740993, 9007199254740992, 'synthetic name never exported'),
 (9007199254740995, NULL, 'synthetic independent root'),
 (3, 3, NULL), (4, 3, NULL),
 (10, 11, NULL), (11, 12, NULL), (12, 10, NULL), (13, 12, NULL),
 (20, 21, NULL), (21, 20, NULL),
 (99, 9223372036854775807, NULL), (98, 99, NULL);
'''
SOURCE = 'otkrytie_v2_ci'
MIXED_COUNTS = {
    'basis': BASIS, 'status': 'invalid_hierarchy', 'departments': 13, 'roots': 2,
    'rootReachable': 3, 'brokenParentEdges': 1, 'brokenReachable': 2, 'selfCycles': 1,
    'multiNodeCycles': 2, 'cycleNodes': 6, 'cycleReachable': 8,
}
SCRIPTS = ('department_hierarchy.py', 'department_hierarchy.sql', 'pre_enrollment_as_of.py')


def verify_restored(pg, source, healthy, work, *, schema, inventory):
    if (os.geteuid() != 0 or os.environ.get('GITHUB_ACTIONS') != 'true'
            or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted' or source != SOURCE
            or not isinstance(healthy, str) or not RESTORED.fullmatch(healthy)):
        raise ValueError('Expected the existing verified hosted synthetic restore')
    scripts = Path(__file__).resolve().parents[1] / 'scripts'

    def fingerprint(db):
        return schema(db), inventory(db, work)

    def query(db, sql):
        return pg('psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1', '-d', db, '-c', sql)

    @contextmanager
    def new_database(prefix):
        name = prefix + uuid.uuid4().hex[:16]
        # A collision aborts before entering the context; only successful
        # creations are cleaned up. Source and official restore are never
        # writable through these fixture operations.
        pg('createdb', '--template=template0', '--encoding=UTF8', name)
        try:
            yield name
        finally:
            pg('dropdb', '--no-password', name)

    with tempfile.TemporaryDirectory(prefix='core-department-forest-ci-', dir='/tmp') as stage:
        stage = Path(stage)
        stage.chmod(0o755)
        for name in SCRIPTS:
            copy = stage / name
            shutil.copyfile(scripts / name, copy)
            copy.chmod(0o644)

        def check(db, *, result=None, blocker=None):
            code = 1 if blocker else 0 if result['status'] == 'valid_forest' else 3
            stdout = '' if blocker else json.dumps(result, sort_keys=True, separators=(',', ':')) + '\n'
            stderr = f'CORE department hierarchy unavailable: {blocker}\n' if blocker else ''
            actual = subprocess.run(['runuser', '-u', 'postgres', '--', '/usr/bin/python3', '-B',
                                     str(stage / 'department_hierarchy.py'), '--snapshot-db', db],
                                    cwd=stage, capture_output=True, text=True, timeout=45, check=False)
            if (actual.returncode, actual.stdout, actual.stderr) != (code, stdout, stderr):
                raise ValueError('Native department diagnostic did not match the qualified synthetic result')

        before = fingerprint(healthy)
        raw_counts = query(healthy, 'SELECT count(*), count(*) FILTER (WHERE "parentId" IS NULL) FROM ONLY public.departments')
        if not re.fullmatch(rb'[1-9][0-9]*\|[1-9][0-9]*\n', raw_counts):
            raise ValueError('Missing native departments on the qualified restore')
        count, roots = [int(item) for item in raw_counts.strip().split(b'|')]
        if not 0 < roots < count <= 10_000:
            raise ValueError('Expected both roots and at least one child on native restore')
        healthy_counts = dict.fromkeys(MIXED_COUNTS, 0)
        healthy_counts.update(basis=BASIS, status='valid_forest', departments=count, roots=roots, rootReachable=count)
        check(healthy, result=healthy_counts)

        def fixture(sql, **expected):
            with new_database('otkrytie_ci_dept_source_') as seed:
                query(seed, sql)
                seeded = fingerprint(seed)
                with tempfile.TemporaryFile() as archive, new_database('otkrytie_rehearsal_') as restored:
                    pg('pg_dump', '-Fc', '--no-owner', '--no-privileges', '--dbname=' + seed, stdout=archive)
                    archive.seek(0)
                    pg('pg_restore', '--exit-on-error', '--single-transaction', '--no-owner', '--no-privileges',
                       '--dbname=' + restored, stdin=archive)
                    if fingerprint(restored) != seeded:
                        raise ValueError('Department diagnostic fixture restore did not match its source')
                    check(restored, **expected)
                    if fingerprint(restored) != seeded or fingerprint(seed) != seeded:
                        raise ValueError('Department diagnostic modified isolated synthetic data')

        fixture(MIXED, result=MIXED_COUNTS)
        fixture(DDL + ' INSERT INTO public.departments SELECT n,NULL,NULL FROM generate_series(1,10001)n;',
                blocker='department_inventory_limit')
        fixture(DDL + ' INSERT INTO public.departments SELECT n,nullif(n-1,0),NULL FROM generate_series(1,2049)n;',
                blocker='department_depth_limit')
        fixture('CREATE TABLE public.departments(id text PRIMARY KEY, "parentId" bigint);',
                blocker='snapshot_not_admitted')
        if fingerprint(healthy) != before:
            raise ValueError('Department diagnostic changed the verified native restore')
    # The enclosing restore rehearsal verifies its own original native source.
    print('CORE-01: complete native department forest, disconnected cycles, dangling links and bounds verified on unchanged synthetic restores',
          flush=True)
