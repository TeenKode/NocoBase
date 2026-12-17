"""PRE/EDU/SOC concealed-peer checks on the already verified synthetic PG17 restore."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import select
import shutil
import subprocess
import tempfile
import time

import edu_class_ci
import edu_form_readiness_ci
from period_restore_ci import RESTORED
import person_external_id_overlap_ci
import pre_as_of_ci
import soc_meal_coverage_ci


# Exact public PRE statement at the 0.1.40 baseline. Represent an old receipt
# without executing or installing the old statement.
PREVIOUS_PRE_SHA256 = 'ba886009403f4b14b5c999b57baafd1eec0792f3b6b57753dd32b2584c80a30f'
PRE_METRICS = {'activeDepartments': 1, 'scopedGroups': 2, 'scopedGroupsWithDatedHistory': 2,
               'activeEnrollmentPeriods': 2, 'distinctEnrolledPeople': 2, 'groupsWithActiveEnrollments': 2}
EDU_METRICS = {'first': 2, 'second': 2, 'both': 1, 'onlyFirst': 1, 'onlySecond': 1}


def observed_restore_sessions(pg, database):
    if not RESTORED.fullmatch(database):
        raise ValueError('Report session observer requires a verified isolated restore')
    # Use the maintenance DB so the administrative witness is not itself
    # a client of the synthetic restore being checked.
    rows = pg('psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1', '-d', 'postgres', '-c', f"""
        SELECT coalesce(jsonb_agg(jsonb_build_object('pid', pid, 'type', backend_type, 'state', state)
                                  ORDER BY pid), '[]'::jsonb)
        FROM pg_catalog.pg_stat_activity WHERE datname = '{database}'
    """)
    result = json.loads(rows)
    if not isinstance(result, list) or any(
            not isinstance(row, dict) or row.keys() != {'pid', 'type', 'state'}
            or type(row['pid']) is not int or row['pid'] <= 0
            or any(row[key] is not None and not isinstance(row[key], str) for key in ('type', 'state'))
            for row in result):
        raise ValueError('Unexpected synthetic restore session evidence')
    return result


def await_restore_idle(pg, database):
    # Administrative evidence only: don't retry or bypass the actual product
    # query. The stopped fixture may briefly have a closing session or a
    # maintenance worker hidden from the ordinary reader.
    deadline = time.monotonic() + 8
    reported = False
    while True:
        peers = observed_restore_sessions(pg, database)
        if not peers:
            return
        if not reported:
            print('Synthetic restore waiting for observed sessions: ' + json.dumps(peers, sort_keys=True), flush=True)
            reported = True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError('Synthetic restore did not become idle: ' + json.dumps(peers, sort_keys=True))
        time.sleep(min(0.1, remaining))


def receipt_file_state(path):
    info = path.stat()
    return (path.read_bytes(), info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_ctime_ns, info.st_mtime_ns)


def verify_masked_backends(pg, database, *, peer_runner=subprocess.Popen, runner=subprocess.run,
                           project_workbook=False):
    if not RESTORED.fullmatch(database):
        raise ValueError('Report session check requires a verified isolated restore')

    def lookup(sql):
        key = pg('psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-d', database, '-c', sql).strip()
        if not re.fullmatch(rb'[1-9][0-9]{0,18}', key):
            raise ValueError('Unexpected synthetic report fixture identifier')
        return key.decode('ascii')

    year = lookup(f"""SELECT id FROM public."schoolAcademicYears" WHERE title='{pre_as_of_ci.YEAR}'""")
    scope = lookup(f"""SELECT id FROM public."schoolReportingScopes" WHERE code='{pre_as_of_ci.PREFIX}valid'""")
    classroom = lookup(f"""SELECT id FROM public."schoolClasses" WHERE title='{edu_class_ci.PREFIX}selected'""")
    form_class = lookup(f"""SELECT id FROM public."schoolClasses" WHERE title='{edu_form_readiness_ci.PREFIX}selected'""")
    meal_department = lookup(f"SELECT id FROM public.departments WHERE title='{soc_meal_coverage_ci.PREFIX}selected'")
    person_id_source = lookup('SELECT id FROM public."schoolIdentifierSources" '
                              f"WHERE code='{person_external_id_overlap_ci.HEALTHY_SOURCE_CODE}'")
    day = pre_as_of_ci.DAY
    scripts = Path(__file__).resolve().parents[1] / 'scripts'

    def query(path, variables, *, masked_pid=None):
        statement = b'SET ROLE otkrytie_v2_ci;\n'
        if masked_pid is not None:
            # Prove the same effective role sees this exact OTHER-role PID on
            # the same DB, but not its backend type, before the product SQL.
            statement += (b"SELECT current_user = 'otkrytie_v2_ci' AND usename = 'postgres' "
                          b"AND backend_type IS NULL FROM pg_stat_activity "
                          b"WHERE datname = current_database() AND pid <> pg_backend_pid() AND pid = "
                          + masked_pid + b";\n")
        argv = ['psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1', '-d', database, '-v', 'snapshot=' + database]
        for key, value in variables.items():
            argv += ['-v', f'{key}={value}']
        with tempfile.TemporaryFile() as command:
            command.write(statement + path.read_bytes())
            command.seek(0)
            return pg(*argv, stdin=command).splitlines()

    with tempfile.TemporaryDirectory(prefix='report-peers-ci-', dir='/tmp') as stage:
        staging = Path(stage)
        staging.chmod(0o755)
        for name in ('pre_enrollment_as_of.py', 'pre_enrollment_as_of.sql', 'pre_observation.py'):
            shutil.copyfile(scripts / name, staging / name)
            (staging / name).chmod(0o644)
        if project_workbook:
            projection = staging / 'pre_workbook_ci.py'
            shutil.copyfile(Path(__file__).with_name(projection.name), projection)
            projection.chmod(0o644)
        pre_sql = staging / 'pre_enrollment_as_of.sql'
        cases = (
            ('PRE', pre_sql, {'scope_id': scope, 'year_id': year, 'observed_on': day}, PRE_METRICS),
            ('EDU', scripts / 'edu_class_endpoints.sql',
             {'class_id': classroom, 'year_id': year, 'first_date': '2027-01-10', 'second_date': '2027-01-11'},
             EDU_METRICS),
            ('EDU forms', scripts / 'edu_form_readiness_as_of.sql',
             {'class_id': form_class, 'year_id': year, 'observed_on': edu_form_readiness_ci.DAY},
             edu_form_readiness_ci.ACTIVE_METRICS),
            ('SOC', scripts / 'soc_meal_coverage_as_of.sql',
             {'department_id': meal_department, 'observed_on': soc_meal_coverage_ci.DAY},
             soc_meal_coverage_ci.ACTIVE_METRICS),
            ('CORE person IDs', scripts / 'person_external_id_overlap.sql',
             {'source_id': person_id_source, 'window_start': person_external_id_overlap_ci.HEALTHY_START,
              'window_end': person_external_id_overlap_ci.HEALTHY_END},
             person_external_id_overlap_ci.HEALTHY_METRICS),
        )

        def check_reports(*, masked_pid=None):
            for label, path, variables, metrics in cases:
                if masked_pid is None:
                    await_restore_idle(pg, database)
                response = query(path, variables, masked_pid=masked_pid)
                expected = {'metrics': metrics}
                if masked_pid is not None:
                    if len(response) != 2 or response[0] != b't':
                        raise ValueError(label + ' ordinary-role case did not prove a masked peer')
                    response = response[1:]
                    expected = {'blockers': ['snapshot_not_admitted']}
                if len(response) != 1 or json.loads(response[0]) != expected:
                    if masked_pid is None:
                        print(label + ' unexpected idle control; observed synthetic restore sessions: '
                              + json.dumps(observed_restore_sessions(pg, database), sort_keys=True), flush=True)
                    raise ValueError(label + ' snapshot had unexpected idle/competing-peer admission')

        private = staging / 'receipts'
        private.mkdir(mode=0o700)
        actor = pwd.getpwnam('postgres') if os.geteuid() == 0 else pwd.getpwuid(os.geteuid())
        os.chown(private, actor.pw_uid, actor.pw_gid)
        current, previous, blocked = (private / name for name in ('current.json', 'previous.json', 'blocked.json'))

        def check_receipt(action, path, *, status=None, refusal=None, project=False):
            if status:
                await_restore_idle(pg, database)
            target = [str(projection)] if project else [str(staging / 'pre_observation.py'), action]
            command = ['runuser', '-u', 'postgres', '--', 'python3', *target,
                       '--receipt', str(path), '--snapshot-db', database, '--scope-id', scope, '--year-id', year,
                       '--observed-on', day]
            result = runner(command, cwd=staging, capture_output=True, text=True, timeout=45)
            if refusal:
                if (result.returncode, result.stdout, result.stderr) != (
                        1, '', f'PRE observation unavailable: {refusal}\n'):
                    raise ValueError('Expected PRE receipt refusal: ' + refusal)
            elif result.returncode or result.stderr or json.loads(result.stdout) != {
                    'status': status, 'sourceIdentityVerified': False}:
                raise ValueError('Unexpected PRE receipt result in the competing-peer case')

        check_reports()
        check_receipt('capture', current, status='receipt_created')
        receipt = json.loads(current.read_bytes())
        if receipt.get('publicQuerySha256') != hashlib.sha256(pre_sql.read_bytes()).hexdigest():
            raise ValueError('New PRE receipt did not bind the shipped statement')
        receipt['publicQuerySha256'] = PREVIOUS_PRE_SHA256
        previous.write_text(json.dumps(receipt, sort_keys=True) + '\n', encoding='ascii')
        previous.chmod(0o600)
        os.chown(previous, actor.pw_uid, actor.pw_gid)
        states = {path: receipt_file_state(path) for path in (current, previous)}
        check_receipt('verify', current, status='aggregate_match')
        check_receipt('verify', previous, refusal='query_version_mismatch')
        check_receipt('capture', previous, refusal='receipt_exists')

        command = ['runuser', '-u', 'postgres', '--', 'psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1',
                   '--host', '/var/run/postgresql', '--port', '5432', '-d', database]
        env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'PGCONNECT_TIMEOUT': '5',
               'PGPASSFILE': '/dev/null'}
        with peer_runner(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as peer:
            try:
                peer.stdin.write(b'SELECT pg_backend_pid();\n')
                peer.stdin.flush()
                if not select.select([peer.stdout], [], [], 10)[0]:
                    raise ValueError('Synthetic report peer did not respond')
                pid = peer.stdout.readline().strip()
                if not re.fullmatch(rb'[1-9][0-9]{0,9}', pid):
                    raise ValueError('Unexpected synthetic report peer PID')
                check_reports(masked_pid=pid)
                # Exercise the shipped receipt CLI with the same held peer.
                # These calls use the existing local postgres operator, not
                # SET ROLE or a modified statement (the digest stays exact).
                check_receipt('capture', blocked, refusal='snapshot_not_admitted')
                check_receipt('verify', current, refusal='snapshot_not_admitted')
                check_receipt('verify', previous, refusal='query_version_mismatch')
                if project_workbook:
                    check_receipt('verify', current, refusal='snapshot_not_admitted', project=True)
            finally:
                try:
                    peer.communicate(b'\\q\n', timeout=10)
                except subprocess.TimeoutExpired:
                    peer.kill()
                    peer.communicate(timeout=5)
                    raise ValueError('Synthetic report peer did not close cleanly') from None
            if peer.returncode != 0:
                raise ValueError('Synthetic report peer failed')

        check_reports()
        check_receipt('verify', current, status='aggregate_match')
        if set(private.iterdir()) != set(states) or any(receipt_file_state(path) != state for path, state in states.items()):
            raise ValueError('Busy snapshot or stale replay changed PRE receipt files')
    print('PRE, EDU endpoints and form readiness, SOC and CORE person IDs: ordinary-role masked peer refused; busy and stale PRE receipts preserved on native restore')
