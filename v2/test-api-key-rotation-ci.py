"""Directed no-replay/opaque-key/source guards. Native proof runs separately."""
from email.message import Message
import json
import os
import shutil
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

import api_key_rotation_ci as proof
import api_key_rotation_runtime_ci as fixture

HERE = Path(__file__).resolve().parent
OLD = '9007199254740992'
NEW = '9007199254740993'
OWNER = '103'
PAIR = {OLD: (proof.LABELS[0], 1_821_111_222_000), NEW: (proof.LABELS[1], 1_821_111_224_000)}
OLD_META = {'id': OLD, 'createdById': OWNER, 'name': proof.LABELS[0], 'roleName': proof.ROLE,
            'expiresIn': proof.TTL, 'createdAt': '2027-12-18T01:56:00.426Z'}
NEW_META = OLD_META | {'id': NEW, 'name': proof.LABELS[1], 'createdAt': '2027-12-18T01:56:02.426Z'}


class Client:
    def __init__(self, value=1, *, raises=False):
        self.calls = []
        self.value = value
        self.raises = raises

    def reply(self, action, **kwargs):
        self.calls.append((action, kwargs))
        if self.raises:
            raise ValueError('uncertain')
        return 200, {'data': self.value}


class Guards(unittest.TestCase):
    def test_selects_one_exact_string_not_number_alias_or_name(self):
        client = Client()
        self.assertEqual(float(OLD), float(NEW))
        operation = proof.RetireOnce()
        operation.run(client, 'synthetic-owner', PAIR, OLD, PAIR)
        self.assertEqual(client.calls, [('apiKeys:destroy', {
            'role': proof.ISSUER, 'token': 'synthetic-owner', 'query': {'filterByTk': OLD}, 'values': {},
        })])
        with self.assertRaisesRegex(ValueError, 'no replay'):
            operation.run(client, 'synthetic-owner', PAIR, OLD, PAIR)
        self.assertEqual(len(client.calls), 1)

    def test_invalid_ambiguous_or_changed_selection_sends_no_mutation(self):
        for actual, requested, expected in (
            (PAIR, [OLD, NEW], PAIR), (PAIR, 9007199254740992, PAIR),
            (PAIR, proof.LABELS[0], PAIR), (PAIR, NEW, PAIR), (PAIR, '3', PAIR), ({OLD: PAIR[OLD]}, OLD, PAIR),
            (PAIR | {NEW: PAIR[OLD]}, OLD, PAIR | {NEW: PAIR[OLD]}),
            (PAIR | {NEW: ('unreviewed', PAIR[NEW][1])}, OLD, PAIR | {NEW: ('unreviewed', PAIR[NEW][1])}),
            (PAIR | {NEW: (proof.LABELS[1], PAIR[OLD][1])}, OLD, PAIR | {NEW: (proof.LABELS[1], PAIR[OLD][1])}),
            (PAIR | {OLD: []}, OLD, PAIR | {OLD: []}), ({}, OLD, PAIR), (None, OLD, PAIR),
        ):
            with self.subTest(kind=type(requested).__name__):
                opened = Client()
                with self.assertRaises(ValueError):
                    proof.RetireOnce().run(opened, 'synthetic-owner', actual, requested, expected)
                self.assertEqual(opened.calls, [])

    def test_uncertain_transport_or_non_exact_ack_has_no_retry(self):
        for fake in (Client(0), Client(True), Client('1'), Client(2), Client(raises=True)):
            one = proof.RetireOnce()
            with self.assertRaises(ValueError):
                one.run(fake, 'synthetic-owner', PAIR, OLD, PAIR)
            with self.assertRaisesRegex(ValueError, 'no replay'):
                one.run(fake, 'synthetic-owner', PAIR, OLD, PAIR)
            self.assertEqual(len(fake.calls), 1)

    def test_invalid_metadata_cannot_be_handled_as_complete_old_selection(self):
        self.assertEqual(set(proof.key_inventory([OLD_META, NEW_META], OWNER)), {OLD, NEW})
        self.assertEqual(set(proof.key_inventory([OLD_META | {'id': 6, 'createdById': 103}], OWNER)), {'6'})
        for second in (
            NEW_META | {'id': OLD}, NEW_META | {'name': proof.LABELS[0]},
            NEW_META | {'createdById': '421'}, NEW_META | {'roleName': 'root'},
            NEW_META | {'expiresIn': 'never'}, NEW_META | {'token': 'unreviewed-field-contaminant'},
            NEW_META | {'id': int(NEW)}, NEW_META | {'createdAt': 'tomorrow'},
        ):
            with self.assertRaises(ValueError):
                proof.key_inventory([OLD_META, second], OWNER)

    def test_complete_counted_page_not_approximate_or_filtered(self):
        meta = {'page': 1, 'pageSize': proof.PAGE['pageSize'], 'count': 1, 'totalPage': 1}
        self.assertEqual(proof.counted({'data': [OLD_META], 'meta': meta}), [OLD_META])
        for wrong in (meta | {'count': True}, meta | {'count': 2}, meta | {'totalPage': 2},
                      {'hasNext': False, 'page': 1, 'pageSize': 32}, meta | {'page': 2}):
            with self.assertRaisesRegex(ValueError, 'unproven'):
                proof.counted({'data': [OLD_META], 'meta': wrong})

    def test_revocation_is_not_expiry_role_loss_or_generic_denial(self):
        def body(code):
            return {'errors': [{'code': code, 'message': 'fixed synthetic outcome'}]}
        proof.deny(body('BLOCKED_TOKEN'), 'BLOCKED_TOKEN')
        for code in ('EXPIRED_TOKEN', 'EXPIRED_SESSION', 'USER_HAS_NO_ROLES_ERR', None):
            with self.assertRaisesRegex(ValueError, 'wrong native denial'):
                proof.deny(body(code), 'BLOCKED_TOKEN')
        with self.assertRaisesRegex(ValueError, 'supplied data'):
            proof.deny(body('BLOCKED_TOKEN') | {'data': []}, 'BLOCKED_TOKEN')

    def test_only_native_opaque_keys_and_distinct_issuance(self):
        class Stub(proof.Wire):
            def reply(self, _name, **_):
                return 200, {'data': {'token': 'opaque-native-fixture-value'}}
        wire = Stub(None)
        self.assertEqual(wire.issue('synthetic-owner', proof.LABELS[0]), 'opaque-native-fixture-value')
        with self.assertRaisesRegex(ValueError, 'not distinct'):
            wire.issue('synthetic-owner', proof.LABELS[1])
        self.assertTrue(all('b64decode' not in line and 'jwt.' not in line
                            for line in (HERE/'api_key_rotation_ci.py').read_text().splitlines()))

    def test_wire_refuses_root_and_bulk_key_management_before_transport(self):
        class NeverOpen:
            def open(self, *_args, **_kwargs):
                raise AssertionError('non-admitted native request escaped')
        wire = proof.Wire(NeverOpen())
        for role, query in (('root', {'filterByTk': OLD}), ('admin', {'filterByTk': [OLD, NEW]}),
                            ('admin', {'filterByTk': OLD, 'filter': '{}'})):
            with self.assertRaises(ValueError):
                wire.request('/api/apiKeys:destroy', token='synthetic-owner', role=role, query=query, values={})

    def test_returned_secret_or_renewal_not_counted_as_read(self):
        class WireWithHeader(proof.Wire):
            def request(self, *_a, **_k):
                headers = Message()
                headers.add_header('Content-Type', 'application/json')
                headers.add_header('Set-Cookie', 'unexpected')
                return 200, headers, b'{"data":[]}'
        with self.assertRaisesRegex(ValueError, 'session replacement'):
            WireWithHeader(None).reply('schoolSites:list')

    def test_read_only_sql_has_no_raw_key_denylist_or_password_column(self):
        source = proof.snapshot_sql(('schoolSites', 'schoolPeople'))
        self.assertIn('REPEATABLE READ READ ONLY', source)
        self.assertIn('(SELECT count(*) FROM ONLY public."tokenBlacklist")', source)
        self.assertEqual(source.count('"tokenBlacklist"'), 1)
        self.assertNotRegex(source, r'\b(?:DELETE|UPDATE|INSERT|password|token)\b')
        self.assertIn('SELECT id,name,"createdById","roleName","expiresIn","createdAt"', source)
        self.assertNotIn('SELECT * FROM ONLY public."apiKeys"', source)
        for wrong in ('users', 'schoolFoo; DROP', 'schoolFoo"'):
            with self.assertRaises(ValueError):
                proof.snapshot_sql((wrong,))

    def test_unrelated_footprint_or_session_drift_is_failure(self):
        prior = {'clock': 1, 'key_count': 2, 'blocked_count': 0, 'keys': [], 'sessions': [['a']], 'state': {'sites': [1]}}
        after = prior | {'clock': 2, 'key_count': 1, 'blocked_count': 1}
        proof.unchanged(prior, after, keys=1, blocked=1)
        for altered in (after | {'key_count': True}, after | {'sessions': [['b']]},
                        after | {'state': {'sites': [2]}}, after | {'clock': 0}):
            with self.assertRaises(ValueError):
                proof.unchanged(prior, altered, keys=1, blocked=1)

    def test_sink_boundaries_are_pre_issuance_and_not_shared(self):
        local = Path('/opt/otkrytie-v2-ci.ABC123/period-lifecycle/key-fixture')
        env = fixture.server_env(local)
        self.assertNotIn('GITHUB_ACTIONS', env)
        self.assertEqual((env['LOGGER_SILENT'], env['LOGGER_TRANSPORT'], env['DB_LOGGING']), ('true', 'console', 'off'))
        cfg = fixture.gateway_config(local)
        self.assertIn('listen 127.0.0.1:18443 ssl;', cfg)
        self.assertIn('proxy_pass http://127.0.0.1:13004;', cfg)
        self.assertIn('proxy_next_upstream off;', cfg)
        self.assertIn('access_log off;', cfg)
        self.assertNotIn('http://127.0.0.1:13000', cfg)
        for method, actions in (('GET', proof.GET_ACTIONS), ('POST', proof.POST_ACTIONS)):
            for action in actions:
                self.assertIn(f'location = /api/{action} {{ if ($request_method != {method})', cfg)
        self.assertIn('location / { return 404; }', cfg)
        sql = fixture.quiet_db_commands('otkrytie_ci_key_0123456789abcdef')
        self.assertIn("SET log_min_error_statement TO 'panic'", sql)
        self.assertIn("SET log_parameter_max_length_on_error TO '0'", sql)
        for denied in ('otkrytie_v2_period_lifecycle', fixture.PRIMARY_TEMPLATE, 'otkrytie_ci_key_0123456789abcdef;--'):
            with self.assertRaises(ValueError):
                fixture.quiet_db_commands(denied)
        stock = fixture.STOCK.read_text()
        self.assertLess(stock.index('isDiscarded(app.requestLogger)'), stock.index('startHttpServer'))
        self.assertLess(stock.index('app.auditManager.logger'), stock.index('startHttpServer'))
        self.assertLess(stock.index('log_min_error_statement'), stock.index('startHttpServer'))
        self.assertIn("!('GITHUB_ACTIONS' in env)", stock)

    def test_native_case_is_after_previous_archive_and_not_main_smoke(self):
        wiring = (HERE/'period_lifecycle_ci.py').read_text()
        self.assertLess(wiring.index("'--period-lifecycle', '--pre-workbook'"),
                        wiring.index('api_key_rotation_runtime_ci.verify(root, names, key_plan)'))
        self.assertLess(wiring.index('pre_workbook_runtime_ci.verify('),
                        wiring.index('api_key_rotation_runtime_ci.verify(root, names, key_plan)'))
        self.assertNotIn('api_key_rotation', (HERE/'test-school-acl.py').read_text())
        self.assertLess(wiring.index('api_key_rotation_runtime_ci.prepare(root)'),
                        wiring.index('verify_lifecycle(target, upgrade, reapply=reapply)'))

    def test_key_origin_refuses_post_upgrade_db_without_requesting_its_metadata(self):
        forbidden = Mock(side_effect=AssertionError('unexpected database projection'))
        self.assertEqual(fixture.PRIMARY_TEMPLATE, 'otkrytie_v2_ci')
        for name in ('otkrytie_v2_period_lifecycle', 'postgres', 'otkrytie_ci_key_wrong'):
            with self.assertRaisesRegex(ValueError, 'fixed pre-upgrade'):
                fixture.physical_origin(forbidden, name)
        forbidden.assert_not_called()

    def test_origin_pin_checks_real_identity_shape_profile_and_key_free_controls(self):
        database = fixture.PRIMARY_TEMPLATE
        profile = fixture.model.load_module('test_key_profile', 'configure-plugins.py')
        _, required, excluded = profile.load_profile()
        flags = b'\n'.join((name + '|t').encode() for name in required) + b'\n' + b'\n'.join(
            (name + '|f').encode() for name in excluded)
        exact = {'db': database, 'keys': 0, 'denials': 0, 'issuerRoles': 2, 'issuerUsers': 0,
                 'enabledWorkflows': 0, 'visibleCount': 1, 'sites': [['17', 'closed', False], ['19', 'internal', True]]}

        def catalog(statement):
            self.assertIn("WHERE datname='" + database + "'", statement)
            return json.dumps(['6000', database, fixture.PG_ROLE, 'UTF8', False, True, 0]).encode()

        def query(statement, controls=exact):
            if statement == fixture.PROFILE_ROWS:
                return flags
            self.assertEqual(statement, fixture.CONTROL_ROWS)
            return json.dumps(controls).encode()

        snapshot = fixture.inspect_origin(catalog, query, database, profile)
        self.assertEqual((snapshot.oid, snapshot.profile, snapshot.sites), ('6000', flags,
                         (('17', 'closed', False), ('19', 'internal', True))))
        for wrong in (exact | {'keys': 1}, exact | {'denials': False}, exact | {'issuerUsers': 1},
                      exact | {'enabledWorkflows': 1}, exact | {'visibleCount': 2},
                      exact | {'sites': [['17', 'closed', False], ['17', 'internal', True]]}):
            with self.assertRaises(ValueError):
                fixture.inspect_origin(catalog, lambda stmt: query(stmt, wrong), database, profile)
        with self.assertRaisesRegex(ValueError, 'profile mismatch'):
            fixture.inspect_origin(catalog, lambda stmt: flags.replace(b'@nocobase/plugin-ai|f',
                                                                      b'@nocobase/plugin-ai|t'), database, profile)

    def test_held_clone_must_match_exact_preparation_and_be_distinct(self):
        witness = (('17', 'closed', False), ('19', 'internal', True))
        source = fixture.Origin('6000', b'admitted package flags', witness)
        clone = fixture.Origin('6001', source.profile, witness)
        fixture.matching_preparation(source, clone)
        for other in (source, fixture.Origin('6001', b'other profile', witness),
                      fixture.Origin('6001', source.profile, (witness[0], ('20', 'internal', True)))):
            with self.assertRaisesRegex(ValueError, 'does not match'):
                fixture.matching_preparation(source, other)

    def test_preparation_clones_primary_and_never_starts_the_key_app(self):
        once = (HERE/'api_key_rotation_runtime_ci.py').read_text()
        prepare, verify = once.split('def prepare(root):', 1)[1].split('def verify(root, names, plan):', 1)
        self.assertIn("native.postgres('createdb', *DB_ARGS, '-T', PRIMARY_TEMPLATE", prepare)
        self.assertNotIn('launch(private', prepare)
        self.assertIn('inspect_origin(postgres, pg, database, profile)', prepare)
        self.assertIn('primary_now == plan.source and clone_now == plan.admitted', verify)
        self.assertIn("source = root.parent / 'app'", verify)
        self.assertNotIn("native.postgres('createdb'", verify)
        self.assertNotIn('otkrytie_v2_period_lifecycle', prepare + verify)



    def test_exact_systemd_stop_evidence_has_no_pending_pid_or_job(self):
        safe = b'LoadState=loaded\nActiveState=inactive\nMainPID=0\nControlPID=0\n'
        self.assertTrue(fixture.stopped_evidence(0, safe, b''))
        self.assertFalse(fixture.stopped_evidence(1, safe, b''))
        self.assertFalse(fixture.stopped_evidence(0, safe, b'1 owned.service start waiting\n'))
        for altered in (b'', safe.replace(b'MainPID=0', b'MainPID=42'), safe.replace(b'ControlPID=0', b'ControlPID=15'),
                        safe.replace(b'ActiveState=inactive', b'ActiveState=activating'),
                        safe + b'ControlPID=1\n', safe.replace(b'ControlPID=0\n', b'')):
            with self.subTest(altered=altered):
                self.assertFalse(fixture.stopped_evidence(0, altered, b''))
        self.assertTrue(fixture.stopped_evidence(5, b'LoadState=not-found\nActiveState=inactive\n', b''))
        self.assertFalse(fixture.stopped_evidence(5, b'LoadState=not-found\nActiveState=active\n', b''))

    def test_uncertain_shutdown_leaves_database_and_runtime_unmodified(self):
        nonce = '0123456789abcdef'
        unit, database = 'otkrytie-key-ci-' + nonce + '.service', 'otkrytie_ci_key_' + nonce
        for stopped, port, backends, launch_acknowledged in (
            (False, None, None, True), (RuntimeError('uncertain'), None, None, True),
            (True, None, None, False), (True, [1], None, True),
            (True, [], RuntimeError('uncertain'), True), (True, [], b'1', True), (True, [], b'unknown', True),
        ):
            with self.subTest(stopped=stopped, port=port, backends=backends, acknowledged=launch_acknowledged), tempfile.TemporaryDirectory() as folder:
                retained = Path(folder) / ('otkrytie-key-ci-' + nonce + '-fixture')
                retained.mkdir(mode=0o700)
                fixed = retained.stat()
                listener = Mock(return_value=port)
                query = Mock(return_value=backends) if not isinstance(backends, Exception) else Mock(side_effect=backends)
                stopper = Mock(return_value=stopped) if not isinstance(stopped, Exception) else Mock(side_effect=stopped)
                with patch.object(fixture, 'stop_service', stopper), patch.object(fixture.native, 'listener', listener), \
                     patch.object(fixture.native, 'query', query), patch.object(fixture.isolated, 'https_listener', return_value=False), \
                     patch.object(fixture.native, 'postgres') as drop, patch.object(fixture.shutil, 'rmtree') as remove:
                    with self.assertRaisesRegex(ValueError, 'isolated runtime retained'):
                        fixture.finish(retained, (fixed.st_dev, fixed.st_ino), unit, database,
                                       created=True, launch_attempted=True, launch_acknowledged=launch_acknowledged)
                    drop.assert_not_called()
                    remove.assert_not_called()
                self.assertTrue(retained.is_dir())

    def test_nonforce_drop_and_removal_only_after_both_process_and_db_evidence(self):
        nonce = '0123456789abcdef'
        unit, database = 'otkrytie-key-ci-' + nonce + '.service', 'otkrytie_ci_key_' + nonce
        for completed in (True, False):
            with self.subTest(completed=completed), tempfile.TemporaryDirectory() as folder:
                retained = Path(folder) / ('otkrytie-key-ci-' + nonce + '-fixture')
                retained.mkdir(mode=0o700)
                fixed = retained.stat()
                events = []
                def stop(name):
                    events.append('stopped')
                    return name == unit
                def query(host_db, sql):
                    self.assertEqual(host_db, 'postgres')
                    self.assertIn(database, sql)
                    events.append('drained' if 'pg_stat_activity' in sql else 'dropped')
                    return b'0'
                def drop(*args):
                    self.assertEqual(args, ('dropdb', *fixture.DB_ARGS, database))
                    events.append('ordinary drop')
                    if not completed:
                        raise ValueError('ambiguous drop')
                def remove(path):
                    self.assertEqual(path, retained)
                    events.append('remove')
                with patch.object(fixture, 'stop_service', stop), patch.object(fixture.native, 'listener', return_value=[]), \
                     patch.object(fixture.isolated, 'https_listener', return_value=False), patch.object(fixture.native, 'query', query), \
                     patch.object(fixture.native, 'postgres', drop), patch.object(fixture.shutil, 'rmtree', remove):
                    args = (retained, (fixed.st_dev, fixed.st_ino), unit, database)
                    if completed:
                        fixture.finish(*args, created=True, launch_attempted=True, launch_acknowledged=True)
                        self.assertEqual(events, ['stopped', 'drained', 'ordinary drop', 'dropped', 'remove'])
                    else:
                        with self.assertRaisesRegex(ValueError, 'isolated runtime retained'):
                            fixture.finish(*args, created=True, launch_attempted=True, launch_acknowledged=True)
                        self.assertEqual(events, ['stopped', 'drained', 'ordinary drop'])

    def test_retained_program_source_is_independent_of_smoke_exit(self):
        with tempfile.TemporaryDirectory() as folder:
            top = Path(folder).resolve()
            original = top/'smoke'
            current = original/'period-lifecycle'
            source = current/'app'
            runner = top/'_temp'
            runner.mkdir(mode=0o700)
            retained = runner/'key-fixture'
            retained.mkdir(mode=0o700)
            modules = source/'node_modules'
            for extension in ('app', 'cli-v1'):
                dest = modules/'@nocobase'/extension
                dest.mkdir(parents=True, mode=0o700)
                (dest/'program.js').write_text('synthetic pinned module')
            (modules/'.bin').mkdir()
            (modules/'.bin/retained-program').symlink_to('../@nocobase/app/program.js')
            for name in ('package.json', 'yarn.lock', 'tsconfig.json', 'tsconfig.server.json'):
                (source/name).write_text('synthetic reviewed manifest')
            (source/'runtime.env').write_text('not-a-reviewed-package-file')
            with patch.dict(os.environ, {'RUNNER_TEMP': str(runner)}):
                self.assertEqual(fixture.staging_root(current), runner)
            bad = original/'_temp'
            bad.mkdir(mode=0o700)
            with patch.dict(os.environ, {'RUNNER_TEMP': str(bad)}):
                with self.assertRaisesRegex(ValueError, 'nonindependent'):
                    fixture.staging_root(current)
            fingerprint = fixture.native.shared_source_state(source)
            review = fixture.retain_dependency_source(source, retained, fingerprint)
            self.assertFalse((review/'runtime.env').exists())
            shutil.rmtree(original)  # Simulate only the synthetic parent scratch being removed.
            self.assertEqual(fixture.native.shared_source_state(review), fingerprint)
            self.assertTrue((review/'node_modules/.bin/retained-program').resolve(strict=True).is_relative_to(review))


if __name__ == '__main__':
    unittest.main()
