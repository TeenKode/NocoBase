#!/usr/bin/env python3
"""Read-only regression gates for the stock synthetic restore witness."""
from contextlib import ExitStack, redirect_stdout
import errno
import io
import json
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import warnings
import zipfile

import native_backup_api_ci as api
import native_backup_fence_ci as fence
import native_backup_online_ci as online
import native_backup_lab_ci as lab_control
from native_backup_lab_ci import Refused


PIN = '@nocobase/plugin-backups'
AI = '@nocobase/plugin-ai'
MCP = '@nocobase/plugin-mcp-server'
PUBLIC = '@nocobase/plugin-public-forms'
UNIT = 'otkrytie-cf02-ci-0011223344556677-pg.service'
ARGS = ['1001', '1001', UNIT, '192.0.2.8', '23456', '-', '--', '/usr/bin/true']
FAKE = b'PGDMP-synthetic parser test; never restored'
NAME = 'test.txt'
UNTRUSTED = 'not logged'


def zip_fixture(*, meta=None, key=b'private-fixture-key', asset=api.FILE_BODY, entries=()):
    metadata = {'metadataVersion': 2, 'version': '2.2.53', 'enableFilesBackup': True,
                'database': {'dialect': 'postgres', 'toolchain': 'postgres', 'schema': 'public',
                             'version': 'PostgreSQL 17.12', 'backupClientVersion': 'pg_dump 17.12'},
                'plugins': [{'packageName': PIN}]}
    out = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(out, 'w') as archive:
        warnings.simplefilter('ignore', UserWarning)
        archive.writestr('data', FAKE)
        archive.writestr('_metadata.json', json.dumps(metadata) if meta is None else meta)
        archive.writestr('uploads/test.txt', asset)
        if key is not None:
            archive.writestr('aes_key.dat', key)
        for name, body in entries:
            archive.writestr(name, body)
    return out.getvalue()


def log(*parts):
    return b'\n'.join(parts)


class TestStockBackup(unittest.TestCase):
    def test_archive_stays_exact_and_bounds_shape(self):
        key = b'private-fixture-key'
        files = {NAME: online.sha(api.FILE_BODY)}
        raw = zip_fixture()
        out = api.native_archive(raw, NAME, files, key)
        self.assertEqual((out.data, out.payload, out.aes, out.plugins, out.sha256),
                         (FAKE, raw, key, frozenset({PIN}), online.sha(raw)))
        out.verify_seal()
        for variant in (
            zip_fixture(meta='{"database": {}, "database": {}}'),
            zip_fixture(asset=b'wrong'), zip_fixture(key=None), zip_fixture(key=b'wrong'),
            zip_fixture(entries=(('data', UNTRUSTED),)),
            zip_fixture(entries=(('uploads/../data', UNTRUSTED),)),
            zip_fixture(entries=(('ai/mcp/servers.json', UNTRUSTED),)),
            zip_fixture(entries=(('storage/config/.env', UNTRUSTED),)),
            zip_fixture(entries=(('uploads/test.txt/extra', UNTRUSTED),)),
        ):
            with self.subTest(size=len(variant)), self.assertRaises(Refused):
                api.native_archive(variant, NAME, files, key)
        self.assertIsNone(api.native_archive(zip_fixture(key=None), NAME, files, None).aes)

    def test_only_exact_flag_changes(self):
        ident = {'version': '2.2.53', 'installed': True}
        before = {PIN: (True, ident), AI: (False, ident), MCP: (False, ident), PUBLIC: (False, ident)}
        self.assertEqual(online.allowed_delta(before, before), set())
        for compatible in ({AI}, {MCP}, {AI, MCP}):
            self.assertEqual(online.allowed_delta(before, before | {name: (True, ident) for name in compatible}),
                             compatible)
        for changed in (
            before | {PUBLIC: (True, ident)}, before | {PIN: (False, ident)},
            before | {AI: (True, ident | {'options': {'bad': True}})},
            before | {MCP: (True, ident | {'version': '2.2.54'})},
            {name: value for name, value in before.items() if name != MCP},
            before | {'plugin-extra': (False, ident)},
        ):
            with self.subTest(changed=changed), self.assertRaises(Refused):
                online.allowed_delta(before, changed)

    def test_status_is_not_target_recovery(self):
        self.assertFalse(online.completed_generation(b'204'))
        self.assertFalse(online.completed_generation(b'finished archive step'))
        self.assertFalse(online.completed_generation(online.SYNC_DB))
        self.assertTrue(online.completed_generation(log(online.SYNC_DB, online.UPGRADE)))
        for trace in (online.UPGRADE, log(online.UPGRADE, online.SYNC_DB),
                      log(online.SYNC_DB, b'Trying to revert', online.UPGRADE),
                      log(online.SYNC_DB, online.UPGRADE, online.UPGRADE),
                      log(online.SYNC_DB, b'Error restoring backup', online.UPGRADE)):
            with self.subTest(trace=trace), self.assertRaises(Refused):
                online.completed_generation(trace)
        client = SimpleNamespace(action=Mock(return_value=(204, None)))
        target = SimpleNamespace(trace=Mock(return_value=log(online.SYNC_DB, online.UPGRADE)))
        with patch.object(online, 'ready') as ready:
            self.assertFalse(online.wait_restore(target, client, ('token', 'root'), 'known-task', 123))
            ready.assert_called_once()
            self.assertEqual(client.action.call_args.kwargs['query'], {'task': 'known-task'})
            client.action.return_value = (200, None)
            with self.assertRaises(Refused):
                online.wait_restore(target, client, ('token', 'root'), 'known-task', 123)
            ready.assert_called_once()

    def test_sequence_checks_are_not_vacuous(self):
        lab = SimpleNamespace(db='fixture', sql=Mock(), pg=Mock(return_value=b'known physical schema'))
        witness = b'\n'.join(name + b'|17|t' for name in sorted(online.OWNED_SEQUENCES))
        for missing in (b'', b'\n'.join(witness.splitlines()[1:])):
            lab.sql.side_effect = lambda statement, **_: (missing if '\\gexec' in statement else b'')
            with self.assertRaises(Refused):
                online.snapshot(lab)
        lab.sql.side_effect = lambda statement, **_: (witness if '\\gexec' in statement else b'')
        self.assertEqual(online.snapshot(lab)[2], witness)

    def test_no_ai_or_other_api_calls(self):
        client = api.NativeApi('restore')
        with patch.object(client.opener, 'open') as opened:
            for path in ('/api/mcp', '/api/ai:chat', '/api/aiMcpClients:list', '/api/llmServices:list',
                         '/api/telemetry:get', '/api/attachments:../mcp'):
                with self.subTest(path=path), self.assertRaises(Refused):
                    client.send(path)
            opened.assert_not_called()

    def test_unsigned_or_wrong_stage_cannot_submit(self):
        archive = api.native_archive(zip_fixture(key=None), NAME, {NAME: online.sha(api.FILE_BODY)}, None)
        for kind, actor, expected in (('source', ('token', api.ROOT_ROLE), (200, 201)),
                                       ('restore', None, (200, 201)),
                                       ('restore', ('token', api.READER), api.DENIED),
                                       ('refusal', ('token', api.ROOT_ROLE), (200, 201))):
            client = api.NativeApi(kind)
            with patch.object(client, 'multipart') as send:
                with self.assertRaises(Refused):
                    client.upload_archive(archive, actor, admit=Mock(), expected=expected)
                send.assert_not_called()

    def test_single_upload_ack_or_refusal(self):
        archive = api.native_archive(zip_fixture(key=None), NAME, {NAME: online.sha(api.FILE_BODY)}, None)
        client = api.NativeApi('restore')
        task = '7a2584ea-4dbf-467a-8fd0-5cf834847498'
        with patch.object(client, 'multipart', return_value=(200, json.dumps(
                {'data': {'task': task, 'status': 'ok'}}).encode())) as wire:
            admit = Mock()
            self.assertEqual(client.upload_archive(archive, ('token', 'root'), admit=admit), task)
            admit.assert_called_once_with('restore', archive, api.ROOT_ROLE)
            self.assertEqual(wire.call_args.args[:2], ('backups:upload', 'cf02-synthetic.nbdata'))
        with patch.object(client, 'multipart', return_value=(204, b'')) as wire:
            with self.assertRaises(Refused):
                client.upload_archive(archive, ('token', 'root'), admit=Mock())
            wire.assert_called_once()

    def test_admission_cannot_reopen_one_shot(self):
        archive = api.native_archive(zip_fixture(key=None), NAME, {NAME: online.sha(api.FILE_BODY)}, None)
        source = SimpleNamespace(directory=Path('/synthetic-source'), data=Path('/synthetic-source/pg'),
                                 units=set(), user='source', ident=b'101|source', app_key='source-key',
                                 app_port=13431, pg_port=15431)
        lab = SimpleNamespace(kind='restore', hide=(source.directory,), ident=b'102|target',
                              app_key='target-key', user='target', upload_roles=set(),
                              storage=Path('/synthetic-target/storage'), verify_app=Mock())
        with patch.object(online, 'listener', return_value=[]), \
             patch.object(online, 'private_bytes', return_value=archive.payload), \
             patch.object(online, 'no_connections_configured'):
            with self.assertRaises(Refused):
                online.guard_upload(source, lab, archive, Path('/sealed'))('restore', archive, api.READER)
            online.guard_upload(source, lab, archive, Path('/sealed'))('restore', archive, api.ROOT_ROLE)
            with self.assertRaises(Refused):
                online.guard_upload(source, lab, archive, Path('/sealed'))('restore', archive, api.ROOT_ROLE)
            lab.verify_app.assert_called_once()
        self.assertEqual(lab.upload_roles, {api.ROOT_ROLE})

    def test_fence_never_executes_when_not_proved(self):
        with patch.object(fence, 'owner_unit'), patch.dict(fence.os.environ, {}, clear=True), \
             patch.object(fence, 'probe', side_effect=ValueError('not isolated')), \
             patch.object(fence.os, 'execve') as execute:
            with self.assertRaises(ValueError):
                fence.launch(ARGS)
            execute.assert_not_called()
        output = io.StringIO()
        with patch.object(fence, 'owner_unit'), patch.object(fence, 'probe') as probe, \
             patch.dict(fence.os.environ, {'MCP_TOKEN': 'private'}, clear=True), \
             patch.object(fence.os, 'execve') as execute, redirect_stdout(output):
            with self.assertRaises(ValueError):
                fence.launch(ARGS)
            self.assertEqual(output.getvalue(), '')
            execute.assert_not_called()
            probe.assert_not_called()

    def test_in_unit_owner_failure_is_before_all_sockets(self):
        for cgroup, expected in (('5:name=systemd:/fixture/' + UNIT, ['wrapper', 'uid']),
                                 ('0::/system.slice/other.service', ['wrapper', 'uid'])):
            observed = []
            with patch.object(fence.os, 'getuid', return_value=1001), \
                 patch.object(fence.os, 'geteuid', return_value=1001), \
                 patch.object(fence.os, 'getgid', return_value=1001), \
                 patch.object(fence.os, 'getegid', return_value=1001), \
                 patch.object(fence.Path, 'read_text', return_value=cgroup), \
                 patch.object(fence, 'probe') as probe, patch.object(fence.os, 'execve') as execute:
                with self.assertRaises(ValueError):
                    fence.launch(ARGS, observed.append)
                self.assertEqual(observed, expected)
                probe.assert_not_called()
                execute.assert_not_called()

    def test_opaque_launcher_failure_safe_status_only(self):
        props = (b'LoadState=loaded\nResult=exit-code\nExecMainCode=1\nExecMainStatus=226\n'
                 b'IPAddressAllow=127.0.0.0/8\nIPAddressDeny=0.0.0.0/0\nSecret=private\n')
        verdict = lab_control.launch_diagnostic('pg', (1, b'permission denied: file /private'),
                                                 b'/private log', props)
        self.assertEqual(verdict, 'fixture startup refused: phase=pg launcher=1 unit=loaded/exit-code '
                                  'main=1/226 rules=configured fence=not-observed stage=not-observed '
                                  'refusal=unobserved diagnostic=permission mount=not-applicable '
                                  'protect-home=unobserved private-tmp=unobserved protect-system=unobserved')
        gated = (b'CF02 fence stage=wrapper\nCF02 fence stage=uid\nCF02 fence stage=unified-unit\n'
                 b'CF02 fence stage=loopback-ok\nCF02 fence stage=udp-permitted\n'
                 b'CF02 fence refusal=invalid-evidence\nthis should not leave private /tmp')
        verdict = lab_control.launch_diagnostic('pg', (0, b''), gated, props)
        self.assertIn('stage=udp-permitted refusal=invalid-evidence', verdict)
        self.assertNotIn('/tmp', verdict)
        self.assertNotIn('127.0.0.0', verdict)
        tampered = lab_control.launch_diagnostic('pg', ('raw-private-sentinel', b'secret'), gated +
                      b'\nCF02 fence stage=sensitive-data', props + b'ExecMainStatus=777\n')
        self.assertIn('unit=unobserved/unobserved', tampered)
        self.assertIn('stage=unrecognized', tampered)
        for hidden in ('raw-private-sentinel', 'sensitive-data', 'secret', '0.0.0.0'):
            self.assertNotIn(hidden, tampered)

    def test_timeout_or_spawn_failure_is_not_a_network_witness(self):
        from subprocess import TimeoutExpired
        for error, expected in ((TimeoutExpired(['private'], 1, stderr=b'marker'), ('timeout', b'marker')),
                                (PermissionError('private'), ('spawn-refused', b''))):
            with patch.object(lab_control.subprocess, 'run', side_effect=error) as attempt:
                self.assertEqual(lab_control.launcher_result(['env', 'private'], 1), expected)
                attempt.assert_called_once()
        self.assertEqual(fence.verdict(TimeoutError('private')), 'timeout')
        self.assertEqual(fence.verdict(PermissionError(errno.EPERM, 'private')), 'eperm')
        self.assertEqual(fence.verdict(OSError(999, 'private')), 'other-oserror')

    def test_failed_launch_retains_only_exact_unit_for_cleanup(self):
        lab = lab_control.Lab.__new__(lab_control.Lab)
        lab.nonce = '0011223344556677'
        lab.directory = Path('/synthetic-unit')
        lab.child_env, lab.endpoint, lab.hidden, lab.hide = {}, ('192.0.2.8', 23456), (), ()
        lab.units, lab.logs, lab.launch_outcomes, lab.reported_refusals = set(), {}, {}, set()
        visible = io.StringIO()
        with patch.object(lab_control, 'namespace_required_paths') as topology, \
             patch.object(lab_control, 'private_file', return_value=(1, 2)), \
             patch.object(lab_control, 'launcher_result', return_value=(1, b'private payload')) as launcher, \
             patch.object(lab, 'trace', return_value=b''), \
             patch.object(lab_control, 'run', return_value=b'LoadState=loaded\nResult=exit-code\n') as observer, \
             redirect_stdout(visible):
            with self.assertRaisesRegex(Refused, 'fixture startup refused: pg'):
                lab.launch('pg', ['/usr/bin/true'], active=True)
            lab.refused_launch('pg')
            self.assertIn('phase=pg launcher=1 unit=loaded/exit-code', visible.getvalue())
            self.assertEqual(visible.getvalue().count('startup evidence:'), 1)
            self.assertNotIn('private payload', visible.getvalue())
            self.assertEqual(lab.units, {UNIT})
            topology.assert_called_once_with(lab.directory, lab.directory, ())
            args = launcher.call_args.args[0]
            for prop in ('IPAddressDeny=any', 'IPAddressAllow=localhost',
                         'RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK', 'NoNewPrivileges=yes',
                         'ProtectSystem=strict', 'PrivateTmp=yes', 'InaccessiblePaths=/run'):
                self.assertIn('--property=' + prop, args)
            self.assertNotIn('--collect', args)
            self.assertEqual(observer.call_args.args[0][-1], UNIT)
            self.assertEqual(observer.call_args.args[0][2:4], ['systemctl', 'show'])

    def test_cleanup_cannot_erase_first_failure(self):
        lab = lab_control.Lab.__new__(lab_control.Lab)
        lab.nonce = '0011223344556677'
        lab.launch_outcomes = {'pg': ('spawn-refused', b'')}
        lab.reported_refusals, lab.units = set(), {UNIT}
        visible = io.StringIO()
        with patch.object(lab, 'trace', return_value=b'CF02 fence stage=wrapper\n'), \
             patch.object(lab_control, 'run', side_effect=Refused('stop unavailable')), redirect_stdout(visible):
            with self.assertRaisesRegex(Refused, 'stop unavailable'):
                with ExitStack() as stack:
                    stack.callback(lab_control.stop_unit, UNIT)
                    raise lab.refused_launch('pg')
        self.assertIn('launcher=spawn-refused unit=unobserved/unobserved', visible.getvalue())
        self.assertIn('stage=wrapper refusal=unobserved', visible.getvalue())
        self.assertEqual(visible.getvalue().count('startup evidence:'), 1)

    def test_capture_does_not_authorize_cleanup_of_a_live_unit(self):
        alive = b'LoadState=loaded\nActiveState=active\nMainPID=1234\nControlPID=0\n'
        stopped = b'LoadState=loaded\nActiveState=failed\nMainPID=0\nControlPID=0\n'
        for raw, jobs in ((alive, b''), (stopped, b'start job still queued')):
            with patch.object(lab_control, 'run', side_effect=(b'', raw, jobs)) as actor:
                with self.assertRaises(Refused):
                    lab_control.stop_unit(UNIT)
                self.assertEqual([call.args[0][-1] for call in actor.call_args_list], [UNIT] * 3)
        with patch.object(lab_control, 'run', side_effect=(b'', stopped, b'')):
            lab_control.stop_unit(UNIT)

    def test_exact_owned_namespace_status_releases_only_fixed_category(self):
        lab = lab_control.Lab.__new__(lab_control.Lab)
        lab.nonce = '0011223344556677'
        lab.directory, lab.hide = Path('/private-synthetic/restore'), ()
        lab.launch_outcomes, lab.reported_refusals, lab.units = {'pg': (1, b'')}, set(), {UNIT}
        visible = io.StringIO()
        properties = (b'LoadState=loaded\nResult=exit-code\nExecMainCode=1\nExecMainStatus=226\n'
                      b'ProtectHome=no\nPrivateTmp=yes\nProtectSystem=strict\n')
        raw = (b'journal contains private bits\n'
               b'systemd worker: Failed to set up mount namespacing: /run: No such file or directory\n')
        with patch.object(lab, 'trace', return_value=b''), \
             patch.object(lab_control, 'run', side_effect=(properties, raw)) as observed, redirect_stdout(visible):
            self.assertIsInstance(lab.refused_launch('pg'), Refused)
        line = visible.getvalue()
        self.assertIn('mount=host-run-mask/missing protect-home=no private-tmp=yes protect-system=strict', line)
        self.assertNotIn('/run', line)
        self.assertNotIn('journal contains', line)
        self.assertEqual([item.args[0][-1] for item in observed.call_args_list], [UNIT, UNIT])
        self.assertEqual(observed.call_args_list[-1].args[0][2:4], ['systemctl', 'status'])
        self.assertEqual(observed.call_args_list[-1].kwargs['expected'], (0, 3, 4))

    def test_namespace_status_does_not_read_post_exec_or_unknown_unit_logs(self):
        props = b'LoadState=loaded\nResult=exit-code\nExecMainCode=1\nExecMainStatus=226\n'
        for units, trace, state in (
            ({UNIT}, b'CF02 fence stage=wrapper\n', props),
            (set(), b'', props),
            ({UNIT}, b'', props.replace(b'ExecMainCode=1', b'ExecMainCode=2')),
        ):
            lab = lab_control.Lab.__new__(lab_control.Lab)
            lab.nonce = '0011223344556677'
            lab.units, lab.launch_outcomes, lab.reported_refusals = units, {'pg': (1,b'')}, set()
            visible = io.StringIO()
            with patch.object(lab, 'trace', return_value=trace), \
                 patch.object(lab_control, 'run', return_value=state) as observed, redirect_stdout(visible):
                lab.refused_launch('pg')
            observed.assert_called_once()
            self.assertEqual(observed.call_args.args[0][2:4], ['systemctl', 'show'])
            self.assertIn('mount=not-applicable', visible.getvalue())
        for invalid in ('/my/private/path', 'host-run-mask/raw-error', 'sensitive/path/missing'):
            verdict = lab_control.launch_diagnostic('pg', (1, b''), b'', props, invalid)
            self.assertIn('mount=unobserved', verdict)
            self.assertNotIn(invalid, verdict)

    def test_namespace_path_families_do_not_claim_unknown_errors(self):
        fixture = Path('/mock-lab/restore-X')
        hidden = (Path('/mock-lab/source-X'), Path('/mock-lab/verified.nbdata'))
        prefix = b'example: Failed to set up mount namespacing: '
        for path, kind in (
            (b'/run/systemd/mount-rootfs/run', 'host-run-mask'),
            (b'/run/systemd/mount-rootfs', 'namespace-root'),
            (b'/run/systemd/inaccessible/dir', 'inaccessible-node'),
            (b'/mock-lab/restore-X', 'fixture-writable'),
            (b'/mock-lab/source-X/sentinel', 'source-mask'),
            (b'/mock-lab/verified.nbdata', 'sealed-archive'),
            (b'/var/tmp/systemd-private-omitted', 'private-tmp'),
            (b'/home/sensitive-user', 'home'),
            (b'/somewhere/private', 'other-path'),
        ):
            with self.subTest(kind=kind):
                self.assertEqual(lab_control.namespace_evidence(prefix + path + b': Operation not permitted',
                                                               fixture, hidden), kind + '/not-permitted')
        self.assertEqual(lab_control.namespace_evidence(prefix + b'Invalid argument', fixture, hidden),
                         'no-path/invalid')
        self.assertEqual(lab_control.namespace_evidence(b'Failed at step NAMESPACE spawning executable',
                                                        fixture, hidden), 'unobserved')
        self.assertEqual(lab_control.namespace_evidence(prefix + b'/run: unknown journal text', fixture, hidden),
                         'host-run-mask/unknown-errno')
        self.assertEqual(lab_control.namespace_evidence(prefix + b'/run: Permission denied\n' +
                         prefix + b'/tmp: No such file or directory', fixture, hidden), 'ambiguous')

    def test_missing_or_unsafe_required_mount_fails_before_launch(self):
        lab = Path('/mock-lab/restore-1122334455667788')
        work = lab / 'app'
        source, archive = lab.parent / 'source-0011223344556677', lab.parent / 'verified.nbdata'
        dir_info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=1001)
        file_info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=1001, st_nlink=1)
        with patch.object(Path, 'is_dir', return_value=True), \
             patch.object(Path, 'resolve', autospec=True, side_effect=lambda self, **_: self), \
             patch.object(Path, 'stat', return_value=dir_info), patch.object(lab_control.os, 'geteuid', return_value=1001):
            with patch.object(Path, 'lstat', side_effect=[dir_info, file_info]):
                lab_control.namespace_required_paths(lab, work, (source, archive))
            with patch.object(Path, 'lstat', side_effect=FileNotFoundError('private')):
                with self.assertRaisesRegex(Refused, 'required source or sealed archive mask is absent'):
                    lab_control.namespace_required_paths(lab, work, (source, archive))
            with patch.object(Path, 'lstat', return_value=dir_info):
                with self.assertRaisesRegex(Refused, 'required sealed archive mask'):
                    lab_control.namespace_required_paths(lab, work, (archive,))

    def test_hidden_mount_requires_actual_denial(self):
        paths = ['/opt/otkrytie-v2-cf02.X1x1X1/source-0011223344556677/source-boundary',
                 '/opt/otkrytie-v2-cf02.X1x1X1/verified.nbdata']
        with patch.object(fence.os, 'open', side_effect=PermissionError(13, 'denied')) as denied:
            fence.assert_hidden(paths)
            self.assertEqual(denied.call_count, 2)
        with patch.object(fence.os, 'open', return_value=43), patch.object(fence.os, 'close') as close:
            with self.assertRaises(ValueError):
                fence.assert_hidden(paths)
            close.assert_called_once_with(43)
        with patch.object(fence.os, 'open', side_effect=FileNotFoundError(2, 'not proof')):
            with self.assertRaises(FileNotFoundError):
                fence.assert_hidden(paths)
        with patch.object(fence.os, 'open') as opened, self.assertRaises(ValueError):
            fence.assert_hidden(['/not-a-fixture'])
        opened.assert_not_called()

    def test_in_unit_probe_requires_loopback_udp_deny_and_no_ipv6(self):
        def run_probe(verdict, ipv6):
            listener, accepted, client, outgoing = [Mock() for _ in range(4)]
            for mock in (listener, accepted, client, outgoing):
                mock.__enter__ = Mock(return_value=mock)
                mock.__exit__ = Mock(return_value=False)
            accepted.recv.return_value = b'x'
            listener.accept.return_value = (accepted, ('127.0.0.1', 11111))
            listener.getsockname.return_value = ('127.0.0.1', 22222)
            if verdict:
                outgoing.sendto.side_effect = OSError(verdict, 'synthetic verdict')
            with patch.object(fence.socket, 'socket', side_effect=(listener, outgoing, ipv6)), \
                 patch.object(fence.socket, 'create_connection', return_value=client):
                fence.probe('192.0.2.8', 23456)
            accepted.recv.assert_called_once_with(1)
            outgoing.sendto.assert_called_once_with(b'x', ('192.0.2.8', 23456))

        for verdict in (errno.EPERM, errno.EACCES):
            run_probe(verdict, OSError(errno.EAFNOSUPPORT, 'no IPv6'))
        for verdict in (0, errno.ECONNREFUSED, errno.ENETUNREACH):
            with self.subTest(verdict=verdict), self.assertRaises((OSError, ValueError)):
                run_probe(verdict, OSError(errno.EAFNOSUPPORT, 'no IPv6'))
        open_ipv6 = Mock()
        open_ipv6.__enter__ = Mock(return_value=open_ipv6)
        open_ipv6.__exit__ = Mock(return_value=False)
        with self.assertRaises(ValueError):
            run_probe(errno.EPERM, open_ipv6)

    def test_bad_egress_probe_does_not_use_external_route(self):
        for value in ('127.0.0.1', '0.0.0.0', '224.0.0.1'):
            with patch.object(fence.socket, 'socket') as sock, self.assertRaises(ValueError):
                fence.probe(value, 23456)
            sock.assert_not_called()

    def test_refuses_nonhosted_entry_before_lab(self):
        with patch.dict(online.os.environ, {}, clear=True), patch.object(online, 'exercise') as exercise:
            with self.assertRaises(Refused):
                online.main(['/opt/user-system/app'])
            exercise.assert_not_called()

    def test_no_connection_config_uses_all_declared_catalogs(self):
        lab = SimpleNamespace(storage=Path('/nonexistent-cf02-storage'), home=Path('/nonexistent-cf02-home'),
                              temp=Path('/nonexistent-cf02-temp'), sql=Mock(return_value=b'0'))
        with patch.object(online, 'exists', return_value=True) as named, patch.object(online, 'file_layout'):
            online.no_connections_configured(lab, 'isolated_archive')
            for table in online.CONFIG_EMPTY + ('aiSettings',):
                self.assertIn(table, [call.args[1] for call in named.call_args_list])
        for table in online.CONFIG_EMPTY + ('aiSettings', 'dataSources', 'storages', 'backupSettings'):
            keyword = ('public.storages' if table == 'storages' else '"' + table + '"')
            lab.sql.side_effect = lambda sql, **_: b'1' if keyword in sql else b'0'
            with self.subTest(table=table), patch.object(online, 'exists', return_value=True), \
                 patch.object(online, 'file_layout'), self.assertRaises(Refused):
                online.no_connections_configured(lab)


if __name__ == '__main__':
    unittest.main()
