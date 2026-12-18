#!/usr/bin/env python3
"""Read-only tests for the inert CF-02 comparison (no real services or networking)."""
import errno
import io
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from contextlib import nullcontext, redirect_stdout

import native_backup_mount_ab_ci as ab


NONCE = '0011223344556677'
PARENT = Path('/opt/otkrytie-v2-cf02.X1x1X1')
UID = 1001
VFS = os.ST_RDONLY | os.ST_NOSUID | os.ST_NODEV | os.ST_NOEXEC


class TestInertMount(unittest.TestCase):
    def test_only_run_property_changes(self):
        fixture, source, seal = ab.paths(PARENT, NONCE)
        with patch.object(ab.os, 'getuid', return_value=UID), patch.object(ab.os, 'getgid', return_value=UID):
            args = {mode: ab.argv_for(mode, NONCE, PARENT, ('192.0.2.1', 34567), fixture / ('log-' + mode))
                    for mode in ('a', 'b')}
        def properties(mode):
            return {arg.removeprefix('--property=') for arg in args[mode]
                    if arg.startswith('--property=') and 'StandardOutput=' not in arg}
        self.assertEqual(properties('a') - properties('b'), {ab.MOUNT_OPTIONS[0]})
        self.assertEqual(properties('b') - properties('a'), {ab.MOUNT_OPTIONS[1]})
        self.assertEqual(properties('a') & properties('b'),
                         {*ab.POLICY, f'ReadWritePaths={fixture}', f'InaccessiblePaths={source}',
                          f'InaccessiblePaths={seal}', 'StandardError=inherit'})
        for mode, argv in args.items():
            self.assertIn('--wait', argv)
            self.assertIn('--unit=' + ab.phase(mode, NONCE), argv)
            self.assertIn('--working-directory=' + str(fixture), argv)
            self.assertEqual(argv[-8:], ['--inert-worker', mode, NONCE, str(UID), str(UID),
                                         str(PARENT), '192.0.2.1', '34567'])
            self.assertNotIn('INIT_ROOT', ' '.join(argv))
            self.assertNotIn('postgres', ' '.join(argv))
            self.assertNotIn('yarn', ' '.join(argv))
            self.assertNotIn('upload', ' '.join(argv))

    def test_tmpfs_requires_all_mount_and_empty_inode_proofs(self):
        inode = SimpleNamespace(st_mode=stat.S_IFDIR, st_dev=50, st_ino=1)
        flags = SimpleNamespace(f_flag=VFS, f_files=16, f_ffree=15)
        expected = '184 77 0:70 / /run ro,nosuid,nodev,noexec - tmpfs tmpfs ro,mode=000,nr_inodes=16'
        ab.run_mount(expected, 'b', inode, flags, inode)
        ab.run_mount(expected, 'a', inode, flags, inode)
        for mount, actual, stats, alias in (
            (expected.replace('ro,nosuid', 'rw,nosuid'), inode, flags, inode),
            (expected.replace('tmpfs tmpfs', 'ext4 device'), inode, flags, inode),
            (expected.replace('/ /run', '/somewhere /run'), inode, flags, inode),
            (expected + '\n' + expected.replace('/ /run', '/ /run/escape'), inode, flags, inode),
            (expected + '\n' + expected, inode, flags, inode),
            (expected, inode, SimpleNamespace(f_flag=VFS, f_files=16, f_ffree=14), inode),
            (expected, inode, SimpleNamespace(f_flag=VFS, f_files=0, f_ffree=0), inode),
            (expected, inode, SimpleNamespace(f_flag=VFS & ~os.ST_NOEXEC, f_files=16, f_ffree=15), inode),
            (expected, SimpleNamespace(st_mode=stat.S_IFDIR|0o700, st_dev=50, st_ino=1), flags, inode),
            (expected, inode, flags, SimpleNamespace(st_dev=50, st_ino=2)),
        ):
            with self.subTest(mount=mount, stats=stats), self.assertRaises(ab.Refused):
                ab.run_mount(mount, 'b', actual, stats, alias)

    def test_permission_denial_is_not_missing_or_timeout(self):
        for error in (errno.EACCES, errno.EPERM):
            ab.denied('/run', opener=Mock(side_effect=OSError(error, 'not reported')))
        for error in (errno.ENOENT, errno.ETIMEDOUT):
            with self.assertRaises(OSError):
                ab.denied('/run', opener=Mock(side_effect=OSError(error, 'not reported')))
        with patch.object(ab.os, 'close') as close, self.assertRaises(ab.Refused):
            ab.denied('/run', opener=Mock(return_value=72))
        close.assert_called_once_with(72)

    def test_owned_address_cannot_be_replaced_with_unadvertised_address(self):
        announced = b'[{"addr_info":[{"scope":"global","local":"192.0.2.10"}]}]'
        with patch.object(ab.harness, 'run', return_value=announced):
            ab.own_address('192.0.2.10')
            for bad in ('192.0.2.11', '127.0.0.1', '224.0.0.1'):
                with self.assertRaises(ab.Refused):
                    ab.own_address(bad)

    def test_live_mount_probe_has_ordered_real_control_witness(self):
        status = {b'LoadState': b'loaded', b'Result': b'exit-code', b'ExecMainCode': b'1',
                  b'ExecMainStatus': b'226'}
        self.assertEqual(ab.disposition(1, status, b''), ('preexec-namespace-refused', 'unobserved'))
        self.assertEqual(ab.disposition(1, status, b'CF02 inert proof=uid\n'), ('blocked', 'uid'))
        self.assertEqual(ab.disposition(0, status, ab.PASSED), ('blocked', 'unobserved'))
        stages = (*ab.WORKER_ORDER, 'owned-endpoint', 'loopback-attempt', 'loopback-ok', 'udp-attempt',
                  'udp-denied-eperm', 'ipv6-attempt', 'ipv6-denied')
        trace = '\n'.join(ab.PROOF + stage for stage in stages).encode() + b'\n' + ab.PASSED
        inactive_ok = {b'LoadState': b'not-found', b'ActiveState': b'inactive'}
        self.assertEqual(ab.disposition(0, inactive_ok, trace), ('proved-inert', 'ipv6-denied'))
        self.assertEqual(ab.disposition(0, {}, trace)[0], 'blocked')
        for raw in (trace.replace(b'udp-denied-eperm', b'udp-permitted'),
                    trace.replace(b'CF02 inert proof=run-mask\n', b''),
                    trace.replace(b'cgroup', b'unverified-foreign-cgroup'),
                    trace + b'\nmore text'):
            self.assertEqual(ab.disposition(0, inactive_ok, raw)[0], 'blocked')

    def test_cleanup_proof_checks_queued_and_active_units(self):
        name = ab.phase('a', NONCE)
        expected = {b'LoadState':b'loaded', b'ActiveState':b'failed', b'MainPID':b'0', b'ControlPID':b'0'}
        with patch.object(ab, 'unit_status', return_value=expected), patch.object(ab, 'no_job', return_value=True):
            ab.stopped(name)
            with self.assertRaises(ab.Refused):
                ab.stopped(name, must_not_exist=True)
        for state, job in ((expected, False), (expected | {b'MainPID':b'123'}, True),
                           (expected | {b'ActiveState':b'active'}, True)):
            with patch.object(ab, 'unit_status', return_value=state), patch.object(ab, 'no_job', return_value=job):
                with self.assertRaises(ab.Refused):
                    ab.stopped(name)

    def test_diagnostic_cannot_unlock_baseline_native_step(self):
        workflow = (Path(__file__).resolve().parents[1] / '.github/workflows/nocobase-v2.yml').read_text('utf-8')
        native = workflow.split('  native-v2:\n', 1)[1]
        guard = native.index('python3 -B v2/native_backup_mount_ab_ci.py')
        for later in ('actions/setup-node', 'Start native PostgreSQL', 'bash v2/smoke-ci.sh'):
            self.assertGreater(native.index(later), guard)
        self.assertNotIn('continue-on-error:', native[:guard])
        self.assertIn('exit 1  # This comparison must never admit native acceptance.',
                      native[guard:native.index('actions/setup-node')])

        info = SimpleNamespace(st_mode=stat.S_IFDIR|0o700, st_uid=UID, st_dev=13, st_ino=27)
        env = {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted'}
        for first in ('preexec-namespace-refused', ab.Refused('unit not stopped')):
            output = io.StringIO()
            with patch.dict(ab.os.environ, env, clear=True), patch.object(ab.os, 'geteuid', return_value=UID), \
                 patch.object(ab.os, 'getegid', return_value=UID), patch.object(ab.os, 'getuid', return_value=UID), \
                 patch.object(ab.os, 'getgid', return_value=UID), patch.object(ab.os, 'umask'), \
                 patch.object(ab.secrets, 'token_hex', return_value=NONCE), patch.object(ab.Path, 'lstat', return_value=info), \
                 patch.object(ab.Path, 'mkdir'), patch.object(ab.Path, 'resolve', return_value=PARENT), \
                 patch.object(ab.harness, 'run', side_effect=[os.fsencode(PARENT), b'']), \
                 patch.object(ab.harness, 'private_file'), patch.object(ab, 'clean_tmp'), \
                 patch.object(ab.harness, 'closed_local_endpoint', return_value=nullcontext(('192.0.2.1', 34567))), \
                 patch.object(ab, 'compare', side_effect=[first, 'proved-inert']) as compare, \
                 patch.object(ab.shutil, 'rmtree') as remove, redirect_stdout(output):
                if isinstance(first, Exception):
                    with self.assertRaises(ab.Refused):
                        ab.main()
                    self.assertEqual(compare.call_count, 1)
                    remove.assert_not_called()
                else:
                    with self.assertRaisesRegex(SystemExit, 'native acceptance remains blocked'):
                        ab.main()
                    self.assertEqual([call.args[0] for call in compare.call_args_list], ['a', 'b'])
                    self.assertIn('comparison=isolated-to-runtime-mask-in-inert-test', output.getvalue())
                    remove.assert_called_once_with(PARENT)

    def test_no_host_launch_from_local_environment(self):
        with patch.dict(ab.os.environ, {}, clear=True), patch.object(ab.harness, 'run') as launched:
            with self.assertRaises(ab.Refused):
                ab.main()
            launched.assert_not_called()


if __name__ == '__main__':
    unittest.main()
