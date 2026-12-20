import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import installed_npm_inventory as inventory

PRIVATE = 'PRIVATE_NOT_IN_OUTPUT_4550'


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='inventory69-unit-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.app = self.base / 'app'
        self.app.mkdir(mode=0o700)
        self.modules = self.app / 'node_modules'
        self.modules.mkdir(mode=0o700)
        self.output = self.base / 'private'
        self.output.mkdir(mode=0o700)
        self.path = self.output / 'bom.cdx.json'
        self.deps = inventory.ROOT / 'v2' / 'dependencies'
        for name in ('package.json', 'yarn.lock'):
            shutil.copyfile(self.deps / name, self.app / name)
        with inventory.absolute_dir(self.app) as (fd, _):
            self.pin = inventory.load_pin(fd)
        for name, version in self.pin.direct.items():
            self.make(self.modules / name, name, version)

    def make(self, package, name, version, **metadata):
        package.mkdir(mode=0o700, parents=True, exist_ok=True)
        manifest = package / 'package.json'
        manifest.write_text(json.dumps({'name': name, 'version': version, **metadata}))
        return manifest

    def call(self, app=None, output=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        argv = ['--app', str(app or self.app), '--output', str(output or self.path)]
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = inventory.main(argv)
        self.assertNotIn(PRIVATE, stdout.getvalue() + stderr.getvalue())
        return code, stdout.getvalue(), stderr.getvalue()

    def bad(self, reason):
        status, stdout, stderr = self.call()
        self.assertEqual((1, '', 'Installed npm inventory: ' + reason + '\n'), (status, stdout, stderr))
        self.assertFalse(self.path.exists())
        self.assertEqual([], list(self.output.iterdir()))

    def test_lexical_semver_and_canonical_purl(self):
        self.assertEqual('pkg:npm/%40scope/name@1.0.0-alpha.1%2B01',
                         inventory.purl('@scope/name', '1.0.0-alpha.1+01'))
        for bad in ('1.0.0-01', '01.0.0', '1.0.0-foo..1', '1.0.0+abc+', 'v1.0.0', '1.0.0\n',
                    '1.0.0?x=y', None, 1):
            self.assertFalse(inventory.version_ok(bad), bad)
        for bad in ('../name', '@foo/bar/baz', 'Name', '@foo/..', '.bin', 'pkg%40fake', 'name?x=y', 'имя'):
            self.assertFalse(inventory.name_ok(bad), bad)

    def test_private_deterministic_installed_scope_and_unknown_declaration(self):
        branch = self.modules / inventory.APP[0]
        self.make(branch / 'node_modules' / 'semver', 'semver', '7.8.6', license='ISC')
        self.make(branch / 'dist' / 'node_modules' / 'semver', 'semver', '7.8.6', license='ISC')
        self.make(branch / 'dist' / 'node_modules' / 'vendor-pkg', 'vendor-pkg', '0.9.0+02',
                  license={'type': PRIVATE, 'url': 'https://example.invalid'}, author=PRIVATE, repository=PRIVATE)
        self.make(branch / 'dist' / 'node_modules' / '.pnpm' / 'opaque', 'never-infer', '1.0.0')
        self.make(branch / 'tests' / 'node_modules' / 'outside', 'outside', '0.9.0')
        other = self.output / 'other.json'
        first = self.call()
        self.assertEqual(first, self.call(output=other))
        self.assertEqual((0, ''), (first[0], first[-1]))
        raw = self.path.read_bytes()
        self.assertEqual(other.read_bytes(), raw)
        self.assertEqual(0o600, stat.S_IMODE(self.path.stat().st_mode))
        self.assertNotIn(PRIVATE.encode(), raw)
        self.assertNotIn(b'https://example.invalid', raw)
        self.assertNotIn(os.fsencode(self.base), raw)
        doc = json.loads(raw)
        self.assertEqual([{'aggregate': 'incomplete', 'assemblies': ['pkg:npm/%40nocobase/app@2.2.53']}],
                         doc['compositions'])
        self.assertNotIn('dependencies', doc)
        found = {(e['name'], e['version']): e for e in doc['components']}
        self.assertIn(inventory.APP, found)
        self.assertIn(('fsevents', '2.3.3'), self.pin.allowed)
        self.assertIn(('semver', '7.8.6'), found)
        self.assertFalse({'fsevents', 'outside', 'never-infer'} & {n for n, _ in found})
        semver = found['semver', '7.8.6']
        self.assertEqual('pkg:npm/semver@7.8.6', semver['purl'])
        self.assertEqual(['1', '1'], [p['value'] for p in semver['properties']])
        self.assertEqual([{'license': {'id': 'ISC', 'acknowledgement': 'declared'}}], semver['licenses'])
        vendor = found['vendor-pkg', '0.9.0+02']
        self.assertNotIn('licenses', vendor)
        self.assertEqual(['0', '1', 'legacy_or_multiple'], [p['value'] for p in vendor['properties']])
        self.assertEqual('pkg:npm/vendor-pkg@0.9.0%2B02', vendor['purl'])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), json.loads(first[1])['bomSha256'])

    def test_closes_weak_license_formats_and_no_legal_inference(self):
        for field, expected in (
            ({}, 'no_declaration'), ({'license': None}, 'no_declaration'),
            ({'license': 'UNLICENSED'}, 'explicit_unlicensed_declaration'),
            ({'license': 'MIT OR Apache-2.0'}, 'unreviewed_declaration'),
            ({'license': PRIVATE}, 'unreviewed_declaration'),
            ({'license': 'AGPL-3.0'}, 'unreviewed_declaration'),
            ({'license': 'MIT', 'licenses': ['MIT']}, 'legacy_or_multiple'),
        ):
            with self.subTest(expected=expected):
                value = inventory.package_record({'name': 'abc', 'version': '1.1.0', **field}, 'abc', False)
                self.assertEqual(expected, value.review)
                self.assertIsNone(value.license_id)

    def test_conflicting_same_identity_fails_even_both_unreviewed(self):
        pkg = self.modules / inventory.APP[0]
        self.make(pkg / 'dist' / 'node_modules' / 'example', 'example', '1.1.0', license=PRIVATE)
        self.make(pkg / 'dist' / 'node_modules' / 'example' / 'node_modules' / 'example', 'example',
                  '1.1.0', license='SEE LICENSE IN no-reported-path')
        self.bad('conflicting_installed_declaration')

    def test_no_output_for_unknown_ordinary_lock_identity(self):
        self.make(self.modules / 'arbitrary', 'arbitrary', '4.0.0')
        self.bad('installed_lock_identity_drift')

    def test_known_other_locked_version_cannot_replace_required_root(self):
        name = 'semver'
        direct = dict(self.pin.direct, **{name: '7.6.0'})
        self.make(self.modules / name, name, '7.8.6')
        fake = inventory.Pin(self.pin.manifest, self.pin.lock, self.pin.allowed, direct)
        with patch.object(inventory, 'load_pin', return_value=fake):
            self.bad('direct_dependency_pin_drift')

    def test_required_direct_root_missing(self):
        app_package = self.modules / inventory.APP[0]
        shutil.rmtree(app_package)
        if not any(app_package.parent.iterdir()):
            app_package.parent.rmdir()
        self.bad('required_direct_package_missing')

    def test_exact_pin_cannot_be_reencoded(self):
        f = self.app / 'yarn.lock'
        f.write_bytes(f.read_bytes() + b'\n')
        self.bad('installed_artifact_pin_drift')

    def test_pin_changed_after_scans_is_refused(self):
        original = inventory.Walk.scan

        def mutable(survey):
            result = original(survey)
            with (self.app / 'package.json').open('ab') as dst:
                dst.write(b'\n')
            return result

        with patch.object(inventory.Walk, 'scan', mutable):
            self.bad('installed_artifact_pin_drift')

    def test_alias_and_package_unsafe_entries(self):
        f = self.modules / inventory.APP[0] / 'package.json'
        f.write_text(json.dumps({'name': 'alias', 'version': inventory.PLATFORM}))
        self.bad('installed_package_identity_drift')
        f.unlink()
        self.bad('missing_or_unsafe_package_manifest')
        f.symlink_to(self.app / 'package.json')
        self.bad('missing_or_unsafe_package_manifest')
        f.unlink()
        os.link(self.app / 'package.json', f)
        # Hardlinks prevent the identity from claiming a single physical file.
        self.bad('missing_or_unsafe_artifact_input')

    def test_scope_or_nested_directory_links_are_not_followed(self):
        pkg = self.modules / inventory.APP[0]
        link = pkg / 'node_modules'
        link.symlink_to(self.base / PRIVATE, target_is_directory=True)
        self.bad('layout:module-plane:seen-symlink')
        link.unlink()
        (self.modules / '@wrong').symlink_to(self.modules / '@nocobase', target_is_directory=True)
        self.bad('layout:npm-scope:seen-symlink')

    def test_fifo_manifest_and_large_package_never_read_as_regular(self):
        f = self.modules / inventory.APP[0] / 'package.json'
        f.unlink()
        os.mkfifo(f)
        # Use the actual CLI with a deadline so a future blocking open is a
        # directed red test, not a hung test job.
        result = subprocess.run([
            sys.executable, '-I', '-B', inventory.__file__, '--app', str(self.app), '--output', str(self.path),
        ], timeout=5, capture_output=True)
        self.assertEqual((1, b'', b'Installed npm inventory: missing_or_unsafe_package_manifest\n'),
                         (result.returncode, result.stdout, result.stderr))
        f.unlink()
        f.write_bytes(b' ' * (inventory.MANIFEST_LIMIT + 1))
        self.bad('missing_or_unsafe_package_manifest')

    def test_duplicate_json_and_deep_metadata_are_rejected(self):
        f = self.modules / inventory.APP[0] / 'package.json'
        f.write_text('{"name":"a","name":"b","version":"1.0.0","private":true}')
        self.bad('duplicate_manifest_field')
        with self.assertRaisesRegex(inventory.Refused, 'manifest_structure_bound'):
            inventory.document(b'{"metadata":' + b'[' * 35 + b'0' + b']' * 35 + b'}')

    def test_ambiguous_or_true_private_records_never_produce_output(self):
        app = self.modules / inventory.APP[0]
        for value in (True, None, 'true', 'false', 0, 1, 0.0, {'declared': False}, []):
            with self.subTest(value=value):
                self.make(app, *inventory.APP, private=value)
                self.bad('installed_package_identity_drift')

    def test_exact_false_or_absent_private_produces_same_inventory(self):
        app = self.modules / inventory.APP[0]
        self.make(app, *inventory.APP, private=False)
        first = self.call()
        self.assertEqual((0, ''), (first[0], first[-1]))
        self.make(app, *inventory.APP)
        second = self.output / 'other.json'
        self.assertEqual(first, self.call(output=second))
        self.assertEqual(self.path.read_bytes(), second.read_bytes())

    def test_unrecognized_hidden_or_group_writable_slot_fails(self):
        hidden = self.modules / ('.' + PRIVATE)
        hidden.mkdir()
        self.bad('invalid_npm_package_slot')
        hidden.rmdir()
        (self.modules / inventory.APP[0]).chmod(0o720)
        self.bad('layout:package-dir:writable')

    def test_writable_static_pin_is_not_misreported_as_installed_artifact(self):
        root = self.base / 'independent-source'
        target = root / 'v2' / 'dependencies'
        target.mkdir(parents=True)
        pin = target / 'SHA256SUMS'
        shutil.copyfile(self.deps / 'SHA256SUMS', pin)
        pin.chmod(0o664)
        before = pin.read_bytes()
        with patch.object(inventory, 'ROOT', root):
            self.bad('layout:reviewed-pin:writable')
        self.assertEqual(pin.read_bytes(), before)
        self.assertEqual(stat.S_IMODE(pin.stat().st_mode), 0o664)

    def test_writable_app_inputs_and_package_manifest_are_distinct(self):
        raw = self.app / 'package.json'
        raw.chmod(0o664)
        self.bad('layout:root-input:writable')
        raw.chmod(0o600)
        self.app.chmod(0o720)
        self.bad('layout:app-root:writable')
        self.app.chmod(0o700)
        manifest = self.modules / inventory.APP[0] / 'package.json'
        manifest.chmod(0o606)
        self.bad('layout:package-manifest:writable')

    def test_dist_directory_and_root_yarn_marker_are_not_admitted_as_aliases(self):
        target = self.base / PRIVATE
        target.write_bytes(b'private canary not read')
        dist = self.modules / inventory.APP[0] / 'dist'
        dist.symlink_to(target)
        self.bad('layout:dist-dir:seen-symlink')
        self.assertEqual(target.read_bytes(), b'private canary not read')
        dist.unlink()
        dist.write_bytes(b'not an install plane')
        self.bad('layout:dist-dir:seen-regular')
        dist.unlink()
        yarn = self.modules / '.yarn-integrity'
        yarn.symlink_to(target)
        self.bad('layout:yarn-marker:seen-symlink')
        self.assertEqual(target.read_bytes(), b'private canary not read')

    def test_layout_custody_device_and_owner_are_independent_closed_codes(self):
        safe_mode = stat.S_IFREG | 0o600
        site = inventory.LayoutSite.PACKAGE_MANIFEST
        for observed, expected in (
            (SimpleNamespace(st_dev=27, st_uid=os.geteuid(), st_mode=safe_mode), 'device'),
            (SimpleNamespace(st_dev=29, st_uid=os.geteuid() + 1, st_mode=safe_mode), 'owner'),
        ):
            with self.subTest(expected=expected), self.assertRaises(inventory.Refused) as error:
                inventory.owned_input(observed, 29, site)
            self.assertEqual(str(error.exception), f'layout:package-manifest:{expected}')

    def test_required_module_plane_and_reserved_scaffolds_remain_strict(self):
        bin_dir = self.modules / '.bin'
        bin_dir.mkdir()
        bin_dir.chmod(0o720)
        self.bad('layout:bin-scaffold:writable')
        bin_dir.rmdir()
        pnpm = self.modules / inventory.APP[0] / 'dist' / 'node_modules' / '.pnpm'
        pnpm.mkdir(parents=True)
        pnpm.chmod(0o720)
        self.bad('layout:pnpm-scaffold:writable')
        shutil.rmtree(self.modules)
        self.bad('layout:module-plane:absent')

    def test_entry_and_cumulative_input_bounds_fail(self):
        with patch.object(inventory, 'MAX_TOTAL_ENTRIES', 2):
            self.bad('installed_tree_entry_bound')
        with patch.object(inventory, 'MAX_BYTES', 1):
            self.bad('installed_manifest_byte_bound')

    def test_output_and_input_symlinks_and_output_in_app_fails(self):
        wrong = self.app / 'outside.json'
        self.assertEqual((1, '', 'Installed npm inventory: private_output_outside_app_required\n'),
                         self.call(output=wrong))
        self.assertFalse(wrong.exists())
        alias = self.base / PRIVATE
        alias.symlink_to(self.app, target_is_directory=True)
        self.assertEqual((1, '', 'Installed npm inventory: local_input_or_io_refused\n'), self.call(app=alias))
        alias.unlink()
        alias.symlink_to(self.output, target_is_directory=True)
        self.assertEqual((1, '', 'Installed npm inventory: local_input_or_io_refused\n'),
                         self.call(output=alias / 'bom.json'))
        self.assertEqual([], list(self.output.iterdir()))

    def test_existing_output_or_dangling_symlink_is_not_replaced(self):
        self.path.write_bytes(b'prior bytes')
        expected = 1, '', 'Installed npm inventory: output_exists\n'
        self.assertEqual(expected, self.call())
        self.assertEqual(b'prior bytes', self.path.read_bytes())
        self.path.unlink()
        other = self.base / PRIVATE
        self.path.symlink_to(other)
        self.assertEqual(expected, self.call())
        self.assertTrue(self.path.is_symlink())
        self.assertFalse(other.exists())
        self.assertEqual([self.path], list(self.output.iterdir()))

    def test_private_output_must_be_0700_and_arguments_do_not_echo(self):
        self.output.chmod(0o755)
        self.bad('private_output_outside_app_required')
        result = subprocess.run([sys.executable, '-I', '-B', inventory.__file__, PRIVATE],
                                timeout=5, capture_output=True)
        self.assertEqual((2, b'', b'Installed npm inventory: invalid_arguments\n'),
                         (result.returncode, result.stdout, result.stderr))


if __name__ == '__main__':
    unittest.main()
