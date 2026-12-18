"""Offline negative and response checks for the single-cell PRE preview."""
import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import pre_report_cell as preview


ARGS = argparse.Namespace(snapshot_db='otkrytie_rehearsal_0123456789abcdef', local_endpoint='127.0.0.1',
                          port='5432', draft_id='9007199254741644', form_definition_id='9007199254741604',
                          year_id='9007199254741664', observed_on='2026-12-30')
CLI = ['--verified-synthetic-restore', '--snapshot-db', ARGS.snapshot_db, '--local-endpoint', ARGS.local_endpoint,
       '--draft-id', ARGS.draft_id, '--form-definition-id', ARGS.form_definition_id,
       '--year-id', ARGS.year_id, '--observed-on', ARGS.observed_on]
METRICS = {'activeEnrollmentPeriods': 2, 'distinctEnrolledPeople': 2, 'groupsWithActiveEnrollments': 1,
           'activeDepartments': 1, 'scopedGroups': 2, 'scopedGroupsWithDatedHistory': 2}
ZERO = dict(METRICS, activeEnrollmentPeriods=0, distinctEnrolledPeople=0, groupsWithActiveEnrollments=0)


def encoded(value):
    return json.dumps(value).encode('utf-8') + b'\n'


class PreviewTest(unittest.TestCase):
    def response(self, raw, *, status=0, stderr=b''):
        return subprocess.CompletedProcess([], status, raw, stderr)

    def stub(self, raw, **extra):
        return patch.object(preview.subprocess, 'run', return_value=self.response(raw, **extra))

    def test_actual_pack_and_fixed_cell(self):
        catalog = preview.pinned_catalog()
        self.assertEqual(catalog, hashlib.sha256((preview.PACK / 'catalog.json').read_bytes()).hexdigest())
        checked = preview.report_catalog.validate_pack(*(preview.PACK / name for name in preview.FILES))
        self.assertEqual(len(checked.cells), 1)
        self.assertEqual(checked.cells[('PRE', 'ENROLLED', 'ACTUAL')]['indicatorId'], 'distinctEnrolledPeople')

    def test_valid_but_different_catalog_bytes_never_reach_postgresql(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            for name in preview.FILES:
                (path / name).write_bytes((preview.PACK / name).read_bytes())
            catalog = path / 'catalog.json'
            edited = json.loads(catalog.read_bytes())
            edited['cells'][0]['label'] = 'Alternate synthetic appearance'
            catalog.write_bytes(encoded(edited))
            # Structurally valid, still not the reviewed byte identity.
            preview.report_catalog.validate_pack(*(path / name for name in preview.FILES))
            with patch.object(preview, 'PACK', path), patch.object(preview.subprocess, 'run') as db:
                with self.assertRaisesRegex(preview.pre.Refused, '^catalog_pack_incompatible$'):
                    preview.preview(ARGS)
                db.assert_not_called()

    def test_reject_other_measure_even_if_validated_pack_identity_matches(self):
        pack = preview.report_catalog.validate_pack(*(preview.PACK / name for name in preview.FILES))
        for changes in ({'indicatorId': 'groupsWithActiveEnrollments'}, {'valueType': 'text'},
                        {'applicability': 'notApplicable'}, {'implementationStatus': 'unmapped'}):
            alternate = replace(pack, cells={preview.CELL: dict(pack.cells[preview.CELL], **changes)})
            with self.subTest(changes=changes), patch.object(preview.report_catalog, 'validate_pack', return_value=alternate):
                with self.assertRaisesRegex(preview.pre.Refused, '^catalog_pack_incompatible$'):
                    preview.pinned_catalog()

    def test_exact_gate_inside_original_admitted_transaction(self):
        before = preview.pre.SQL.read_bytes()
        gate = preview.GATE.read_bytes()
        combined = preview.pinned_statement()
        self.assertEqual(hashlib.sha256(before).hexdigest(), preview.PRE_SHA)
        self.assertEqual(combined.count(gate), 1)
        self.assertEqual(combined.replace(gate + b'\n', b'', 1), before)
        marker = combined.index(gate)
        self.assertEqual(combined[marker-len(preview.FRAME):marker], preview.FRAME)
        self.assertTrue(combined.startswith(b'BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;\n'))
        self.assertTrue(combined.endswith(b'COMMIT;\n'))

    def test_query_drift_and_nonunique_frame_do_not_run_psql(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'different.sql'
            raw = preview.pre.SQL.read_bytes() + preview.FRAME
            path.write_bytes(raw)
            for changed in ('pre', 'gate', 'frame'):
                with self.subTest(changed=changed), patch.object(preview.subprocess, 'run') as db:
                    if changed == 'gate':
                        guard = patch.object(preview, 'GATE', path)
                    else:
                        guard = patch.multiple(preview.pre, SQL=path)
                    pin = hashlib.sha256(raw).hexdigest() if changed == 'frame' else preview.PRE_SHA
                    with guard, patch.object(preview, 'PRE_SHA', pin):
                        with self.assertRaisesRegex(preview.pre.Refused, '^query_version_mismatch$'):
                            preview.preview(ARGS)
                    db.assert_not_called()

    def test_one_psql_process_no_caller_scope_or_arbitrary_paths(self):
        metrics = encoded({'metrics': METRICS})
        with patch.object(preview.shutil, 'which', return_value='/usr/bin/psql') as which, self.stub(metrics) as db:
            result = preview.preview(ARGS)
        self.assertEqual(result, {'basis': 'internal-synthetic-pre-cell-preview-v1',
                                  'formCode': 'INTERNAL-PRE-SYNTHETIC', 'formVersion': 'pre-cell-v1',
                                  'section': 'PRE', 'rowCode': 'ENROLLED', 'columnCode': 'ACTUAL',
                                  'catalogSha256': preview.DIGESTS['catalogSha256'],
                                  'publicPreQuerySha256': preview.PRE_SHA, 'value': 2})
        which.assert_called_once_with('psql', path=preview.pre.ENV['PATH'])
        db.assert_called_once()
        command, = db.call_args.args
        self.assertEqual(command[:7], ['/usr/bin/psql', '-XqAtw', '--host', '127.0.0.1', '--port', '5432', '--dbname'])
        self.assertEqual(command[7], ARGS.snapshot_db)
        self.assertEqual(command[8::2], ['-v'] * 9)
        self.assertEqual(command[9::2], ['ON_ERROR_STOP=1', 'snapshot=' + ARGS.snapshot_db,
                                        'draft_id=' + ARGS.draft_id, 'form_definition_id=' + ARGS.form_definition_id,
                                        'year_id=' + ARGS.year_id, 'observed_on=' + ARGS.observed_on,
                                        'form_code=INTERNAL-PRE-SYNTHETIC', 'form_version=pre-cell-v1',
                                        'catalog_sha256=' + preview.DIGESTS['catalogSha256']])
        self.assertEqual(db.call_args.kwargs, {'input': preview.pinned_statement(), 'env': dict(preview.pre.ENV, PGPASSFILE='/dev/null/no-passfile'),
                                              'capture_output': True, 'timeout': 35})

    def test_only_complete_pre_metrics_can_project_0(self):
        with patch.object(preview.shutil, 'which', return_value='/usr/bin/psql'), self.stub(encoded({'metrics': ZERO})):
            self.assertIs(type(preview.preview(ARGS)['value']), int)
            self.assertEqual(preview.preview(ARGS)['value'], 0)
        for bad in (dict(ZERO, scopedGroupsWithDatedHistory=0), dict(ZERO, distinctEnrolledPeople=False),
                    dict(ZERO, distinctEnrolledPeople=0.0), {'distinctEnrolledPeople': 0}):
            with self.subTest(bad=bad), patch.object(preview.shutil, 'which', return_value='/usr/bin/psql'), \
                 self.stub(encoded({'metrics': bad})):
                with self.assertRaisesRegex(preview.pre.Refused, '^unexpected_snapshot_response$'):
                    preview.preview(ARGS)

    def test_failures_never_return_partial_metrics_or_untrusted_details(self):
        for raw, error in (
                (encoded({'blockers': ['report_version_mismatch']}), 'report_version_mismatch'),
                (encoded({'blockers': ['missing_scoped_group_history']}), 'missing_scoped_group_history'),
                (encoded({'metrics': METRICS, 'blockers': ['report_version_mismatch']}), 'unexpected_snapshot_response'),
                (encoded({'blockers': ['not-a-known-message']}), 'unexpected_snapshot_response'),
                (encoded({'blockers': ['report_pair_not_linked', 'report_pair_not_linked']}),
                 'unexpected_snapshot_response'),
                (encoded({'metrics': METRICS}) * 2, 'unexpected_snapshot_response'),
                (b' ' * 2049, 'unexpected_snapshot_response'),
                (b'{"metrics":0,"metrics":0}', 'unexpected_snapshot_response')):
            with self.subTest(error=error), patch.object(preview.shutil, 'which', return_value='/usr/bin/psql'), self.stub(raw):
                with self.assertRaisesRegex(preview.pre.Refused, '^' + error + '$'):
                    preview.preview(ARGS)

    def test_process_error_or_warning_remains_redacted(self):
        for status, warning in ((2, b''), (0, b'synthetic protected stderr detail')):
            with patch.object(preview.shutil, 'which', return_value='/usr/bin/psql'), \
                 self.stub(encoded({'metrics': METRICS}), status=status, stderr=warning):
                with self.assertRaisesRegex(preview.pre.Refused, '^snapshot_query_failed$'):
                    preview.preview(ARGS)

    def test_cli_rejects_noncanonical_selectors_and_unknown_flags_without_echo(self):
        program = [sys.executable, '-B', str(Path(preview.__file__))]
        for args in (CLI[1:], CLI + ['--scope-id', 'not-for-output'], CLI + ['--year-id', '09'],
                     CLI + ['--draft-id', '9223372036854775808'], CLI + ['--local-endpoint', 'not-for-output'],
                     CLI + ['--observed-on', '2027-02-29'], CLI + ['--snapshot-db', 'not-for-output']):
            with self.subTest(args=args):
                proc = subprocess.run([*program, *args], capture_output=True, text=True, check=False)
                self.assertEqual((proc.returncode, proc.stdout), (2, ''))
                self.assertTrue(proc.stderr.endswith('PRE report preview unavailable: invalid_arguments\n'))
                self.assertNotIn('not-for-output', proc.stderr)
                self.assertNotIn(ARGS.draft_id, proc.stderr)


if __name__ == '__main__':
    unittest.main()
