"""Preview one fixed internal PRE report cell on a verified synthetic restore."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import pre_enrollment_as_of as pre
import report_catalog


PACK = Path(__file__).resolve().parents[1] / 'examples' / 'report-catalog' / 'pre-cell-v1'
FILES = ('catalog.json', 'inventory.json', 'references.json')
DIGESTS = {
    'catalogSha256': 'f608021c998a896d9b8ca1326fab2f8227e70c3554c278b44c969700052bbec5',
    'inventorySha256': 'ca084da3417122c88a3acc12b7760a915cf209726c5f1010c52703d0367ab94f',
    'referencesSha256': 'b021254863d0a1703a65a1fd05c9c6feb95eac0e3010672296554b0c64e1ab68',
}
FORM = ('INTERNAL-PRE-SYNTHETIC', 'pre-cell-v1')
CELL = ('PRE', 'ENROLLED', 'ACTUAL')
METRIC = 'distinctEnrolledPeople'
BASIS = 'internal-synthetic-pre-cell-preview-v1'
PRE_SHA = '858d1a5fc0c6239ae8fb0c6255cf017a02f506f72c45da60fa5219de98944260'
GATE_SHA = '50030556b0a9fa136c193dfe98c889bf55b823ebe0dab3dc5d957d2111aeb95a'
GATE = Path(__file__).with_suffix('.sql')
FRAME = b'   AS admitted\n\\gset\n\n\\if :admitted\n'
BLOCKERS = pre.BLOCKERS | {
    'report_pair_not_linked', 'report_pair_ambiguous', 'report_link_target_missing',
    'report_version_mismatch', 'report_scope_unverified', 'report_period_unverified', 'outside_report_period',
}
REFUSAL = 'PRE report preview unavailable: '


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, REFUSAL + 'invalid_arguments\n')


def pinned_catalog():
    try:
        pack = report_catalog.validate_pack(*(PACK / name for name in FILES))
    except (ValueError, OSError, RecursionError):
        raise pre.Refused('catalog_pack_incompatible') from None
    s = pack.summary
    if (any(s[key] != digest for key, digest in DIGESTS.items())
            or (s['formCode'], s['formVersion'], s['inventoryKind'], s['total'], s['applicable'])
            != (*FORM, 'synthetic', 1, 1)
            or set(pack.cells) != {CELL}):
        raise pre.Refused('catalog_pack_incompatible')
    cell = pack.cells[CELL]
    if (cell['indicatorId'], cell['applicability'], cell['valueType'], cell['implementationStatus']) != (
            METRIC, 'applicable', 'integer', 'implemented'):
        raise pre.Refused('catalog_pack_incompatible')
    return s['catalogSha256']


def pinned_statement():
    def read(path, digest):
        try:
            with path.open('rb') as stream:
                content = stream.read(32_769)
        except OSError:
            raise pre.Refused('query_version_mismatch') from None
        if len(content) > 32_768 or hashlib.sha256(content).hexdigest() != digest:
            raise pre.Refused('query_version_mismatch')
        return content

    body = read(pre.SQL, PRE_SHA)
    gate = read(GATE, GATE_SHA)
    if body.count(FRAME) != 1:
        raise pre.Refused('query_version_mismatch')
    # No separate validation session or file. The extra gate runs only in
    # the admitted branch of the original read-only repeatable-read frame.
    return body.replace(FRAME, FRAME + gate + b'\n', 1)


def preview(args):
    digest = pinned_catalog()
    statement = pinned_statement()
    psql = shutil.which('psql', path=pre.ENV['PATH'])
    if psql is None:
        raise pre.Refused('snapshot_query_failed')
    command = [psql, '-XqAtw', '--host', args.local_endpoint, '--port', args.port,
               '--dbname', args.snapshot_db, '-v', 'ON_ERROR_STOP=1']
    for key, value in (
            ('snapshot', args.snapshot_db), ('draft_id', args.draft_id),
            ('form_definition_id', args.form_definition_id), ('year_id', args.year_id),
            ('observed_on', args.observed_on), ('form_code', FORM[0]), ('form_version', FORM[1]),
            ('catalog_sha256', digest)):
        command.extend(['-v', f'{key}={value}'])
    # Do not read a local .pgpass. PG17 warns about a passfile that is
    # /dev/null itself; a path THROUGH that non-directory cannot be read,
    # with no warning on successful password-free peer/loopback access.
    env = dict(pre.ENV, PGPASSFILE='/dev/null/no-passfile')
    try:
        done = subprocess.run(command, input=statement, env=env, capture_output=True, timeout=35)
    except (OSError, subprocess.SubprocessError):
        raise pre.Refused('snapshot_query_failed') from None
    if done.returncode or done.stderr:
        # psql errors or warnings could contain option paths and native IDs.
        raise pre.Refused('snapshot_query_failed')
    if not isinstance(done.stdout, bytes) or not 0 < len(done.stdout) <= 2048:
        raise pre.Refused('unexpected_snapshot_response')
    metrics = pre.validated_metrics(pre.snapshot_metrics(done.stdout, BLOCKERS))
    return {'basis': BASIS, 'formCode': FORM[0], 'formVersion': FORM[1],
            **dict(zip(report_catalog.COORD, CELL)), 'catalogSha256': digest,
            'publicPreQuerySha256': PRE_SHA, 'value': metrics[METRIC]}


def main(argv=None):
    parser = Parser(prog='pre_report_cell.py', description=__doc__, allow_abbrev=False)
    pre.add_local_snapshot_arguments(parser)
    parser.add_argument('--verified-synthetic-restore', action='store_true', required=True)
    parser.add_argument('--draft-id', required=True, type=pre.exact_id)
    parser.add_argument('--form-definition-id', required=True, type=pre.exact_id)
    parser.add_argument('--year-id', required=True, type=pre.exact_id)
    parser.add_argument('--observed-on', required=True, type=pre.calendar_date)
    args = parser.parse_args(argv)
    try:
        result = preview(args)
    except pre.Refused as exc:
        print(REFUSAL + str(exc), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
