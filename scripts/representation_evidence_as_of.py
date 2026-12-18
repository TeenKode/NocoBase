"""Check recorded representation evidence for one represented person and date."""
import argparse
import json
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import pre_enrollment_as_of as snapshot


SQL = Path(__file__).with_suffix('.sql')
MAX_PERIODS = 10_000
MAX_REPLY = 1024  # At most one small aggregate or a fixed list of blocker codes.
METRICS = {'qualifiedPeriods', 'distinctRepresentatives'}
BLOCKERS = {
    'snapshot_not_admitted', 'unknown_person', 'no_recorded_representation_history',
    'representation_inventory_limit', 'invalid_representation_period', 'incomplete_representation_period',
    'unresolved_representative', 'missing_basis_reference',
}
REFUSAL = 'CORE representation evidence unavailable: '


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, REFUSAL + 'invalid_arguments\n')


def count(args):
    parameters = [('person_id', args.person_id), ('observed_on', args.observed_on),
                  ('max_periods', str(MAX_PERIODS))]
    raw, _ = snapshot.run_fixed_query(args, SQL, parameters)
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_REPLY:
        raise snapshot.Refused('unexpected_snapshot_response')
    metrics = snapshot.snapshot_metrics(raw, BLOCKERS)
    if (isinstance(metrics, dict) and metrics.keys() == METRICS
            and all(type(value) is int and 0 <= value <= MAX_PERIODS for value in metrics.values())):
        rows, people = metrics['qualifiedPeriods'], metrics['distinctRepresentatives']
        if rows == people == 0 or 0 < people <= rows:
            return metrics
    raise snapshot.Refused('unexpected_snapshot_response')


def main(argv=None):
    parser = Parser(prog='representation_evidence_as_of.py', description=__doc__, allow_abbrev=False)
    snapshot.add_local_snapshot_arguments(parser)
    parser.add_argument('--person-id', required=True, type=snapshot.exact_id)
    parser.add_argument('--observed-on', required=True, type=snapshot.calendar_date)
    args = parser.parse_args(argv)
    try:
        metrics = count(args)
    except snapshot.Refused as exc:
        print(REFUSAL + str(exc), file=sys.stderr)
        return 1
    status = 'recorded_active' if metrics['qualifiedPeriods'] else 'recorded_inactive'
    print(json.dumps({'status': status, **metrics}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
