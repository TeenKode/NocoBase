"""Count recorded meal coverage periods and distinct people in one department."""
import argparse
import json
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import pre_enrollment_as_of as snapshot


BASIS = 'internal-soc-department-meal-coverage-as-of-v1'
SQL = Path(__file__).with_suffix('.sql')
BLOCKERS = {
    'snapshot_not_admitted', 'unknown_department', 'missing_recorded_coverage_history',
    'unresolved_coverage_department', 'incomplete_coverage_period',
    'unresolved_coverage_person', 'unresolved_coverage_kind',
}
METRICS = {'activeMealCoverageRecords', 'distinctPeopleWithRecordedCoverage'}


class MealCoverageParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, 'SOC snapshot unavailable: invalid_arguments\n')


def count(args):
    parameters = [('department_id', args.department_id), ('observed_on', args.observed_on)]
    result, _ = snapshot.run_fixed_query(args, SQL, parameters)
    metrics = snapshot.snapshot_metrics(result, BLOCKERS)
    if (isinstance(metrics, dict) and metrics.keys() == METRICS
            and all(type(value) is int and 0 <= value <= int(snapshot.MAX_ID) for value in metrics.values())):
        records, people = metrics['activeMealCoverageRecords'], metrics['distinctPeopleWithRecordedCoverage']
        if (records == people == 0) or (0 < people <= records):
            return metrics
    raise snapshot.Refused('unexpected_snapshot_response')


def main(argv=None):
    parser = MealCoverageParser(description=__doc__)
    snapshot.add_local_snapshot_arguments(parser)
    parser.add_argument('--department-id', required=True, type=snapshot.exact_id)
    parser.add_argument('--observed-on', required=True, type=snapshot.calendar_date)
    args = parser.parse_args(argv)
    try:
        metrics = count(args)
    except snapshot.Refused as exc:
        print(f'SOC snapshot unavailable: {exc}', file=sys.stderr)
        return 1
    print(json.dumps({'basis': BASIS, 'departmentId': args.department_id,
                      'observedOn': args.observed_on, **metrics}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
