"""Summarize the recorded form-of-study evidence for one class on one date."""
import argparse
import json
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import pre_enrollment_as_of as snapshot


BASIS = 'internal-edu-class-form-readiness-as-of-v1'
SQL = Path(__file__).with_suffix('.sql')
BLOCKERS = {
    'snapshot_not_admitted', 'unverified_academic_year', 'class_not_in_academic_year',
    'missing_selected_class_history', 'unresolved_enrollment_class', 'incomplete_enrollment_period',
    'unresolved_enrollment_person', 'ambiguous_selected_class_enrollment', 'unresolved_arrangement_enrollment',
}
PARTS = {'withOneConfirmedFormKind', 'withNoCurrentRecordedForm',
         'withMultipleConfirmedFormKinds', 'withUnresolvedFormFacts'}
TOTAL = 'activeEnrolledPeople'
METRICS = {TOTAL} | PARTS


class EduFormReadinessParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, 'EDU form readiness unavailable: invalid_arguments\n')


def count(args):
    parameters = [('class_id', args.class_id), ('year_id', args.year_id), ('observed_on', args.observed_on)]
    result, _ = snapshot.run_fixed_query(args, SQL, parameters)
    metrics = snapshot.snapshot_metrics(result, BLOCKERS)
    if (isinstance(metrics, dict) and metrics.keys() == METRICS
            and all(type(value) is int and 0 <= value <= int(snapshot.MAX_ID) for value in metrics.values())
            and metrics[TOTAL] == sum(metrics[name] for name in PARTS)):
        return metrics
    raise snapshot.Refused('unexpected_snapshot_response')


def main(argv=None):
    parser = EduFormReadinessParser(description=__doc__)
    snapshot.add_local_snapshot_arguments(parser)
    parser.add_argument('--class-id', required=True, type=snapshot.exact_id)
    parser.add_argument('--year-id', required=True, type=snapshot.exact_id)
    parser.add_argument('--observed-on', required=True, type=snapshot.calendar_date)
    args = parser.parse_args(argv)
    try:
        metrics = count(args)
    except snapshot.Refused as exc:
        print(f'EDU form readiness unavailable: {exc}', file=sys.stderr)
        return 1
    print(json.dumps({'basis': BASIS, 'classId': args.class_id, 'academicYearId': args.year_id,
                      'observedOn': args.observed_on, **metrics}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
