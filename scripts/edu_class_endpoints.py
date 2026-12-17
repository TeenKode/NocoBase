"""Compare recorded composition of one class on two dates, not movement events."""
import argparse
import json
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import pre_enrollment_as_of as snapshot


BASIS = 'internal-edu-class-endpoints-v1'
SQL = Path(__file__).with_suffix('.sql')
BLOCKERS = {
    'snapshot_not_admitted', 'unverified_academic_year', 'class_not_in_academic_year',
    'missing_selected_class_history', 'unresolved_enrollment_class', 'incomplete_enrollment_period',
    'unresolved_enrollment_person', 'ambiguous_selected_class_enrollment',
}
METRICS = {'first', 'second', 'both', 'onlyFirst', 'onlySecond'}


class EduParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, 'EDU snapshot unavailable: invalid_arguments\n')


def count(args):
    if args.first_date >= args.second_date:
        raise snapshot.Refused('dates_not_strictly_ordered')
    parameters = [('class_id', args.class_id), ('year_id', args.year_id),
                  ('first_date', args.first_date), ('second_date', args.second_date)]
    result, _ = snapshot.run_fixed_query(args, SQL, parameters)
    metrics = snapshot.snapshot_metrics(result, BLOCKERS)
    if (isinstance(metrics, dict) and metrics.keys() == METRICS
            and all(type(value) is int and 0 <= value <= int(snapshot.MAX_ID) for value in metrics.values())
            and metrics['first'] == metrics['both'] + metrics['onlyFirst']
            and metrics['second'] == metrics['both'] + metrics['onlySecond']):
        return metrics
    raise snapshot.Refused('unexpected_snapshot_response')


def main(argv=None):
    parser = EduParser(description=__doc__)
    snapshot.add_local_snapshot_arguments(parser)
    parser.add_argument('--class-id', required=True, type=snapshot.exact_id)
    parser.add_argument('--year-id', required=True, type=snapshot.exact_id)
    parser.add_argument('--first-date', required=True, type=snapshot.calendar_date)
    parser.add_argument('--second-date', required=True, type=snapshot.calendar_date)
    args = parser.parse_args(argv)
    try:
        metrics = count(args)
    except snapshot.Refused as exc:
        print(f'EDU snapshot unavailable: {exc}', file=sys.stderr)
        return 1
    print(json.dumps({'basis': BASIS, 'classId': args.class_id, 'academicYearId': args.year_id,
                      'firstDate': args.first_date, 'secondDate': args.second_date, **metrics}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
