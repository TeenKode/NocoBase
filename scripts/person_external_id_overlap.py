"""Check recorded person identifier ambiguity within one source and a finite window."""
import argparse
import json
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import pre_enrollment_as_of as snapshot


BASIS = 'internal-core-person-external-id-overlap-v1'
SQL = Path(__file__).with_suffix('.sql')
BLOCKERS = {
    'snapshot_not_admitted', 'unknown_identifier_source', 'no_qualified_identifier_observations',
    'unresolved_mapping_source', 'incomplete_mapping_period', 'missing_mapping_key', 'unresolved_mapping_person',
}
METRICS = {'qualifiedMappings', 'observedKeys', 'ambiguousKeys'}


class PersonIdOverlapParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, 'CORE ID overlap unavailable: invalid_arguments\n')


def check(args):
    if args.window_start >= args.window_end:
        raise snapshot.Refused('invalid_observation_window')
    parameters = [('source_id', args.source_id), ('window_start', args.window_start), ('window_end', args.window_end)]
    result, _ = snapshot.run_fixed_query(args, SQL, parameters)
    metrics = snapshot.snapshot_metrics(result, BLOCKERS)
    if (isinstance(metrics, dict) and metrics.keys() == METRICS
            and all(type(value) is int and 0 <= value <= int(snapshot.MAX_ID) for value in metrics.values())):
        rows, keys, ambiguous = (metrics[key] for key in ('qualifiedMappings', 'observedKeys', 'ambiguousKeys'))
        if 0 < keys and ambiguous <= keys and keys + ambiguous <= rows:
            return metrics
    raise snapshot.Refused('unexpected_snapshot_response')


def main(argv=None):
    parser = PersonIdOverlapParser(description=__doc__, allow_abbrev=False)
    snapshot.add_local_snapshot_arguments(parser)
    parser.add_argument('--source-id', required=True, type=snapshot.exact_id)
    parser.add_argument('--window-start', required=True, type=snapshot.calendar_date)
    parser.add_argument('--window-end', required=True, type=snapshot.calendar_date)
    args = parser.parse_args(argv)
    try:
        metrics = check(args)
    except snapshot.Refused as exc:
        print(f'CORE ID overlap unavailable: {exc}', file=sys.stderr)
        return 1
    status = 'overlap_observed' if metrics['ambiguousKeys'] else 'no_overlap_observed'
    print(json.dumps({'basis': BASIS, 'status': status, **metrics}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
