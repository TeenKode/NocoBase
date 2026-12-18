"""Reproduce and compare the fixed synthetic workbook without writing anything."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import pre_review_xlsx as review


def main(argv=None):
    parser = review.Parser(prog='check-pre-review-template.py', description=__doc__, allow_abbrev=False)
    parser.add_argument('--app', required=True, type=Path)
    parser.add_argument('--node', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        fixed, _ = review.load_template()
        if review.rebuilt_template(args.app, args.node) != fixed:
            raise review.Refused('template_not_reproducible')
    except (review.Refused, OSError, RuntimeError):
        print('Fixed PRE review template reproduction refused', file=sys.stderr)
        return 1
    print('Fixed PRE review template reproduced byte for byte')
    return 0


if __name__ == '__main__':
    sys.exit(main())
