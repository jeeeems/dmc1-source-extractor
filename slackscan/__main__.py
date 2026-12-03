"""Command line: python3 -m slackscan {scan,rebuild} ..."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .image import ImageError
from .workspace import Workspace


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog='slackscan',
        description='Find text in the unused space of disc image files. '
                    'Combine the results of all scanned images.')
    sub = ap.add_subparsers(dest='cmd', required=True)

    sc = sub.add_parser('scan', help='Scan one or more images (.iso, or .zip with one .iso). '
                                     'Add the results to the workspace.')
    sc.add_argument('images', nargs='+', type=Path)
    rb = sub.add_parser('rebuild', help='Make all the output again from the '
                                        'workspace data. Do not scan again.')
    for p in (sc, rb):
        p.add_argument('-w', '--workspace', type=Path,
                       default=Path('slackscan-workspace'),
                       help='Workspace directory. The default is '
                            './slackscan-workspace. Do not publish it.')
        p.add_argument('--symbols', type=Path, action='append', default=[],
                       help='CSV file with symbol names and source file '
                            'names. The workspace keeps this setting. You '
                            'can use this option more than one time.')
    sc.add_argument('--force', action='store_true',
                    help='Scan an image again if it is already in the '
                         'workspace.')
    sc.add_argument('--skip-ext', action='append', default=None,
                    help='File extension that slackscan does not scan. '
                         'The default is .pss. The workspace keeps this '
                         'setting.')
    args = ap.parse_args(argv)

    ws = Workspace(args.workspace)
    ws.add_symbols(args.symbols)
    if getattr(args, 'skip_ext', None):
        ws.cat['skip_ext'] = [e if e.startswith('.') else '.' + e
                              for e in args.skip_ext]
    scanned = []
    if args.cmd == 'scan':
        for img in args.images:
            try:
                scanned.append(ws.scan(img, force=args.force))
            except (ImageError, OSError) as ex:
                print(f'error: {img}: {ex}', file=sys.stderr)
    ws.save()
    ws.rebuild()
    for iid in scanned:
        print(f'report: {args.workspace / "images" / iid / "report.md"}')
    print(f'summary: {args.workspace / "summary.md"}')
    return 0 if args.cmd == 'rebuild' or scanned else 1


if __name__ == '__main__':
    sys.exit(main())
