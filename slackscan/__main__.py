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
        description='Recover leftover text from disc-image slack and '
                    'combine findings across images.')
    sub = ap.add_subparsers(dest='cmd', required=True)

    sc = sub.add_parser('scan', help='scan one or more images (.iso, or a '
                                     '.zip holding one) into the workspace')
    sc.add_argument('images', nargs='+', type=Path)
    rb = sub.add_parser('rebuild', help='regenerate combined sources and '
                                        'reports from the catalog')
    for p in (sc, rb):
        p.add_argument('-w', '--workspace', type=Path,
                       default=Path('slackscan-workspace'),
                       help='workspace directory (default: '
                            './slackscan-workspace); keep it private')
        p.add_argument('--symbols', type=Path, action='append', default=[],
                       help='CSV with symbol/name + file columns (optional '
                            'address) to help attribution; remembered by '
                            'the workspace (repeatable)')
    sc.add_argument('--force', action='store_true',
                    help='rescan an image already in the workspace')
    sc.add_argument('--skip-ext', action='append', default=None,
                    help='file extensions not to scan (default: .pss); '
                         'remembered by the workspace')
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
