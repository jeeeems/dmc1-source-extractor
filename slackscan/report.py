"""Markdown reports. Facts only — names, offsets, sizes, counts, hashes —
never recovered text, so reports can be shared."""
from __future__ import annotations

from collections import Counter, defaultdict

CLASSES = ['c-source', 'map-table', 'map-tree', 'text']


def _fmt_loc(l):
    return f"`{l['file']}` +0x{l['offset']:x}"


def image_report(cat, iid) -> str:
    im = cat['images'][iid]
    frags = cat['fragments']
    refs = im['refs']
    out = [f"# slackscan report: {im['name']}", '',
           f"| | |", f"|---|---|",
           f"| image id | `{iid}` |",
           f"| boot file | `{im['serial'] or '?'}` |",
           f"| volume id | `{im['volume_id']}` |",
           f"| size | {im['size']:,} bytes |",
           f"| md5 | `{im['md5']}` |",
           f"| sha1 | `{im['sha1']}` |",
           f"| files | {im['files']} ({len(im['skipped'])} skipped by "
           f"extension) |",
           f"| scanned | {im['scanned_at']} |", '']

    # per class
    ids_by_cls = defaultdict(set)
    for r in refs:
        ids_by_cls[frags[r['id']]['cls']].add(r['id'])
    out += ['## Overview', '',
            '| class | distinct fragments | first seen here | lines |',
            '|---|---:|---:|---:|']
    for c in CLASSES:
        ids = ids_by_cls.get(c, set())
        new = sum(1 for i in ids if frags[i]['first_image'] == iid)
        out.append(f"| {c} | {len(ids)} | {new} | "
                   f"{sum(frags[i]['lines'] for i in ids):,} |")
    out.append('')

    # source files (per attributed segment of each C fragment)
    tu_segs = defaultdict(list)          # tu -> [(fid, segment)]
    unattr = []
    for i in ids_by_cls.get('c-source', ()):
        for sg in frags[i].get('segments', []):
            if sg['tu']:
                tu_segs[sg['tu']].append((i, sg))
            else:
                unattr.append((i, sg))
    out += ['## Source files', '']
    if tu_segs:
        out += ['| file | pieces | lines | first seen here | evidence '
                '| locations in this image |',
                '|---|---:|---:|---:|---|---|']
        for tu in sorted(tu_segs, key=str.lower):
            segs = tu_segs[tu]
            ids = {i for i, _ in segs}
            locs = []
            for i, sg in segs:
                for r in refs:
                    if r['id'] == i:
                        locs.append({'file': r['file'],
                                     'offset': r['offset'] + sg['start']})
            new = sum(1 for i, _ in segs if frags[i]['first_image'] == iid)
            ev = ', '.join(sorted({sg['evidence'] for _, sg in segs}))
            ls = '<br>'.join(_fmt_loc(l) for l in locs[:4])
            if len(locs) > 4:
                ls += f'<br>… {len(locs) - 4} more'
            out.append(f"| `{tu}` | {len(segs)} | "
                       f"{sum(sg['lines'] for _, sg in segs):,} | {new} | "
                       f"{ev} | {ls} |")
    else:
        out.append('None.')
    out.append('')
    if unattr:
        out += ['### Unattributed C fragments', '',
                '| lines | defines | location |', '|---:|---|---|']
        for i, sg in sorted(unattr, key=lambda x: -x[1]['lines']):
            r = next(r for r in refs if r['id'] == i)
            loc = {'file': r['file'], 'offset': r['offset'] + sg['start']}
            syms = ', '.join(f'`{s}`' for s in sg['symbols'][:4])
            out.append(f"| {sg['lines']} | {syms or '—'} | "
                       f"{_fmt_loc(loc)} |")
        out.append('')

    # maps and text
    for c, title in (('map-table', 'Linker maps (table format)'),
                     ('map-tree', 'Linker maps (reference-tree format)'),
                     ('text', 'Other leftover text')):
        ids = ids_by_cls.get(c, set())
        if not ids:
            continue
        out += [f'## {title}', '', '| lines | first seen here | location |',
                '|---:|---|---|']
        for r in sorted((r for r in refs if r['id'] in ids),
                        key=lambda r: (r['file'], r['offset'])):
            f = frags[r['id']]
            out.append(f"| {f['lines']} | "
                       f"{'yes' if f['first_image'] == iid else 'no'} | "
                       f"{_fmt_loc(r)} |")
        out.append('')

    if im.get('text_files'):
        out += ['## Plain text files on the disc (not leftovers, not '
                'extracted)', '']
        out += [f'- `{p}`' for p in im['text_files']]
        out.append('')

    # outside files
    o = im.get('outside', {})
    out += ['## Bytes outside every file', '',
            '| area | bytes | nonzero |', '|---|---:|---:|']
    for cat_ in ('system', 'fs', 'tail', 'gap', 'trailing', 'udf'):
        if cat_ in o.get('stats', {}):
            b, nz, _ = o['stats'][cat_]
            out.append(f'| {cat_} | {b:,} | {nz:,} |')
    res = o.get('residue', [])
    out += ['', f"Unexplained nonzero ranges (not file-system structure): "
            f"{len(res)}" + ('' if res else ' — clean.')]
    for r in res[:20]:
        out.append(f"- +0x{r['start']:x}..0x{r['end']:x} ({r['category']})")
    out.append('')
    out += ['## Embedded executables/archives', '']
    if im['binsigs']:
        for b in im['binsigs'][:50]:
            out.append(f"- {b['sig']} at `{b['file']}` +0x{b['offset']:x}")
    else:
        out.append('None found (checked: ELF, ar, DOS/PE, zip, OLE).')
    out.append('')
    return '\n'.join(out)


def summary(cat, tus) -> str:
    frags = cat['fragments']
    imgs = cat['images']
    out = ['# slackscan summary', '',
           f'{len(imgs)} image(s), {len(frags)} distinct fragments, '
           f'{len(tus)} source files reconstructed.', '',
           '## Images', '',
           '| image | boot file | files | c-source | maps | text | '
           'first seen here | outside-file residue |',
           '|---|---|---:|---:|---:|---:|---:|---:|']
    for iid, im in sorted(imgs.items(), key=lambda kv: kv[1]['scanned_at']):
        ids = {r['id'] for r in im['refs']}
        cnt = Counter(frags[i]['cls'] for i in ids)
        new = sum(1 for i in ids if frags[i]['first_image'] == iid)
        out.append(f"| `{iid}` | `{im['serial'] or '?'}` | {im['files']} | "
                   f"{cnt['c-source']} | {cnt['map-table'] + cnt['map-tree']}"
                   f" | {cnt['text']} | {new} | "
                   f"{len(im.get('outside', {}).get('residue', []))} |")
    out += ['', '## Source files', '',
            '| file | lines | sections | variants | fragments | images '
            '| attribution |', '|---|---:|---:|---:|---:|---|---|']
    for tu in sorted(tus, key=str.lower):
        t = tus[tu]
        ims = sorted({l['image'] for i in t['fragments']
                      for l in frags[i.split('#')[0]]['locations']})
        out.append(f"| `{tu}` | {t['lines']:,} | {t['sections']} | "
                   f"{t['variants']} | {len(t['fragments'])} | "
                   f"{len(ims)} | {', '.join(t['evidence'])} |")
    un = [sg for f in frags.values() if f['cls'] == 'c-source'
          for sg in f.get('segments', []) if not sg['tu']]
    out += ['', f'Unattributed C pieces: {len(un)} '
            f'({sum(sg["lines"] for sg in un):,} lines) — see '
            f'combined/_unattributed/.', '']
    for c, title in (('map-table', 'Linker-map table entries'),
                     ('map-tree', 'Linker-map tree entries'),
                     ('text', 'Other leftover text')):
        ids = [i for i, f in frags.items() if f['cls'] == c]
        out.append(f"- {title}: {len(ids)} fragments, "
                   f"{sum(frags[i]['lines'] for i in ids):,} lines")
    out += ['', 'Symbol sources used for attribution: '
            + (', '.join(f'`{p.replace(chr(92), "/").split("/")[-1]}`' for p in cat['symbols_csvs']) or
               'linker maps found in slack only'), '']
    return '\n'.join(out)
