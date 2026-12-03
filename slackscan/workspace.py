"""Workspace: the catalog of everything found across scanned images, and
the outputs regenerated from it after every scan.

Layout (all under the workspace dir):
  catalog.json              images, fragments, locations, settings
  fragments/<id>.bin        each distinct fragment's original bytes, once
  images/<image>/report.md  per-image report (facts only: names/offsets)
  images/<image>/findings.json
  images/<image>/extracted/ this image's fragments, UTF-8, one file each
  combined/<tu>             reconstructed source per translation unit
  combined/_unattributed/   C fragments no evidence could place
  text/                     other leftover text (scripts, lists, dumps)
  maps/map_table.csv        linker-map table entries, all images
  maps/map_tree.csv         linker-map reference-tree entries, all images
  summary.md                running summary across all images

combined/, extracted/, text/ and fragments/ hold recovered third-party
material: keep the workspace private. report.md, summary.md and maps/
hold only names, offsets, sizes and hashes.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import re
import shutil
from pathlib import Path

from . import attribute, composite, detect, report
from .image import Iso, hash_image, materialize, scan_outside

CATALOG_VERSION = 1
DEFAULT_SKIP_EXT = ['.pss']
TEXT_FILE_SHARE = 0.5


def _own_text_end(found, size) -> int:
    """If the file itself is text (text from its first bytes, covering most
    of it), the offset where its own text ends, rounded up to the next
    sector. Else 0. Fragments past this point are slack leftovers."""
    if not found or not size or found[0].offset > 16:
        return 0
    end = found[0].offset + len(found[0].raw)
    for fr in found[1:]:
        if fr.offset - end > 64:
            break
        end = fr.offset + len(fr.raw)
    if end < TEXT_FILE_SHARE * size:
        return 0
    return -(-end // 2048) * 2048


def safe(s: str) -> str:
    return re.sub(r'[^\w.\-]+', '_', s).strip('_') or 'x'


class Workspace:
    def __init__(self, root: Path):
        self.root = root
        self.cat_path = root / 'catalog.json'
        if self.cat_path.exists():
            self.cat = json.loads(self.cat_path.read_text('utf-8'))
        else:
            self.cat = {'version': CATALOG_VERSION, 'symbols_csvs': [],
                        'skip_ext': DEFAULT_SKIP_EXT, 'images': {},
                        'fragments': {}, 'seq': 0}

    # ------------------------------------------------------------- storage

    def save(self):
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.cat_path.with_suffix('.tmp')
        tmp.write_text(json.dumps(self.cat, indent=1, sort_keys=True),
                       'utf-8')
        tmp.replace(self.cat_path)

    def frag_raw(self, fid: str) -> bytes:
        return (self.root / 'fragments' / f'{fid}.bin').read_bytes()

    def add_symbols(self, paths):
        for p in paths:
            p = str(Path(p).resolve())
            if p not in self.cat['symbols_csvs']:
                self.cat['symbols_csvs'].append(p)

    # ---------------------------------------------------------------- scan

    def scan(self, src: Path, force=False, log=print):
        tmp = self.root / 'tmp'
        iso_path, is_tmp, name = materialize(src, tmp)
        try:
            log(f'hashing {name} ...')
            h = hash_image(iso_path)
            for iid, im in self.cat['images'].items():
                if im['sha1'] == h['sha1']:
                    if not force:
                        log(f'  already scanned as {iid}; use --force to '
                            f'rescan')
                        return iid
                    self._forget_image(iid)
                    break
            iso = Iso(iso_path)
            try:
                serial = iso.serial()
                iid = safe(f"{serial or iso.volume_id or Path(name).stem}"
                           f"_{h['sha1'][:8]}")
                log(f'scanning {name} as {iid}: {len(iso.files)} files')
                entry = {'name': name, 'source': str(src.resolve()),
                         'serial': serial, 'volume_id': iso.volume_id,
                         **h, 'files': len(iso.files),
                         'scanned_at': dt.datetime.now().isoformat(
                             timespec='seconds'),
                         'skipped': [], 'refs': [], 'binsigs': [],
                         'text_files': []}
                skip = {e.lower() for e in self.cat['skip_ext']}
                for fi in iso.files:
                    if Path(fi.path).suffix.lower() in skip:
                        entry['skipped'].append(fi.path)
                        continue
                    data = iso.read_file(fi)
                    for off, sig in detect.binary_signatures(data):
                        entry['binsigs'].append(
                            {'file': fi.path, 'offset': off, 'sig': sig})
                    found = detect.find_fragments(fi.path, data)
                    own_end = _own_text_end(found, fi.size)
                    if own_end:
                        # an ordinary text file on the disc: its own text is
                        # not a leftover, but slack after it can hold some
                        entry['text_files'].append(fi.path)
                    for fr in found:
                        if fr.offset >= own_end:
                            self._store(iid, fr, entry)
                log('  checking bytes outside files ...')
                stats, residue = scan_outside(iso)
                entry['outside'] = {'stats': stats, 'residue': [
                    {'start': s, 'end': e, 'category': c}
                    for s, e, c in residue]}
                # text inside residue is a fragment too
                for r in entry['outside']['residue']:
                    data = iso.read(r['start'], r['end'] - r['start'])
                    for fr in detect.find_fragments(
                            f"<outside files: {r['category']}>", data):
                        fr.offset += r['start']
                        self._store(iid, fr, entry)
            finally:
                iso.close()
            self.cat['images'][iid] = entry
            self.save()
            log(f"  {len(entry['refs'])} fragment locations")
            return iid
        finally:
            if is_tmp:
                shutil.rmtree(tmp, ignore_errors=True)

    def _store(self, iid, fr: detect.Fragment, entry):
        fid = hashlib.sha1(fr.raw).hexdigest()[:16]
        frags = self.cat['fragments']
        if fid not in frags:
            self.cat['seq'] += 1
            (self.root / 'fragments').mkdir(parents=True, exist_ok=True)
            (self.root / 'fragments' / f'{fid}.bin').write_bytes(fr.raw)
            frags[fid] = {'cls': fr.cls, 'size': len(fr.raw),
                          'lines': fr.lines, 'score': fr.score,
                          'names': fr.names, 'first_image': iid,
                          'seq': self.cat['seq'], 'locations': []}
        loc = {'image': iid, 'file': fr.file, 'offset': fr.offset}
        if loc not in frags[fid]['locations']:
            frags[fid]['locations'].append(loc)
        entry['refs'].append({'id': fid, 'file': fr.file,
                              'offset': fr.offset})

    def _forget_image(self, iid):
        for fid, f in list(self.cat['fragments'].items()):
            f['locations'] = [l for l in f['locations'] if l['image'] != iid]
            if not f['locations']:
                del self.cat['fragments'][fid]
                p = self.root / 'fragments' / f'{fid}.bin'
                if p.exists():
                    p.unlink()
            elif f['first_image'] == iid:
                f['first_image'] = f['locations'][0]['image']
        del self.cat['images'][iid]
        shutil.rmtree(self.root / 'images' / iid, ignore_errors=True)

    # ------------------------------------------------------------- rebuild

    def build_index(self):
        idx = attribute.SymbolIndex()
        for p in self.cat['symbols_csvs']:
            idx.load_csv(Path(p))
        for fid, f in self.cat['fragments'].items():
            if f['cls'] == 'map-table':
                for r in detect.parse_table(self.frag_raw(fid)):
                    idx.add(r['symbol'], r['file'], int(r['address'], 16))
            elif f['cls'] == 'map-tree':
                for r in detect.parse_tree(self.frag_raw(fid)):
                    idx.add(r['symbol'], r['file'],
                            local=r['binding'] == 'local')
        return idx

    def rebuild(self, log=print):
        cat = self.cat
        idx = self.build_index()
        # attribute
        for fid, f in cat['fragments'].items():
            if f['cls'] != 'c-source':
                continue
            raw = self.frag_raw(fid)
            f['segments'] = []
            for s0, e0, tu, ev in attribute.segments(
                    raw, f['locations'][0]['offset'], idx):
                part = raw[s0:e0]
                f['segments'].append({
                    'start': s0, 'end': e0, 'tu': tu, 'evidence': ev,
                    'lines': part.count(b'\n') + 1,
                    'symbols': attribute.defined_symbols(part)})
        self.save()

        # combined sources
        out = self.root / 'combined'
        shutil.rmtree(out, ignore_errors=True)
        (out / '_unattributed').mkdir(parents=True)
        by_tu, names, segraw, segsyms = {}, {}, {}, {}
        for fid, f in sorted(cat['fragments'].items(),
                             key=lambda kv: kv[1]['seq']):
            if f['cls'] != 'c-source':
                continue
            raw = self.frag_raw(fid)
            for k, sg in enumerate(f['segments']):
                sid = f'{fid}#{k}'
                segraw[sid] = raw[sg['start']:sg['end']]
                segsyms[sid] = sg['symbols']
                if sg['tu']:
                    by_tu.setdefault(sg['tu'].lower(), []).append(sid)
                    names.setdefault(sg['tu'].lower(), sg['tu'])
                else:
                    (out / '_unattributed' / f'{fid}_{k}.txt').write_bytes(
                        self._provenance([sid], 'unattributed fragment')
                        + composite.to_utf8(segraw[sid]) + b'\n')
        tus = {}
        for key, sids in by_tu.items():
            name = names[key]
            fids = sids
            sections = composite.build([(sid, segraw[sid]) for sid in sids])
            seq = {sid: cat['fragments'][sid.split('#')[0]]['seq']
                   for sid in sids}

            def order(sec):
                addrs = [idx.addr[s] for sid in sec.sources
                         for s in segsyms.get(sid, []) if s in idx.addr]
                return (min(addrs) if addrs else 1 << 40,
                        min(seq[sid] for sid in sec.sources))
            sections.sort(key=order)
            body = [self._provenance(fids, f'reconstructed {name}',
                                     len(sections))]
            for k, sec in enumerate(sections, 1):
                vo = (f' VARIANT of section '
                      f'{sections.index(sec.variant_of) + 1}'
                      if sec.variant_of is not None else '')
                locs = self._locs(sec.sources)
                body.append(f'/* ==== section {k}{vo}: '
                            f'{"; ".join(locs[:6])}'
                            f'{" ..." if len(locs) > 6 else ""} ==== */\n'
                            .encode())
                body.append(composite.to_utf8(sec.raw()) + b'\n')
            (out / safe(name)).write_bytes(b''.join(body))
            tus[name] = {'fragments': fids, 'sections': len(sections),
                         'variants': sum(1 for s in sections
                                         if s.variant_of is not None),
                         'lines': sum(len(s.lines) for s in sections),
                         'evidence': sorted({self._seg(sid)['evidence']
                                             for sid in sids})}

        # other text
        tdir = self.root / 'text'
        shutil.rmtree(tdir, ignore_errors=True)
        tdir.mkdir(parents=True)
        for fid, f in cat['fragments'].items():
            if f['cls'] == 'text':
                l0 = f['locations'][0]
                (tdir / safe(f"{l0['file']}@0x{l0['offset']:x}_{fid}.txt")
                 ).write_bytes(self._provenance([fid], 'leftover text')
                               + composite.to_utf8(self.frag_raw(fid)))

        # maps
        mdir = self.root / 'maps'
        mdir.mkdir(parents=True, exist_ok=True)
        for cls, parse, name in (('map-table', detect.parse_table,
                                  'map_table.csv'),
                                 ('map-tree', detect.parse_tree,
                                  'map_tree.csv')):
            rows = []
            for fid, f in cat['fragments'].items():
                if f['cls'] != cls:
                    continue
                locs = ' '.join(self._locs([fid]))
                for r in parse(self.frag_raw(fid)):
                    rows.append({'fragment': fid, 'locations': locs, **r})
            with open(mdir / name, 'w', newline='') as fh:
                if rows:
                    w = csv.DictWriter(fh, fieldnames=list(rows[0]))
                    w.writeheader()
                    w.writerows(rows)

        # per-image extraction + reports, then summary
        for iid in cat['images']:
            self._write_image(iid)
        (self.root / 'summary.md').write_text(
            report.summary(cat, tus), 'utf-8')
        log(f'rebuilt: {len(tus)} source files, '
            f'{len(cat["fragments"])} distinct fragments, '
            f'{len(cat["images"])} images -> {self.root}')
        return tus

    def _write_image(self, iid):
        im = self.cat['images'][iid]
        d = self.root / 'images' / iid
        shutil.rmtree(d / 'extracted', ignore_errors=True)
        (d / 'extracted').mkdir(parents=True)
        for ref in im['refs']:
            f = self.cat['fragments'][ref['id']]
            if f['cls'] == 'c-source':
                label = '+'.join(dict.fromkeys(
                    sg['tu'] or 'unattributed' for sg in f['segments']))
            else:
                label = f['cls']
            fn = safe(f"{label}__{ref['file']}@0x{ref['offset']:x}") + '.txt'
            (d / 'extracted' / fn).write_bytes(
                composite.to_utf8(self.frag_raw(ref['id'])))
        (d / 'findings.json').write_text(json.dumps(im, indent=1), 'utf-8')
        (d / 'report.md').write_text(report.image_report(self.cat, iid),
                                     'utf-8')

    def _seg(self, sid):
        fid, k = sid.split('#')
        return self.cat['fragments'][fid]['segments'][int(k)]

    def _locs(self, fids):
        out = []
        for fid in fids:
            sub = ''
            if '#' in fid:
                sg = self._seg(fid)
                fid = fid.split('#')[0]
                sub = f"[+{sg['start']:#x}]" if sg['start'] else ''
            for l in self.cat['fragments'][fid]['locations']:
                s = f"{l['image']}:{l['file']}+0x{l['offset']:x}{sub}"
                if s not in out:
                    out.append(s)
        return out

    def _provenance(self, fids, what, nsec=None):
        lines = [f' * {what} — slackscan output, NOT an original file.',
                 ' * Text recovered verbatim from disc slack; Shift-JIS',
                 ' * lines transcoded to UTF-8. Seams between sections are',
                 ' * gaps in the recovery, not in the original.']
        if nsec:
            lines.append(f' * {nsec} section(s) from {len(fids)} '
                         f'distinct fragment(s).')
        ev = sorted({self._seg(f)['evidence'] for f in fids if '#' in f})
        if ev:
            lines.append(' * attribution: ' + ', '.join(ev))
        return ('/*\n' + '\n'.join(lines) + '\n */\n').encode()
