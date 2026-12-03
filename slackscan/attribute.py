"""Attribute C fragments to translation units (source files).

Evidence, strongest first:
  1. the fragment's own markers: 'End of "x.c"', '"x.c" Programming by'
  2. symbols the fragment defines (functions, tables), looked up in a
     symbol -> file index built from linker maps harvested from the slack
     of every image scanned so far, plus any --symbols CSVs
"""
from __future__ import annotations

import csv
import re
from collections import Counter, defaultdict
from pathlib import Path

GAME_FILE = re.compile(r'^[\w.]+\.(c|h|cpp|cc|s|dsm)$', re.I)
NOT_FUNCS = {'if', 'for', 'while', 'switch', 'return', 'sizeof', 'else',
             'case', 'do'}
FUNC_DEF = re.compile(
    rb'^(?!\s)(?:static\s+|extern\s+|inline\s+)*[A-Za-z_][\w \t\*]*?'
    rb'\b([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*(?:\{.*)?\r?$')
FUNC_PTR_TBL = re.compile(
    rb'^(?!\s)(?:static\s+)?[\w \t\*]*\(\s*\*\s*([A-Za-z_]\w*)\s*\[[^\]]*\]\s*\)')
ARRAY_DEF = re.compile(
    rb'^(?!\s)(?:static\s+|const\s+)*[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)'
    rb'\s*(?:\[[^\]]*\]\s*)+=')


def defined_symbols(raw: bytes) -> list[str]:
    out = []
    for line in raw.split(b'\n'):
        if line.rstrip().endswith((b';', b',')):
            m = ARRAY_DEF.match(line) or FUNC_PTR_TBL.match(line)
            if m:
                out.append(m.group(1).decode('latin-1'))
            continue
        m = FUNC_PTR_TBL.match(line) or ARRAY_DEF.match(line)
        if not m:
            m = FUNC_DEF.match(line)
            if m and m.group(1).decode('latin-1') in NOT_FUNCS:
                m = None
        if m:
            out.append(m.group(1).decode('latin-1'))
    seen = []
    for s in out:
        if s not in seen:
            seen.append(s)
    return seen


def norm_file(f: str) -> str:
    return f.replace('\\', '/').split('/')[-1].strip()


class SymbolIndex:
    def __init__(self):
        self.files = defaultdict(Counter)     # symbol -> Counter(file)
        self.addr = {}                        # symbol -> int address

    def add(self, symbol: str, file: str, address=None, weight=1):
        f = norm_file(file)
        if not symbol or not GAME_FILE.match(f) or symbol.startswith(('@', '.')):
            return
        self.files[symbol][f] += weight
        if address is not None and symbol not in self.addr:
            self.addr[symbol] = address

    def load_csv(self, path: Path):
        """Any CSV with a symbol column (name|symbol) and a file column
        (file|source); an address column (address|addr) is used for order."""
        with open(path, newline='', encoding='utf-8', errors='replace') as f:
            rd = csv.DictReader(f)
            cols = {c.lower(): c for c in rd.fieldnames or []}
            sc = cols.get('symbol') or cols.get('name')
            fc = cols.get('file') or cols.get('source')
            ac = cols.get('address') or cols.get('addr')
            if not sc or not fc:
                raise ValueError(f'{path}: needs symbol/name and file columns')
            for r in rd:
                a = None
                if ac and r.get(ac):
                    try:
                        a = int(r[ac], 16)
                    except ValueError:
                        a = None
                self.add(r[sc], r[fc], a)

    def stems(self):
        """Known file stems, longest first (e.g. 'em08', 'stat_itm')."""
        st = {f.rsplit('.', 1)[0].lower(): f
              for c in self.files.values() for f in c}
        return sorted(st.items(), key=lambda kv: -len(kv[0]))

    def specificity(self, stem: str, f: str) -> float:
        """Of the indexed symbols containing _stem_ as a token, the share
        that live in file f. 'em08' -> high, 'damage' -> low."""
        cache = self.__dict__.setdefault('_spec', {})
        if stem not in cache:
            tok = '_' + stem + '_'
            hits = [c.most_common(1)[0][0] for sym, c in self.files.items()
                    if tok in '_' + sym.lower() + '_']
            cache[stem] = (sum(1 for h in hits if h == f) / len(hits)
                           if hits else 0.5)
        return cache[stem]

    def stem_of(self, sym: str, stems) -> str | None:
        """A file whose stem appears as a '_'-delimited token in sym
        (module-prefix naming: Pl_damage_em08_00 -> em08.c). Among several,
        the stem most specific to its file wins."""
        toks = '_' + sym.lower() + '_'
        cands = [(stem, f) for stem, f in stems
                 if len(stem) >= 3 and '_' + stem + '_' in toks]
        if not cands:
            return None
        return max(cands, key=lambda sf: self.specificity(*sf))[1]

    def vote(self, symbols: list[str]):
        c = Counter()
        hits = 0
        for s in symbols:
            if s in self.files:
                hits += 1
                f, _ = self.files[s].most_common(1)[0]
                c[f] += 1
        if not c:
            return None, 0, 0
        f, n = c.most_common(1)[0]
        return f, n, hits


def _line_starts(raw: bytes) -> list[int]:
    out, pos = [], 0
    for line in raw.split(b'\n'):
        out.append(pos)
        pos += len(line) + 1
    return out


def _evidence(raw: bytes, index: SymbolIndex):
    """Ordered (byte position, file, kind) votes inside a fragment."""
    from .detect import BANNER, END_MARK
    votes = []
    starts = _line_starts(raw)
    stems = index.stems()
    lines = raw.split(b'\n')
    for n, line in enumerate(lines):
        for sym in defined_symbols(line):
            if sym in index.files:
                votes.append((starts[n], index.files[sym].most_common(1)[0][0],
                              'sym'))
            else:
                hit = index.stem_of(sym, stems)
                if hit:
                    votes.append((starts[n], hit, 'name'))
    for m in END_MARK.finditer(raw):
        f = (m.group(1) or m.group(2)).decode('ascii', 'replace')
        votes.append((m.start(), f, 'end-marker'))
    for m in BANNER.finditer(raw):
        votes.append((m.start(), m.group(1).decode('ascii', 'replace'),
                      'banner'))
    votes.sort()
    return votes


def segments(raw: bytes, file_offset: int, index: SymbolIndex,
             sector: int = 512):
    """Split a C fragment where its evidence switches source file.

    Returns [(start, end, tu or None, evidence)] covering raw. A switch
    needs >= 2 votes (or a marker) on the new side; the cut is placed on
    the last sector boundary (in disc-file offsets) before the new side's
    first vote — slack switches between deleted files at sector seams."""
    votes = _evidence(raw, index)
    strong = [v for v in votes if v[2] != 'name'] or votes
    if not strong:
        return [(0, len(raw), None, 'none')]
    # runs of consecutive same-file votes
    runs = []
    for pos, f, kind in strong:
        if runs and runs[-1]['file'].lower() == f.lower():
            runs[-1]['last'] = pos
            runs[-1]['kinds'].append(kind)
        else:
            runs.append({'file': f, 'first': pos, 'last': pos,
                         'kinds': [kind]})
    # absorb weak runs (single symbol vote, no marker) into a neighbour
    def weak(r):
        return len(r['kinds']) < 2 and not any(
            k in ('end-marker', 'banner') for k in r['kinds'])
    changed = True
    while changed and len(runs) > 1:
        changed = False
        for i, r in enumerate(runs):
            if weak(r):
                j = i - 1 if i > 0 else i + 1
                o = runs[j]
                o['first'] = min(o['first'], r['first'])
                o['last'] = max(o['last'], r['last'])
                o['kinds'] += r['kinds']
                del runs[i]
                # merge now-adjacent same-file runs
                k = 0
                while k < len(runs) - 1:
                    if runs[k]['file'].lower() == runs[k + 1]['file'].lower():
                        runs[k]['last'] = runs[k + 1]['last']
                        runs[k]['kinds'] += runs[k + 1]['kinds']
                        del runs[k + 1]
                    else:
                        k += 1
                changed = True
                break
    cuts = [0]
    for a, b in zip(runs, runs[1:]):
        lo, hi = a['last'], b['first']
        if 'end-marker' in a['kinds'][-1:]:
            # an end marker closes its file: cut at the next line
            nl = raw.find(b'\n', lo)
            cut = nl + 1 if 0 <= nl < hi else hi
        else:
            # last sector boundary at or before b's first vote, after a's last
            abs_hi = file_offset + hi
            cut = (abs_hi // sector) * sector - file_offset
            if cut <= lo:
                cut = raw.rfind(b'\n', lo, hi) + 1 or hi
        cuts.append(max(cut, cuts[-1]))
    cuts.append(len(raw))
    out = []
    for r, s0, e0 in zip(runs, cuts, cuts[1:]):
        c = Counter(r['kinds'])
        ev = ','.join(f'{k}:{n}' for k, n in sorted(c.items()))
        out.append((s0, e0, r['file'], ev))
    return [o for o in out if o[1] > o[0]]
