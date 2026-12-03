"""Attribute C fragments to translation units (source files).

Evidence, strongest first:
  1. the fragment's own markers: 'End of "x.c"', '"x.c" Programming by'
  2. symbols the fragment defines (functions, tables), looked up in a
     symbol -> file index built from linker maps harvested from the slack
     of every image scanned so far, plus any --symbols CSVs
  3. file-local (static) symbols the fragment uses: a static symbol is
     visible only inside its own file, so a use of it places the code
  4. module-prefix names (Pl_damage_em08_00 -> em08.c)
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
        self.local = defaultdict(set)         # static symbol -> {file}
        self.func_locals = defaultdict(set)   # (function, file) -> {local}

    def add(self, symbol: str, file: str, address=None, weight=1,
            local=False):
        f = norm_file(file)
        if not symbol or not GAME_FILE.match(f) or symbol.startswith(('@', '.')) \
                or '$' in symbol:
            return
        self.files[symbol][f] += weight
        if local:
            self.local[symbol].add(f)
        if address and symbol not in self.addr:
            self.addr[symbol] = address

    def file_of(self, symbol: str):
        """The file that defines symbol, if one file leads; None when the
        symbol is unknown or several files define it equally often."""
        c = self.files.get(symbol)
        if not c:
            return None
        top = c.most_common(2)
        if len(top) > 1 and top[1][1] == top[0][1]:
            return None
        return top[0][0]

    def local_file(self, symbol: str):
        """The one file a static symbol belongs to, if the symbol is static
        in exactly one file and global nowhere."""
        fs = self.local.get(symbol)
        if fs and len(fs) == 1 and len(self.files[symbol]) == 1 \
                and len(symbol) >= 5:
            return next(iter(fs))
        return None

    def load_csv(self, path: Path):
        """Any CSV with a symbol column (name|symbol) and a file column
        (file|source); an address column (address|addr) is used for order."""
        with open(path, newline='', encoding='utf-8', errors='replace') as f:
            rd = csv.DictReader(f)
            cols = {c.lower(): c for c in rd.fieldnames or []}
            sc = cols.get('symbol') or cols.get('name')
            fc = cols.get('file') or cols.get('source')
            ac = cols.get('address') or cols.get('addr')
            lc = cols.get('linkage') or cols.get('binding')
            if 'local' in cols and 'function' in cols and fc:
                # debug-info locals: function,file,local
                for r in rd:
                    f = norm_file(r[fc])
                    if GAME_FILE.match(f) and r[cols['local']]:
                        self.func_locals[(r[cols['function']], f)].add(
                            r[cols['local']])
                return
            if not sc or not fc:
                raise ValueError(f'{path}: needs symbol/name and file columns')
            for r in rd:
                a = None
                if ac and r.get(ac):
                    try:
                        a = int(r[ac], 16)
                    except ValueError:
                        a = None
                loc = bool(lc) and r.get(lc, '').lower() in ('static',
                                                               'local')
                self.add(r[sc], r[fc], a, local=loc)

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
            f = self.file_of(s)
            if f:
                hits += 1
                c[f] += 1
        if not c:
            return None, 0, 0
        f, n = c.most_common(1)[0]
        return f, n, hits


IDENT = re.compile(rb'\b[A-Za-z_]\w{4,}\b')
ANY_IDENT = re.compile(rb'\b[A-Za-z_]\w*\b')
COMMENT = re.compile(rb'/\*.*?\*/|//[^\n]*', re.S)


def locals_vote(raw: bytes, index: SymbolIndex):
    """(file, function, score, names) for the function whose debug-info
    local/parameter names best match the identifiers used in raw, or None.
    Names are weighted by rarity across files (IDF); the best file must
    beat every other file clearly, so code cloned between files votes
    for neither."""
    import math
    fl = index.func_locals
    if not fl:
        return None
    cache = index.__dict__.setdefault('_lidf', {})
    if not cache:
        df = defaultdict(set)
        for (fn, f), names in fl.items():
            for n in names:
                df[n].add(f)
        nf = len({f for _, f in fl})
        for n, fs in df.items():
            cache[n] = math.log(nf / len(fs))
    code = COMMENT.sub(b' ', raw)
    ids = {m.group().decode('latin-1') for m in ANY_IDENT.finditer(code)}
    # (globals are not filtered: a name used as a local anywhere counts)
    best = {}                                         # file -> (score, fn, hits)
    for (fn, f), names in fl.items():
        hits = ids & names
        if len(hits) < 3:
            continue
        sc = sum(cache[n] for n in hits)
        if sc > best.get(f, (0,))[0]:
            best[f] = (sc, fn, hits)
    if not best:
        return None
    ranked = sorted(best.items(), key=lambda kv: -kv[1][0])
    f, (sc, fn, hits) = ranked[0]
    second = ranked[1][1][0] if len(ranked) > 1 else 0.0
    rare = [n for n in hits if cache[n] >= LOCAL_RARE]
    if sc < LOCAL_MIN or len(rare) < 2 or sc < LOCAL_MARGIN * second:
        return None
    return f, fn, sc, sorted(hits)


LOCAL_MIN, LOCAL_MARGIN, LOCAL_RARE = 12.0, 1.3, 2.0


def _line_starts(raw: bytes) -> list[int]:
    out, pos = [], 0
    for line in raw.split(b'\n'):
        out.append(pos)
        pos += len(line) + 1
    return out


def _evidence(raw: bytes, index: SymbolIndex):
    """Ordered (byte position, file, kind) votes inside a fragment."""
    from .detect import BANNER, END_MARK, GUARD, NAME_LINE
    votes = []
    starts = _line_starts(raw)
    stems = index.stems()
    lines = raw.split(b'\n')
    for n, line in enumerate(lines):
        defs = defined_symbols(line)
        for m in IDENT.finditer(line):
            name = m.group().decode('latin-1')
            if name in defs:
                continue
            f = index.local_file(name)
            if f:
                votes.append((starts[n] + m.start(), f, 'ref'))
        for sym in defs:
            f = index.file_of(sym)
            if f:
                votes.append((starts[n], f, 'sym'))
            elif sym not in index.files:
                hit = index.stem_of(sym, stems)
                if hit:
                    votes.append((starts[n], hit, 'name'))
    for m in END_MARK.finditer(raw):
        f = (m.group(1) or m.group(2)).decode('ascii', 'replace')
        votes.append((m.start(), f, 'end-marker'))
    for m in BANNER.finditer(raw):
        votes.append((m.start(), m.group(1).decode('ascii', 'replace'),
                      'banner'))
    for m in NAME_LINE.finditer(raw):
        votes.append((m.start(), (m.group(1) or m.group(2)).decode(
            'ascii', 'replace'), 'banner'))
    for m in GUARD.finditer(raw):
        votes.append((m.start(), m.group(1).decode('ascii', 'replace')
                      .lower() + '.h', 'guard'))
    votes.sort()
    return _enclosed(votes)


def _enclosed(votes):
    """A banner for X and a later end marker for X, with no other marker
    between, enclose one file: drop the symbol votes inside. (A header's
    static tables are attributed to the .c file that includes it, and a
    copied template can keep a stale banner name; the block is still one
    file.)"""
    marks = [(i, v) for i, v in enumerate(votes)
             if v[2] in ('banner', 'end-marker')]
    drop, rename = set(), {}
    for (i, a), (j, b) in zip(marks, marks[1:]):
        if a[2] == 'banner' and b[2] == 'end-marker' \
                and a[1].lower() == b[1].lower():
            inside = range(i + 1, j)
            guards = {votes[k][1] for k in inside if votes[k][2] == 'guard'}
            if len(guards) == 1 and a[1].lower().endswith('.h'):
                # the include guard names the header; the banner of a
                # copied template can be stale (r31b.h banner on r310.h)
                rename[i] = rename[j] = guards.pop()
            drop.update(inside)
    out = []
    for k, v in enumerate(votes):
        if k in drop or v[2] == 'guard':
            continue
        out.append((v[0], rename[k], v[2]) if k in rename else v)
    return out


WEIGHT = {'sym': 2, 'ref': 1, 'name': 1}


def segments(raw: bytes, file_offset: int, index: SymbolIndex,
             sector: int = 512):
    """Split a C fragment where its evidence switches source file.

    Returns [(start, end, tu or None, evidence)] covering raw. A switch
    needs >= 2 votes (or a marker) on the new side; the cut is placed on
    the last sector boundary (in disc-file offsets) before the new side's
    first vote — slack switches between deleted files at sector seams."""
    votes = _evidence(raw, index)
    if not votes:
        # last resort: a function body with no definitions, markers or
        # statics -- match its local/parameter names to debug info
        lv = locals_vote(raw, index)
        if lv:
            votes = [(0, lv[0], 'local')]
    # tiers: definitions and markers can split a fragment;
    # static uses, then module-prefix names, only place one that has
    # nothing better (statics moved between files across builds)
    strong = ([v for v in votes if v[2] not in ('name', 'ref')]
              or [v for v in votes if v[2] == 'ref']
              or votes)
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
    # absorb weak runs into a neighbour: less evidence than two defined
    # symbols (a static use counts half), and no marker
    def weak(r):
        if any(k in ('end-marker', 'banner') for k in r['kinds']):
            return False
        return sum(WEIGHT.get(k, 1) for k in r['kinds']) < 4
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

