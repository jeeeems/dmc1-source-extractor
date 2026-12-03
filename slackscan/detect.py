"""Find leftover text in a file's bytes and classify it.

One pass replaces the earlier separate scanners: candidate windows are runs
of bytes plausible in ASCII/Shift-JIS text; each window is trimmed to text
lines, split at source-file banner seams, and classified:

  c-source   C/C++ source or headers (keyword score + structural evidence)
  map-tree   linker map, reference-tree format ("N] sym (k,b) found in f")
  map-table  linker map, table format ("ADDR SIZE .sect sym (file)")
  text       other human text: scripts, lists, tool dumps, build files
Windows that look like text only by accident (float/vertex data that
happens to fall in the printable ranges) are dropped.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

MIN_WINDOW = 256
# 0x80 and 0xa0 are valid Shift-JIS trail bytes (0x82 0xa0 is hiragana A)
WINDOW_RE = re.compile(rb'[\x09\x0a\x0d\x20-\x7e\x80-\xfc]{%d,}'
                       % MIN_WINDOW)
MERGE_GAP = 64            # windows split by a few stray bytes are one run

C_KEYWORDS = [b'void', b'static', b'return', b'int32', b'uint32', b'sint32',
              b'uint16', b'uint8', b'float32', b'if(', b'if (', b'else',
              b'for(', b'for (', b'while(', b'while (', b'switch',
              b'sizeof', b'NULL', b'#define', b'#include', b'struct',
              b'typedef', b'break;', b'case ', b'->', b'/*', b'//']
TREE_LINE = re.compile(
    rb'(?m)^( *)(\d+)\] (\S+)(?: \((\w+),(\w+)\))? found in ([^\r\n]+?) *\r?$')
TABLE_LINE = re.compile(
    rb'(?m)^ *([0-9A-Fa-f]{8}) ([0-9A-Fa-f]{8}) (\.\w+) +(\S+)[ \t]*'
    rb'\(([^)\r\n]*)\)? *\r?$')
# seams between two source files inside one run
END_MARK = re.compile(
    rb'(?:[Ee]nd\s+[Oo]f\s+"?([\w.]+\.(?:c|h|cpp|s|dsm))"?'
    rb'|"([\w.]+\.(?:c|h|cpp|s|dsm))"\s+[Ee]nd\s+[Oo]f\s+[Ff]ile)')
BANNER = re.compile(rb'"([\w.]+\.(?:c|h|cpp|s|dsm))"\s+Programming\b', re.I)
# weaker file names in headers: a comment that opens with a quoted file
# name ('/*\t"emsets01.c"\t...'), or a 'file:  stat_itm.c' header line
NAME_LINE = re.compile(
    rb'(?:/\*[ \t]*"([\w.]+\.(?:c|h|cpp|s|dsm))"[ \t]*\*/'
    rb'|^[ \t*]*file:[ \t]+([\w.]+\.(?:c|h|cpp|s|dsm))\b)', re.I | re.M)
# include guard of a header: '#ifndef _R310_H' -> r310.h
GUARD = re.compile(rb'^#ifndef[ \t]+_{1,2}(\w+?)_H_?\b', re.M)
# message-script control codes (@R, @P(0), @E(0) ...)
SCRIPT_CODE = re.compile(rb'@[A-Z](?:\(\d+\))?')


@dataclass
class Fragment:
    file: str
    offset: int
    raw: bytes
    cls: str
    lines: int
    score: int = 0
    names: list = field(default_factory=list)   # filenames named inside


def line_is_text(line: bytes) -> bool:
    n = len(line)
    if n == 0:
        return True
    if n > 500:
        return False
    good = i = 0
    while i < n:
        b = line[i]
        if 0x20 <= b <= 0x7e or b in (0x09, 0x0d) or 0xa1 <= b <= 0xdf:
            good += 1
            i += 1
        elif (0x81 <= b <= 0x9f or 0xe0 <= b <= 0xfc) and i + 1 < n and \
                (0x40 <= line[i + 1] <= 0x7e or 0x80 <= line[i + 1] <= 0xfc):
            good += 2
            i += 2
        else:
            i += 1
    return good / n >= 0.70


CTRL = re.compile(rb'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
WORD3 = re.compile(rb'[A-Za-z_]{3,}')
HIRAGANA = re.compile(rb'\x82[\x9f-\xf1]')
ASCII_CH = re.compile(rb'[\x20-\x7e]')
REPEAT = re.compile(rb'([\x21-\x7e])\1{3,}')


def human_features(blob: bytes) -> tuple[float, float]:
    """(word share, hiragana share). word share: fraction of printable
    ASCII characters inside [A-Za-z_]{3,} words; hiragana share: bytes in
    full-width hiragana pairs / all bytes. Accidental text from binary
    data scores low on both; code, logs and Japanese prose do not."""
    # runs of one repeated character ('/*=====', '-----') say nothing
    # either way: leave them out of the denominator
    n_ascii = (len(ASCII_CH.findall(blob))
               - sum(len(m.group(0)) for m in REPEAT.finditer(blob))) or 1
    words = sum(len(m) for m in WORD3.findall(blob))
    hira = 2 * len(HIRAGANA.findall(blob))
    return words / n_ascii, hira / max(1, len(blob))


def is_human(blob: bytes) -> bool:
    w, h = human_features(blob)
    return w >= 0.30 or h >= 0.08


def c_score(blob: bytes) -> int:
    return sum(blob.count(kw) for kw in C_KEYWORDS)


def classify(blob: bytes, lines: list) -> tuple[str, int]:
    if len(TREE_LINE.findall(blob)) >= 3:
        return 'map-tree', 0
    if len(TABLE_LINE.findall(blob)) >= 3:
        return 'map-table', 0
    score = c_score(blob)
    struct_ev = (blob.count(b';') + blob.count(b'{') + blob.count(b'#define')
                 + blob.count(b'#include'))
    nonblank = [l for l in lines if l.strip()]
    # a file marker vouches for text that is mostly numbers (float tables)
    marked = bool(END_MARK.search(blob) or BANNER.search(blob))
    if not nonblank or not (marked or is_human(blob)):
        return '', score
    if len(SCRIPT_CODE.findall(blob)) >= max(5, len(nonblank) // 4):
        return 'text', score
    if score >= 8 and struct_ev >= 3:
        return 'c-source', score
    if marked and struct_ev >= 2:
        return 'c-source', score
    if len(nonblank) >= 4:
        return 'text', score
    return '', score


def _windows(data: bytes):
    """Merged candidate windows as (start, end)."""
    cur = None
    for m in WINDOW_RE.finditer(data):
        if cur and m.start() - cur[1] <= MERGE_GAP:
            cur[1] = m.end()
        else:
            if cur:
                yield tuple(cur)
            cur = [m.start(), m.end()]
    if cur:
        yield tuple(cur)


def _trim(data: bytes, s: int, e: int):
    """Trim leading/trailing non-text lines; return (start, lines)."""
    lines = data[s:e].split(b'\n')
    ok = _ok
    while lines and not ok(lines[0]):
        s += len(lines[0]) + 1
        lines.pop(0)
    while lines and not ok(lines[-1]):
        lines.pop()
    return s, lines


def _split_points(blob: bytes) -> list[int]:
    """Byte offsets inside blob where one source file ends / another
    begins (end-of-file marker followed by more text, or a 'Programming
    by' banner below the first lines)."""
    cuts = set()
    for m in END_MARK.finditer(blob):
        nl = blob.find(b'\n', m.end())
        if nl == -1:
            continue
        cut = nl + 1
        # include the closing comment line of the marker block
        nl2 = blob.find(b'\n', cut)
        nxt = blob[cut:nl2 if nl2 != -1 else len(blob)].strip()
        if nxt.startswith(b'*') and nxt.endswith(b'/'):
            cut = nl2 + 1 if nl2 != -1 else len(blob)
        if 0 < cut < len(blob) - 32:
            cuts.add(cut)
    for m in BANNER.finditer(blob):
        # banner block starts at the nearest '/*' line above it
        top = blob.rfind(b'/*', 0, m.start())
        top = blob.rfind(b'\n', 0, top) + 1 if top != -1 else \
            blob.rfind(b'\n', 0, m.start()) + 1
        if top > 32:
            cuts.add(top)
    return sorted(cuts)


def names_in(blob: bytes) -> list[str]:
    out = []
    for m in END_MARK.finditer(blob):
        out.append((m.group(1) or m.group(2)).decode('ascii', 'replace'))
    for m in BANNER.finditer(blob):
        out.append(m.group(1).decode('ascii', 'replace'))
    seen = []
    for n in out:
        if n not in seen:
            seen.append(n)
    return seen


def _ok(line: bytes) -> bool:
    """Line-level filter for trimming/splitting: plausible text bytes and
    no control characters. (Whether a run is real text is decided on the
    whole run by is_human.)"""
    return line_is_text(line) and not CTRL.search(line)


def _subwindows(data: bytes, ws: int, we: int):
    """Split a window where non-text sits inside it: a long bad line
    (> 200 bytes) or two bad lines in a row end the current piece."""
    pos, start, prev_bad = ws, ws, False
    for line in data[ws:we].split(b'\n'):
        bad = not _ok(line)
        if bad and (len(line) > 200 or prev_bad):
            if pos > start:
                yield start, pos
            start = pos + len(line) + 1
            prev_bad = False
        else:
            prev_bad = bad
        pos += len(line) + 1
    if we > start:
        yield start, we


def find_fragments(path: str, data: bytes) -> list[Fragment]:
    out = []
    for ws0, we0 in _windows(data):
        for ws, we in _subwindows(data, ws0, we0):
            s, lines = _trim(data, ws, we)
            if len(lines) < 3:
                continue
            blob = b'\n'.join(lines)
            pieces, prev = [], 0
            for cut in _split_points(blob) + [len(blob)]:
                if cut > prev:
                    pieces.append((s + prev, blob[prev:cut]))
                prev = cut
            for off, piece in pieces:
                plines = piece.split(b'\n')
                if len(plines) < 3 and not names_in(piece):
                    continue
                cls, score = classify(piece, plines)
                if not cls:
                    continue
                out.append(Fragment(path, off, piece, cls, len(plines), score,
                                    names_in(piece)))
    return out


def parse_tree(raw: bytes) -> list[dict]:
    rows, stack = [], {}
    for m in TREE_LINE.finditer(raw):
        depth = int(m.group(2))
        sym = m.group(3).decode('latin-1')
        rows.append({'depth': depth, 'symbol': sym,
                     'kind': (m.group(4) or b'').decode(),
                     'binding': (m.group(5) or b'').decode(),
                     'file': m.group(6).decode('latin-1').strip(),
                     'parent': stack.get(depth - 1, '')})
        stack[depth] = sym
        for d in [d for d in stack if d > depth]:
            del stack[d]
    return rows


def parse_table(raw: bytes) -> list[dict]:
    rows = []
    for m in TABLE_LINE.finditer(raw):
        rows.append({'address': m.group(1).decode().upper(),
                     'size': m.group(2).decode().upper(),
                     'section': m.group(3).decode(),
                     'symbol': m.group(4).decode('latin-1'),
                     'file': (m.group(5) or b'').decode('latin-1').strip()})
    return rows


BINARY_SIGS = {b'\x7fELF': 'ELF', b'!<arch>\n': 'ar archive',
               b'MZ\x90\x00': 'DOS/PE', b'PK\x03\x04': 'zip',
               b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1': 'OLE'}


def binary_signatures(data: bytes) -> list[tuple[int, str]]:
    """Embedded executable/archive signatures at offset > 0 (offset 0 is the
    file's own format: IRX modules and boot ELFs are ELF)."""
    hits = []
    for sig, name in BINARY_SIGS.items():
        i = data.find(sig, 1)
        while i != -1:
            hits.append((i, name))
            i = data.find(sig, i + 1)
    return hits
