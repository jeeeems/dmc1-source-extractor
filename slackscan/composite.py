"""Composite every fragment attributed to one translation unit into a
single reconstructed file.

Fragments are compared on whitespace-normalized lines:
  - contained in an existing section          -> extra provenance only
  - overlapping a section's end/start         -> joined into it
  - sharing many lines but differing          -> kept as a *variant*
                                                 (another build's version)
  - no overlap                                -> its own section
Sections are ordered by the lowest map address of the symbols they define
when maps provide addresses, else by first appearance in the catalog.
Seams between sections are marked; nothing is invented to fill them.
"""
from __future__ import annotations

import difflib
import re

WS = re.compile(rb'\s+')
MIN_JOIN = 3          # matching lines needed to join at an edge
VARIANT_SHARE = 0.3   # shared-line fraction that makes a fragment a variant


def norm_lines(raw: bytes) -> list[bytes]:
    return [WS.sub(b' ', l.strip()) for l in raw.split(b'\n')]


class Section:
    def __init__(self, frag_id: str, raw: bytes):
        self.lines = raw.split(b'\n')
        self.norm = norm_lines(raw)
        self.sources = [frag_id]
        self.variant_of = None       # Section this is another version of

    def raw(self) -> bytes:
        return b'\n'.join(self.lines)


def _blocks(a: list[bytes], b: list[bytes]):
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    return [m for m in sm.get_matching_blocks() if m.size]


def _sig_count(lines: list[bytes]) -> int:
    return sum(1 for l in lines if len(l) >= 4)


def add_fragment(sections: list[Section], frag_id: str, raw: bytes):
    new = norm_lines(raw)
    sig_new = max(1, _sig_count(new))
    for sec in sections:
        blocks = _blocks(sec.norm, new)
        if not blocks:
            continue
        matched = sum(_sig_count(new[m.b:m.b + m.size]) for m in blocks)
        if matched >= 0.9 * sig_new:                       # contained
            sec.sources.append(frag_id)
            return
        first, last = blocks[0], blocks[-1]
        # new continues past the end of sec
        if (last.a + last.size >= len(sec.norm) - 1 and last.size >= MIN_JOIN
                and last.b + last.size < len(new)):
            tail = raw.split(b'\n')[last.b + last.size:]
            sec.lines += tail
            sec.norm += new[last.b + last.size:]
            sec.sources.append(frag_id)
            return
        # new leads into the start of sec
        if first.a <= 1 and first.size >= MIN_JOIN and first.b > 0:
            head = raw.split(b'\n')[:first.b]
            sec.lines = head + sec.lines
            sec.norm = new[:first.b] + sec.norm
            sec.sources.append(frag_id)
            return
    # variant or new section
    best, best_share = None, 0.0
    for i, sec in enumerate(sections):
        blocks = _blocks(sec.norm, new)
        share = sum(_sig_count(new[m.b:m.b + m.size]) for m in blocks) / sig_new
        if share > best_share:
            best, best_share = i, share
    s = Section(frag_id, raw)
    if best is not None and best_share >= VARIANT_SHARE:
        s.variant_of = sections[best]
    sections.append(s)


def build(frags: list[tuple[str, bytes]]) -> list[Section]:
    """frags: (fragment id, raw bytes), in catalog order. Largest first so
    smaller pieces fold into bigger ones."""
    order = sorted(frags, key=lambda f: -len(f[1]))
    sections: list[Section] = []
    for fid, raw in order:
        add_fragment(sections, fid, raw)
    # second pass: sections that now overlap each other get joined
    changed = True
    while changed:
        changed = False
        for i in range(len(sections)):
            for j in range(len(sections)):
                a, b = sections[i], sections[j]
                if i == j or b.variant_of is not None or a.variant_of is not None:
                    continue
                trial = [a]
                before = len(a.lines)
                add_fragment(trial, '\0', b.raw())
                if len(trial) == 1 and (len(a.lines) != before
                                        or '\0' in a.sources):
                    a.sources = [s for s in a.sources if s != '\0'] + b.sources
                    del sections[j]
                    changed = True
                    break
            if changed:
                break
    return sections


def to_utf8(raw: bytes) -> bytes:
    """Per line: keep valid UTF-8, else decode CP932 (Shift-JIS)."""
    out = []
    for line in raw.split(b'\n'):
        try:
            line.decode('utf-8')
            out.append(line)
        except UnicodeDecodeError:
            out.append(line.decode('cp932', 'replace').encode('utf-8'))
    return b'\n'.join(out)
