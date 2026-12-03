"""Disc image access: open .iso (or a .zip holding one), hash it, walk the
ISO9660 file table, read SYSTEM.CNF, and enumerate the bytes outside every
file extent (system area, fs structures, file tails, gaps, trailing)."""
from __future__ import annotations

import binascii
import hashlib
import re
import shutil
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path

SECTOR = 2048
UNSUPPORTED = {'.chd', '.cso', '.zso', '.gz', '.7z', '.rar', '.bin', '.cue',
               '.mdf', '.mds', '.nrg', '.img'}


class ImageError(Exception):
    pass


@dataclass
class IsoFile:
    path: str
    lba: int
    size: int

    @property
    def start(self) -> int:
        return self.lba * SECTOR

    @property
    def end(self) -> int:
        return self.lba * SECTOR + self.size


def materialize(src: Path, tmpdir: Path):
    """Return (iso_path, is_temporary, display_name)."""
    suf = src.suffix.lower()
    if suf == '.zip':
        with zipfile.ZipFile(src) as z:
            isos = [i for i in z.infolist()
                    if i.filename.lower().endswith('.iso')]
            if len(isos) != 1:
                raise ImageError(f'{src.name}: expected exactly one .iso in '
                                 f'the zip, found {len(isos)}')
            tmpdir.mkdir(parents=True, exist_ok=True)
            out = tmpdir / 'image.iso'      # fixed name: never trust paths
            with z.open(isos[0]) as fi, open(out, 'wb') as fo:
                shutil.copyfileobj(fi, fo, 16 << 20)
            return out, True, Path(isos[0].filename).name
    if suf in UNSUPPORTED:
        raise ImageError(f'{src.name}: {suf} images are not supported; '
                         f'convert to a 2048-byte-sector .iso first')
    return src, False, src.name


def hash_image(path: Path) -> dict:
    md5, sha1 = hashlib.md5(), hashlib.sha1()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(16 << 20), b''):
            md5.update(chunk)
            sha1.update(chunk)
    return {'md5': md5.hexdigest(), 'sha1': sha1.hexdigest(),
            'size': path.stat().st_size}


def read_at(f, off: int, n: int) -> bytes:
    f.seek(off)
    return f.read(n)


class Iso:
    def __init__(self, path: Path):
        self.path = path
        self.size = path.stat().st_size
        self.f = open(path, 'rb')
        self.files: list[IsoFile] = []
        self.fs_extents: list[tuple[int, int]] = []
        self.volume_id = ''
        self._parse()

    def close(self):
        self.f.close()

    def read(self, off: int, n: int) -> bytes:
        return read_at(self.f, off, n)

    def read_file(self, fi: IsoFile) -> bytes:
        return self.read(fi.start, fi.size)

    def _parse(self):
        sec, pvd = 16, None
        while True:
            vd = self.read(sec * SECTOR, SECTOR)
            if len(vd) < SECTOR or vd[1:6] != b'CD001':
                raise ImageError(f'no ISO9660 volume descriptor at sector '
                                 f'{sec} (not a 2048-byte-sector ISO?)')
            self.fs_extents.append((sec * SECTOR, (sec + 1) * SECTOR))
            if vd[0] == 1 and pvd is None:
                pvd = vd
            if vd[0] == 255:
                break
            sec += 1
        if pvd is None:
            raise ImageError('no primary volume descriptor')
        if struct.unpack_from('<H', pvd, 128)[0] != SECTOR:
            raise ImageError('logical block size is not 2048')
        self.volume_id = pvd[40:72].decode('ascii', 'replace').strip()
        pt_size = struct.unpack_from('<I', pvd, 132)[0]
        for o, fmt in ((140, '<I'), (144, '<I'), (148, '>I'), (152, '>I')):
            lba = struct.unpack_from(fmt, pvd, o)[0]
            if lba:
                self.fs_extents.append((lba * SECTOR, lba * SECTOR + pt_size))
        seen = set()

        def walk(lba, size, path):
            if lba in seen:
                return
            seen.add(lba)
            self.fs_extents.append(
                (lba * SECTOR, lba * SECTOR + -(-size // SECTOR) * SECTOR))
            data = self.read(lba * SECTOR, size)
            pos = 0
            while pos < len(data):
                rl = data[pos]
                if rl == 0:
                    pos = (pos // SECTOR + 1) * SECTOR
                    continue
                rec = data[pos:pos + rl]
                pos += rl
                if len(rec) < 34:
                    break
                ext = struct.unpack_from('<I', rec, 2)[0]
                dlen = struct.unpack_from('<I', rec, 10)[0]
                name = rec[33:33 + rec[32]]
                if name in (b'\x00', b'\x01'):
                    continue
                nm = name.decode('ascii', 'replace').split(';')[0]
                if rec[25] & 2:
                    walk(ext, dlen, f'{path}/{nm}')
                else:
                    self.files.append(
                        IsoFile(f'{path}/{nm}'.lstrip('/'), ext, dlen))

        root = pvd[156:190]
        walk(struct.unpack_from('<I', root, 2)[0],
             struct.unpack_from('<I', root, 10)[0], '')
        self.files.sort(key=lambda x: x.lba)

    def serial(self) -> str:
        """Boot ELF name from SYSTEM.CNF, e.g. SLUS_202.16, or ''."""
        for fi in self.files:
            if fi.path.upper() == 'SYSTEM.CNF':
                m = re.search(rb'BOOT2?\s*=\s*cdrom0:\\?\\?([^;\r\n]+)',
                              self.read_file(fi))
                if m:
                    return m.group(1).decode('ascii', 'replace') \
                        .strip('\\').strip()
        return ''

    # ------------------------------------------------- outside file extents

    def outside_regions(self):
        """Yield (start, end, category) for every byte not inside a file."""
        covered = []
        tails = []
        for fi in self.files:
            if fi.size:
                covered.append([fi.start, fi.end])
            if fi.size % SECTOR:
                tails.append((fi.end, -(-fi.end // SECTOR) * SECTOR))
        covered.sort()
        merged = []
        for s, e in covered:
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        last = max([e for _, e in merged] + [e for _, e in self.fs_extents]
                   + [e for _, e in tails] + [0])
        last = -(-last // SECTOR) * SECTOR
        labels = ([(0, 16 * SECTOR, 'system')]
                  + [(s, e, 'fs') for s, e in self.fs_extents]
                  + [(s, e, 'tail') for s, e in tails])
        pos = 0
        for s, e in merged + [[self.size, self.size]]:
            if s > pos:
                cuts = {pos, s, last} | {x for a, b, _ in labels
                                         for x in (a, b)}
                pts = sorted(x for x in cuts if pos <= x <= s)
                for a, b in zip(pts, pts[1:]):
                    if a == b:
                        continue
                    cat = next((lc for la, lb, lc in labels
                                if la <= a and b <= lb), None)
                    if cat is None:
                        cat = 'trailing' if a >= last else 'gap'
                    yield a, b, cat
            pos = max(pos, e)


VRS_IDS = {b'BEA01', b'NSR02', b'NSR03', b'TEA01', b'BOOT2', b'CD001'}


def is_udf_sector(blk: bytes) -> bool:
    """Volume recognition sector, or a UDF descriptor tag with a valid tag
    checksum and descriptor CRC-16."""
    if len(blk) < 16:
        return False
    if blk[0] == 0 and blk[1:6] in VRS_IDS:
        return True
    tag_id, ver = struct.unpack_from('<HH', blk, 0)
    if ver not in (2, 3) or not (1 <= tag_id <= 9 or 256 <= tag_id <= 266):
        return False
    if (sum(blk[0:4]) + sum(blk[5:16])) & 0xff != blk[4]:
        return False
    crc, crc_len = struct.unpack_from('<HH', blk, 8)
    return 16 + crc_len <= len(blk) and \
        binascii.crc_hqx(blk[16:16 + crc_len], 0) == crc


def is_udf_continuation(blk: bytes) -> bool:
    """A sector holding the spill-over of UDF file identifier records."""
    return b'\x01\x01\x02\x00' in blk or b'\x01\x01\x03\x00' in blk


def scan_outside(iso: Iso):
    """Stats per category plus the nonzero, unexplained byte ranges.

    Returns (stats, residue) where stats[cat] = [bytes, nonzero, regions]
    and residue = [(start, end, category)] of nonzero bytes that are not
    file-system structure (system area excepted: it holds the boot logo)."""
    stats: dict[str, list[int]] = {}
    residue = []
    CH = 16 << 20
    for s, e, cat in iso.outside_regions():
        st = stats.setdefault(cat, [0, 0, 0])
        st[0] += e - s
        st[2] += 1
        pos = s
        while pos < e:
            n = min(CH, e - pos)
            buf = iso.read(pos, n)
            pos0 = pos
            pos += n
            if not buf.strip(b'\x00'):
                continue
            nz = n - buf.count(0)
            st[1] += nz
            if cat in ('system', 'fs'):
                continue
            # walk sectors; drop UDF structure, keep the rest as residue
            i = 0
            while i < n:
                so = pos0 + i
                nxt = min(n, ((so // SECTOR) + 1) * SECTOR - pos0)
                blk = buf[i:nxt]
                if blk.strip(b'\x00'):
                    full = len(blk) == SECTOR
                    if full and (is_udf_sector(blk)
                                 or is_udf_continuation(blk)):
                        u = stats.setdefault('udf', [0, 0, 0])
                        u[0] += SECTOR
                        u[1] += SECTOR - blk.count(0)
                        u[2] += 1
                    else:
                        residue.append((so, so + len(blk), cat))
                i = nxt
    return stats, residue
