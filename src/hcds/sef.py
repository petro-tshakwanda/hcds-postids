"""Samsung Extended Format (SEF) records, policy v2.2.

Layout (little endian): [data blocks][SEFH directory][dirlen u32]["SEFT"].
Directory: "SEFH", version u32, count u32, count x (u16 0, u16 type, u32 back-offset from SEFH,
u32 length). Data block: u16 0, u16 type, u32 name length, name, value.

`bounded_records` admits a SEF structure only if it is fully tiled by its declared blocks and every
record belongs to a closed grammar of short, fixed-format values (BOUNDED). Its capacity is
log2(#versions * #orders * prod_r (1 + |values_r|)) bits (manuscript Proposition 1, Table "capacity").
"""
from __future__ import annotations

import re
import struct

# record name -> (type code, value grammar)
BOUNDED = {
    b"Image_UTC_Data": (0x0A01, re.compile(rb"\d{13}\Z")),   # capture time, ms since the epoch
    b"MCC_Data": (0x0AA1, re.compile(rb"\d{3}\Z")),           # mobile country code
}
VERSIONS = range(100, 128)


def records(buf: bytes):
    """Return (version, [(type, name, value)], tiled) or None if buf is not a SEF structure."""
    n = len(buf)
    if n < 16 or buf[-4:] != b"SEFT":
        return None
    dirlen, = struct.unpack("<I", buf[-8:-4])
    d0 = n - 8 - dirlen
    if d0 < 0 or buf[d0:d0 + 4] != b"SEFH" or dirlen < 12:
        return None
    version, count = struct.unpack("<II", buf[d0 + 4:d0 + 12])
    if 12 + 12 * count != dirlen:
        return None
    out, spans = [], []
    for i in range(count):
        e = d0 + 12 + 12 * i
        pad, etype, back, length = struct.unpack("<HHII", buf[e:e + 12])
        start = d0 - back
        if pad or start < 0 or start + length > d0 or length < 8:
            return None
        blk = buf[start:start + length]
        bpad, btype, namelen = struct.unpack("<HHI", blk[:8])
        if bpad or btype != etype or 8 + namelen > length:
            return None
        out.append((etype, blk[8:8 + namelen], blk[8 + namelen:]))
        spans.append((start, start + length))
    spans.sort()
    pos, tiled = 0, True
    for a, b in spans:
        tiled &= a == pos
        pos = b
    return version, out, tiled and pos == d0


def bounded_records(buf: bytes) -> bool:
    r = records(buf)
    if r is None:
        return False
    version, recs, tiled = r
    if not tiled or version not in VERSIONS or not recs:
        return False
    names = [name for _, name, _ in recs]
    if len(set(names)) != len(names):
        return False
    for etype, name, value in recs:
        spec = BOUNDED.get(name)
        if spec is None or spec[0] != etype or not spec[1].match(value):
            return False
    return True
