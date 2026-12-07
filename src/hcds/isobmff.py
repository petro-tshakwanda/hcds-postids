"""ISO base media file format (ISO/IEC 14496-12) helpers.

* `walk`      top-level box walk that reports the offset where well-formed structure stops;
* `is_valid`  shallow check used by policy v1 for Motion Photo video components;
* `video_coverage`  deep check used by policy v2: the payload must contain a video track
  (hdlr 'vide') whose sample tables (stsz/stsc/stco|co64) place samples inside the mdat
  payload; returns the fraction of mdat payload bytes covered by the samples of all tracks.
"""
from __future__ import annotations

import struct

CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf", b"udta", b"mvex", b"moof",
              b"traf", b"meta", b"iprp", b"ipco"}


def boxes(buf: bytes, start: int = 0, end: int | None = None):
    """Yield (type, payload_start, box_end) for well-formed boxes in buf[start:end].
    Stops silently at the first malformed header; the caller can compare the last box_end."""
    for t, ps, be, _ in boxes_with_start(buf, start, end):
        yield t, ps, be


def boxes_with_start(buf: bytes, start: int = 0, end: int | None = None):
    """Like `boxes`, also yielding the offset of the box header."""
    end = len(buf) if end is None else end
    pos = start
    while pos + 8 <= end:
        size, = struct.unpack(">I", buf[pos:pos + 4])
        btype = buf[pos + 4:pos + 8]
        if not all(32 <= c <= 126 for c in btype):
            return
        hdr = 8
        if size == 1:
            if pos + 16 > end:
                return
            size, = struct.unpack(">Q", buf[pos + 8:pos + 16])
            hdr = 16
        elif size == 0:
            size = end - pos
        if size < hdr or pos + size > end:
            return
        yield btype, pos + hdr, pos + size, pos
        pos += size


def walk(buf: bytes, start: int = 0):
    """Return (list of (type, start, end)), offset where structure stops)."""
    out, last = [], start
    for t, ps, be in boxes(buf, start):
        out.append((t, ps, be))
        last = be
    return out, last


def is_valid(buf: bytes) -> bool:
    """Shallow check (policy v1): fully consumed by top-level boxes, ftyp first, moov or mdat present."""
    if len(buf) < 16:
        return False
    bx, last = walk(buf)
    types = [t for t, _, _ in bx]
    return bool(bx) and last == len(buf) and types[0] == b"ftyp" and (b"moov" in types or b"mdat" in types)


def _find(buf, start, end, path):
    """Find all boxes matching a path like [b'trak', b'mdia', b'hdlr'] under buf[start:end]."""
    res = []
    for t, ps, be in boxes(buf, start, end):
        if t == path[0]:
            if len(path) == 1:
                res.append((ps, be))
            else:
                res.extend(_find(buf, ps + (4 if t == b"meta" else 0), be, path[1:]))
    return res


def video_coverage(buf: bytes) -> tuple[bool, float]:
    """(has_video_track, fraction of mdat payload covered by declared samples)."""
    if not is_valid(buf):
        return False, 0.0
    top, _ = walk(buf)
    mdat = [(ps, be) for t, ps, be in top if t == b"mdat"]
    moov = [(ps, be) for t, ps, be in top if t == b"moov"]
    if not mdat or not moov:
        return False, 0.0
    has_video = False
    intervals = []
    for tps, tbe in _find(buf, moov[0][0], moov[0][1], [b"trak"]):
        hd = _find(buf, tps, tbe, [b"mdia", b"hdlr"])
        if hd and buf[hd[0][0] + 8:hd[0][0] + 12] == b"vide":
            has_video = True
        stbl = _find(buf, tps, tbe, [b"mdia", b"minf", b"stbl"])
        if not stbl:
            continue
        s0, s1 = stbl[0]
        try:
            sizes = _stsz(buf, _find(buf, s0, s1, [b"stsz"]))
            offs = _chunk_offsets(buf, _find(buf, s0, s1, [b"stco"]), _find(buf, s0, s1, [b"co64"]))
            spc = _stsc(buf, _find(buf, s0, s1, [b"stsc"]), len(offs))
        except (struct.error, IndexError, ValueError):
            return has_video, 0.0
        k = 0
        for ci, off in enumerate(offs):
            for _ in range(spc[ci]):
                if k >= len(sizes):
                    break
                intervals.append((off, off + sizes[k]))
                off += sizes[k]
                k += 1
    m0, m1 = mdat[0]
    covered = _union_len([(max(a, m0), min(b, m1)) for a, b in intervals if b > m0 and a < m1])
    return has_video, covered / max(1, m1 - m0)


def _stsz(buf, loc):
    if not loc:
        raise ValueError("no stsz")
    p = loc[0][0]
    ss, cnt = struct.unpack(">II", buf[p + 4:p + 12])
    if ss:
        return [ss] * cnt
    return list(struct.unpack(f">{cnt}I", buf[p + 12:p + 12 + 4 * cnt]))


def _chunk_offsets(buf, stco, co64):
    if stco:
        p = stco[0][0]
        n, = struct.unpack(">I", buf[p + 4:p + 8])
        return list(struct.unpack(f">{n}I", buf[p + 8:p + 8 + 4 * n]))
    if co64:
        p = co64[0][0]
        n, = struct.unpack(">I", buf[p + 4:p + 8])
        return list(struct.unpack(f">{n}Q", buf[p + 8:p + 8 + 8 * n]))
    raise ValueError("no chunk offsets")


def _stsc(buf, loc, nchunks):
    if not loc:
        raise ValueError("no stsc")
    p = loc[0][0]
    n, = struct.unpack(">I", buf[p + 4:p + 8])
    ent = [struct.unpack(">III", buf[p + 8 + 12 * i:p + 20 + 12 * i]) for i in range(n)]
    out = []
    for i, (first, spc, _) in enumerate(ent):
        last = ent[i + 1][0] - 1 if i + 1 < n else nchunks
        out.extend([spc] * max(0, last - first + 1))
    return (out + [0] * nchunks)[:nchunks]


def _union_len(iv):
    tot, cur_a, cur_b = 0, None, None
    for a, b in sorted(x for x in iv if x[1] > x[0]):
        if cur_b is None or a > cur_b:
            if cur_b is not None:
                tot += cur_b - cur_a
            cur_a, cur_b = a, b
        else:
            cur_b = max(cur_b, b)
    if cur_b is not None:
        tot += cur_b - cur_a
    return tot
