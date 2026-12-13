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
        intervals += _sample_ranges(offs, spc, sizes)
    m0, m1 = mdat[0]
    covered = _union_len([(max(a, m0), min(b, m1)) for a, b in intervals if b > m0 and a < m1])
    return has_video, covered / max(1, m1 - m0)


def _stsz(buf, loc):
    if not loc:
        raise ValueError("no stsz")
    p, be = loc[0]
    ss, cnt = struct.unpack(">II", buf[p + 4:p + 12])
    if ss:                                           # constant size: never expanded per sample
        return ConstSizes(ss, cnt)
    if p + 12 + 4 * cnt > be:
        raise ValueError("stsz: count exceeds box")
    return list(struct.unpack(f">{cnt}I", buf[p + 12:p + 12 + 4 * cnt]))


class ConstSizes:
    """Sample sizes of a 'stsz' box with a constant sample_size (count can be large)."""
    def __init__(self, size, count):
        self.size, self.count = size, count

    def __len__(self):
        return self.count


def _sample_ranges(offs, spc, sizes):
    """Byte ranges of the samples of one track: O(chunks) for constant sizes, O(samples) otherwise
    (the per-sample table is itself bounded by its box size)."""
    out, k = [], 0
    for ci, off in enumerate(offs):
        n = min(spc[ci], len(sizes) - k)
        if n <= 0:
            break
        if isinstance(sizes, ConstSizes):
            out.append((off, off + n * sizes.size))
        else:
            for s in sizes[k:k + n]:
                out.append((off, off + s))
                off += s
        k += n
    return out


def _chunk_offsets(buf, stco, co64):
    if stco:
        p, be = stco[0]
        n, = struct.unpack(">I", buf[p + 4:p + 8])
        if p + 8 + 4 * n > be:
            raise ValueError("stco: count exceeds box")
        return list(struct.unpack(f">{n}I", buf[p + 8:p + 8 + 4 * n]))
    if co64:
        p, be = co64[0]
        n, = struct.unpack(">I", buf[p + 4:p + 8])
        if p + 8 + 8 * n > be:
            raise ValueError("co64: count exceeds box")
        return list(struct.unpack(f">{n}Q", buf[p + 8:p + 8 + 8 * n]))
    raise ValueError("no chunk offsets")


def _stsc(buf, loc, nchunks):
    if not loc:
        raise ValueError("no stsc")
    p, be = loc[0]
    n, = struct.unpack(">I", buf[p + 4:p + 8])
    if p + 8 + 12 * n > be:
        raise ValueError("stsc: count exceeds box")
    ent = [struct.unpack(">III", buf[p + 8 + 12 * i:p + 20 + 12 * i]) for i in range(n)]
    out = []
    for i, (first, spc, _) in enumerate(ent):
        last = min(ent[i + 1][0] - 1 if i + 1 < n else nchunks, nchunks)   # never beyond the chunk count
        out.extend([spc] * max(0, last - max(first, 1) + 1))
        if len(out) >= nchunks:
            break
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


# ------------------------------------------------------------------ policy v2.2: reference coverage
# The bytes of an ISO-BMFF file that a reader actually uses are those referenced by
#   * item locations (iloc, construction_method 0: absolute file offsets),
#   * track sample tables (stco/co64 + stsc + stsz) of 'moov',
#   * movie fragments (moof/traf: tfhd base offsets + trun sample sizes).
# A media-data box ('mdat'/'idat' at top level) belongs to the file iff every byte of its payload
# that no reference covers is 0x00 (unreferenced zero bytes carry no information beyond their count).

def _uint(b: bytes) -> int:
    return int.from_bytes(b, "big") if b else 0


def iloc_ranges(buf: bytes, meta_ps: int, meta_be: int, top_spans=()) -> list:
    """Absolute byte ranges of iloc extents with construction_method 0 under a 'meta' box payload.
    An extent_length of 0 ('rest of the data') is clipped to the end of the top-level box that
    contains the extent start (never to the end of the file)."""
    out = []
    for ps, be in _find(buf, meta_ps + 4, meta_be, [b"iloc"]):
        ver = buf[ps]
        p = ps + 4
        a, b = buf[p], buf[p + 1]
        off_sz, len_sz, base_sz, idx_sz = a >> 4, a & 15, b >> 4, (b & 15) if ver in (1, 2) else 0
        p += 2
        if ver < 2:
            count = _uint(buf[p:p + 2]); p += 2
        else:
            count = _uint(buf[p:p + 4]); p += 4
        for _ in range(count):
            if p > be:
                raise ValueError("iloc overrun")
            p += 2 if ver < 2 else 4                        # item_ID
            method = 0
            if ver in (1, 2):
                method = _uint(buf[p:p + 2]) & 15; p += 2
            p += 2                                          # data_reference_index
            base = _uint(buf[p:p + base_sz]); p += base_sz
            n_ext = _uint(buf[p:p + 2]); p += 2
            for _ in range(n_ext):
                p += idx_sz
                eo = _uint(buf[p:p + off_sz]); p += off_sz
                el = _uint(buf[p:p + len_sz]); p += len_sz
                if p > be:
                    raise ValueError("iloc overrun")
                if method != 0:
                    continue
                a0 = base + eo
                if el == 0:
                    el = next((e1 - a0 for s1, e1 in top_spans if s1 <= a0 < e1), 0)
                out.append((a0, a0 + el))
    return out


def _track_ranges(buf: bytes, moov_ps: int, moov_be: int) -> list:
    out = []
    for tps, tbe in _find(buf, moov_ps, moov_be, [b"trak"]):
        stbl = _find(buf, tps, tbe, [b"mdia", b"minf", b"stbl"])
        if not stbl:
            continue
        s0, s1 = stbl[0]
        stsz, stz2 = _find(buf, s0, s1, [b"stsz"]), _find(buf, s0, s1, [b"stz2"])
        sizes = _stsz(buf, stsz) if stsz else _stz2_sizes(buf, stz2) if stz2 else []
        offs = _chunk_offsets(buf, _find(buf, s0, s1, [b"stco"]), _find(buf, s0, s1, [b"co64"]))
        spc = _stsc(buf, _find(buf, s0, s1, [b"stsc"]), len(offs))
        out += _sample_ranges(offs, spc, sizes)
    return out


def _stz2_sizes(buf, loc) -> list:
    """Compact sample sizes ('stz2', field size 4, 8 or 16 bits)."""
    p, be = loc[0]
    fs = buf[p + 7]
    cnt = _uint(buf[p + 8:p + 12])
    if fs not in (4, 8, 16) or p + 12 + (cnt * fs + 7) // 8 > be:
        raise ValueError("stz2: count exceeds box")
    raw = buf[p + 12:be]
    if fs == 16:
        return [_uint(raw[2 * i:2 * i + 2]) for i in range(cnt)]
    if fs == 8:
        return list(raw[:cnt])
    return [(raw[i // 2] >> (4 if i % 2 == 0 else 0)) & 15 for i in range(cnt)]


def trex_defaults(buf: bytes, moov_ps: int, moov_be: int) -> dict:
    """track_ID -> default_sample_size from 'moov/mvex/trex' (used when tfhd/trun give none)."""
    out = {}
    for ps, be in _find(buf, moov_ps, moov_be, [b"mvex", b"trex"]):
        tid = _uint(buf[ps + 4:ps + 8])
        out[tid] = _uint(buf[ps + 16:ps + 20])
    return out


def _fragment_ranges(buf: bytes, moof_start: int, moof_ps: int, moof_be: int, trex=None) -> list:
    out = []
    trex = trex or {}
    for tps, tbe in _find(buf, moof_ps, moof_be, [b"traf"]):
        tfhd = _find(buf, tps, tbe, [b"tfhd"])
        if not tfhd:
            continue
        hp = tfhd[0][0]
        flags = _uint(buf[hp + 1:hp + 4])
        tid = _uint(buf[hp + 4:hp + 8])
        q = hp + 8
        base = moof_start
        if flags & 0x01:
            base = _uint(buf[q:q + 8]); q += 8
        if flags & 0x02:
            q += 4
        if flags & 0x08:
            q += 4
        dsize = _uint(buf[q:q + 4]) if flags & 0x10 else trex.get(tid, 0)
        for rp, rbe in _find(buf, tps, tbe, [b"trun"]):
            rflags = _uint(buf[rp + 1:rp + 4])
            n = _uint(buf[rp + 4:rp + 8])
            q = rp + 8
            off = base
            if rflags & 0x01:
                off = base + int.from_bytes(buf[q:q + 4], "big", signed=True); q += 4
            if rflags & 0x04:
                q += 4
            per = 4 * bin(rflags & 0xF00).count("1")      # bytes per sample entry
            if (per and q + n * per > rbe) or (not per and (n > MAX_SAMPLES or n * dsize > len(buf))):
                raise ValueError("trun: sample count exceeds box or file")
            if not per:                                    # n contiguous samples of the default size
                if n * dsize:
                    out.append((off, off + n * dsize))
                continue
            for _ in range(n):
                if rflags & 0x100:
                    q += 4
                size = dsize
                if rflags & 0x200:
                    size = _uint(buf[q:q + 4]); q += 4
                if rflags & 0x400:
                    q += 4
                if rflags & 0x800:
                    q += 4
                out.append((off, off + size))
                off += size
    return out


def referenced_ranges(buf: bytes, top: list, errors: list | None = None, file_meta: bool = True) -> list:
    """All referenced byte ranges of the file; `top` = [(type, payload_start, box_end, box_start)].
    `file_meta`: use the item locations of a file-level 'meta' box (HEIF); MP4 readers do not.
    Reference structures that cannot be parsed (or a 'meta' box without 'iloc') are appended to
    `errors`: the coverage of media data is then unresolved rather than negative."""
    errors = errors if errors is not None else []
    spans = [(st, be) for _, _, be, st in top]
    out, trex = [], {}
    for t, ps, be, st in top:
        if t == b"moov":
            try:
                trex.update(trex_defaults(buf, ps, be))
            except (struct.error, IndexError, ValueError):
                pass
    used = set()
    for t, ps, be, st in top:
        if t in (b"meta", b"moov"):
            if t in used:            # only the first file-level 'meta' / 'moov' is read by a reader
                continue
            used.add(t)
        try:
            if t == b"meta" and file_meta:
                if not _find(buf, ps + 4, be, [b"iloc"]):
                    errors.append("meta without iloc")
                out += iloc_ranges(buf, ps, be, spans)
            elif t == b"moov":
                out += _track_ranges(buf, ps, be)
                for mps, mbe in _find(buf, ps, be, [b"meta"]):
                    out += iloc_ranges(buf, mps, mbe, spans)
            elif t == b"moof":
                out += _fragment_ranges(buf, st, ps, be, trex)
        except (struct.error, IndexError, ValueError) as exc:
            errors.append(f"{t.decode(errors='replace')}: {exc}")
            continue
    return merge_ranges(out)


def merge_ranges(ranges: list) -> list:
    """Sorted union of non-empty [a, b) ranges (one pass after sorting: O(R log R))."""
    out = []
    for a, b in sorted(r for r in ranges if r[1] > r[0]):
        if out and a <= out[-1][1]:
            if b > out[-1][1]:
                out[-1][1] = b
        else:
            out.append([a, b])
    return [tuple(r) for r in out]


def unreferenced_nonzero(buf: bytes, start: int, end: int, ranges: list) -> int:
    """Number of non-zero bytes of buf[start:end] that no range covers. `ranges` must be the output
    of merge_ranges (sorted, disjoint); only the ranges that overlap [start, end) are visited."""
    import bisect
    i = max(0, bisect.bisect_right(ranges, (start, float("inf"))) - 1)
    pos, bad = start, 0
    while i < len(ranges) and ranges[i][0] < end:
        a, b = max(ranges[i][0], start), min(ranges[i][1], end)
        if b > start:
            if a > pos:
                seg = buf[pos:a]
                bad += len(seg) - seg.count(0)
            pos = max(pos, b)
        i += 1
    if end > pos:
        seg = buf[pos:end]
        bad += len(seg) - seg.count(0)
    return bad


MAX_SAMPLES = 1 << 24        # samples of one 'trun' without per-sample fields (all of default size)

TOP_LEVEL_4CC = {b"ftyp", b"etyp", b"styp", b"meta", b"moov", b"moof", b"mfra", b"mdat", b"idat", b"free",
                 b"skip", b"wide", b"uuid", b"sidx", b"ssix", b"emsg", b"prft", b"pdin", b"sefd"}


def truncated_box_at(buf: bytes, pos: int, known_types: bool = False) -> bool:
    """True if a syntactically valid box header starts at pos but declares more bytes than remain
    (with known_types: and its type is a registered top-level 4CC)."""
    n = len(buf)
    if pos + 8 > n:
        return False
    size, = struct.unpack(">I", buf[pos:pos + 4])
    btype = buf[pos + 4:pos + 8]
    if not all(32 <= c <= 126 for c in btype) or (known_types and btype not in TOP_LEVEL_4CC):
        return False
    if size == 1 and pos + 16 <= n:
        size, = struct.unpack(">Q", buf[pos + 8:pos + 16])
    return size > n - pos and size >= 8
