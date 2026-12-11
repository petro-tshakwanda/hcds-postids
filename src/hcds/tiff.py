"""TIFF and TIFF-based raw formats (TIFF 6.0, BigTIFF, DNG, CR2, NEF, ARW, ORF, RW2, ...), policy v2.2.

TIFF has no terminal marker: a reader only uses the bytes that the image file directories (IFDs)
reference. The logical end E is therefore the end of the last referenced byte (reference coverage):
the header, every IFD (entry table and next-IFD pointer), every out-of-line tag value, and every
data range declared by offset/byte-count tag pairs (strips, tiles, JPEG thumbnail, free space).
Sub-IFDs (SubIFDs, Exif, GPS, Interoperability) are followed.

Parse states: an IFD or a declared range that does not fit in the file is a truncation (U).
Validator on the residual x[E:N]:
  * all 0x00 (any length)                       -> L   (capacity log2(L+1) bits)
  * a tag value of any parsed IFD points into the residual, or the file carries a MakerNote
    (whose private offsets are not modelled)    -> I   (declared but unmodelled reference)
  * otherwise                                   -> S
"""
from __future__ import annotations

import struct

from .policy import V2, Policy
from .types import Parse, ParseState, Verdict

MAGIC = {42: "TIFF", 43: "BigTIFF", 0x4F52: "ORF", 0x5352: "ORF", 0x55: "RW2"}
TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4, 16: 8, 17: 8, 18: 8}
SUB_IFD_TAGS = {330, 34665, 34853, 40965}               # SubIFDs, ExifIFD, GPSIFD, InteropIFD
PAIRS = [(273, 279), (324, 325), (513, 514), (288, 289)]  # strips, tiles, JPEG thumbnail, FreeOffsets
MAKERNOTE = 37500
MAX_IFDS = 4096


def identify(data: bytes) -> bool:
    if len(data) < 8 or data[:2] not in (b"II", b"MM"):
        return False
    le = data[:2] == b"II"
    magic = struct.unpack("<H" if le else ">H", data[2:4])[0]
    return magic in MAGIC


class _Truncated(Exception):
    pass


def _walk(data: bytes):
    le = data[:2] == b"II"
    E = "<" if le else ">"
    magic = struct.unpack(E + "H", data[2:4])[0]
    big = magic == 43
    n = len(data)
    if big:
        if n < 16:
            raise _Truncated
        first = struct.unpack(E + "Q", data[8:16])[0]
        ranges = [(0, 16)]
    else:
        first = struct.unpack(E + "I", data[4:8])[0]
        ranges = [(0, 8)]
    cnt_fmt, cnt_sz, ent_sz, off_fmt, off_sz, inline = ((E + "Q", 8, 20, E + "Q", 8, 8) if big
                                                        else (E + "H", 2, 12, E + "I", 4, 4))
    values, has_makernote, seen, todo = [], False, set(), [first]
    while todo:
        off = todo.pop()
        if off == 0 or off in seen:
            continue
        if len(seen) >= MAX_IFDS:
            raise _Truncated
        seen.add(off)
        if off + cnt_sz > n:
            raise _Truncated
        count = struct.unpack(cnt_fmt, data[off:off + cnt_sz])[0]
        tbl_end = off + cnt_sz + ent_sz * count + off_sz
        if tbl_end > n:
            raise _Truncated
        ranges.append((off, tbl_end))
        tags = {}
        for i in range(count):
            e = off + cnt_sz + ent_sz * i
            tag, typ = struct.unpack(E + "HH", data[e:e + 4])
            c = struct.unpack(cnt_fmt if big else E + "I", data[e + 4:e + 4 + (8 if big else 4)])[0]
            vfield = data[e + 4 + (8 if big else 4):e + ent_sz]
            size = TYPE_SIZE.get(typ, 1) * c
            if size > inline:
                vo = struct.unpack(off_fmt, vfield)[0]
                if vo + size > n:
                    raise _Truncated
                ranges.append((vo, vo + size))
                raw = data[vo:vo + size]
            else:
                raw = vfield[:size]
            vals = []
            if typ in (3, 8) and len(raw) >= 2 * c:
                vals = list(struct.unpack(E + f"{c}H", raw[:2 * c]))
            elif typ in (4, 9, 13) and len(raw) >= 4 * c:
                vals = list(struct.unpack(E + f"{c}I", raw[:4 * c]))
            elif typ in (16, 17, 18) and len(raw) >= 8 * c:
                vals = list(struct.unpack(E + f"{c}Q", raw[:8 * c]))
            tags[tag] = vals
            if typ in (4, 13, 16, 18):
                values.extend(vals)
            if tag in SUB_IFD_TAGS or typ in (13, 18):
                todo.extend(v for v in vals if v)
            if tag == MAKERNOTE:
                has_makernote = True
        for to, tc in PAIRS:
            if to in tags and tc in tags:
                for a, b in zip(tags[to], tags[tc]):
                    if a + b > n:
                        raise _Truncated
                    ranges.append((a, a + b))
        nxt = struct.unpack(off_fmt, data[tbl_end - off_sz:tbl_end])[0]
        if nxt:
            todo.append(nxt)
    return ranges, values, has_makernote


def parse(data: bytes, pol: Policy = V2) -> Parse:
    if not identify(data):
        return Parse(ParseState.U, None, "TIFF_BAD_HEADER")
    try:
        ranges, values, has_mn = _walk(data)
    except (_Truncated, struct.error):
        return Parse(ParseState.U, None, "TIFF_TRUNCATED_OR_MALFORMED_IFD")
    end = max(b for _, b in ranges)
    return Parse(ParseState.C, end, "TIFF_REFERENCES_RESOLVED",
                 {"values": values, "makernote": has_mn, "end": end})


def validate(tail: bytes, context: dict, pol: Policy = V2) -> tuple[Verdict, str]:
    if not tail.strip(b"\x00"):
        return Verdict.L, "TIFF_ZERO_PADDING"
    end, n = context["end"], context["end"] + len(tail)
    if any(end <= v < n for v in context["values"]):
        return Verdict.I, "TIFF_UNMODELLED_REFERENCE_INTO_RESIDUAL"
    if context["makernote"]:
        return Verdict.I, "TIFF_MAKERNOTE_UNMODELLED_OFFSETS"
    return Verdict.S, "TIFF_UNREFERENCED_TRAILER"
