"""JPEG parser P_JPEG and validator V_JPEG (manuscript Section IV-D2).

The canonical boundary is the EOI marker that terminates the primary image.
Admissible post-EOI structures recognised by the frozen policy:
  * Google Motion Photo (XMP-declared trailing ISO-BMFF video), predicate G_MP;
  * Samsung SEF Motion Photo (SEFH/SEFT trailer with a unique
    MotionPhoto_Data entry holding an ISO-BMFF payload), predicate S_SEF.
Partial evidence (G^P_MP, S^P_SEF) yields an abstention; anything else is
suspicious.
"""
from __future__ import annotations

import re
import struct

from . import isobmff
from .policy import V1, Policy
from .types import Parse, ParseState, Verdict

MICRO_BYTES = (0x00, 0x0A, 0x0D, 0x20, 0xFF)
MPF_SIG = b"MPF\x00"
DEEP_COVERAGE = 0.99   # v2: minimum fraction of mdat payload covered by declared samples

STANDALONE = {0x01} | set(range(0xD0, 0xD8))  # TEM, RST0..RST7
XMP_SIG = b"http://ns.adobe.com/xap/1.0/\x00"


def parse(data: bytes, pol: Policy = V1) -> Parse:
    n = len(data)
    if n < 4 or data[0:2] != b"\xff\xd8":
        return Parse(ParseState.U, None, "JPEG_NO_SOI")
    pos = 2
    xmp = []
    resync = 0
    mpf = None
    while True:
        # skip fill bytes 0xFF
        if pos >= n:
            return Parse(ParseState.U, None, "JPEG_EOF_BEFORE_EOI")
        if data[pos] != 0xFF:
            return Parse(ParseState.U, None, "JPEG_EXPECTED_MARKER")
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            return Parse(ParseState.U, None, "JPEG_EOF_IN_MARKER")
        marker = data[pos]
        pos += 1
        if marker == 0xD9:  # EOI
            return Parse(ParseState.C, pos, "JPEG_EOI_RESOLVED", {"xmp": b"".join(xmp), "resync": resync, "mpf": mpf, "eoi": pos})
        if marker in STANDALONE:
            continue
        if marker == 0xD8 or marker == 0x00:
            return Parse(ParseState.U, None, "JPEG_UNEXPECTED_MARKER")
        if pos + 2 > n:
            return Parse(ParseState.U, None, "JPEG_EOF_IN_SEGMENT_LENGTH")
        seglen, = struct.unpack(">H", data[pos:pos + 2])
        if seglen < 2 or pos + seglen > n:
            return Parse(ParseState.U, None, "JPEG_BAD_SEGMENT_LENGTH")
        payload = data[pos + 2:pos + seglen]
        if marker == 0xE1 and payload.startswith(XMP_SIG):
            xmp.append(payload[len(XMP_SIG):])
        if marker == 0xE2 and payload.startswith(MPF_SIG) and mpf is None:
            mpf = (pos + 2 + 4, payload[4:])     # (file offset of the MP header, MP header bytes)
        pos += seglen
        if marker == 0xDA:  # SOS: skip entropy-coded data
            while True:
                j = data.find(b"\xff", pos)
                if j < 0 or j + 1 >= n:
                    return Parse(ParseState.U, None, "JPEG_EOF_IN_SCAN")
                nxt = data[j + 1]
                if nxt == 0x00 or nxt in range(0xD0, 0xD8) or nxt == 0xFF:
                    pos = j + 1 if nxt == 0xFF else j + 2
                    continue
                if pol.jpeg_scan_resync and nxt < 0xC0 and nxt != 0x01:
                    resync += 1                 # corrupt entropy data: not a marker, keep scanning
                    pos = j + 2
                    continue
                pos = j
                break


# ---------------------------------------------------------------- Google MP
_RE_FLAG = re.compile(rb'(?:GCamera:)?(?:MotionPhoto|MicroVideo)\s*=\s*"1"|<(?:GCamera:)?(?:MotionPhoto|MicroVideo)>1<')
_RE_MVOFF = re.compile(rb'MicroVideoOffset\s*=\s*"(\d+)"|<(?:GCamera:)?MicroVideoOffset>(\d+)<')
_RE_ITEM = re.compile(rb'<Container:Item\b([^>]*)/?>', re.S)
_RE_ATTR = re.compile(rb'Item:(\w+)\s*=\s*"([^"]*)"')


def _video_ok(mp4: bytes, pol: Policy) -> bool:
    if not isobmff.is_valid(mp4):
        return False
    if not pol.jpeg_motion_deep_bmff:
        return True
    has_video, cov = isobmff.video_coverage(mp4)
    return has_video and cov >= DEEP_COVERAGE


def _google(tail: bytes, xmp: bytes, pol: Policy = V1) -> tuple[bool, bool]:
    """Return (complete G_MP, partial G^P_MP)."""
    if not xmp or not _RE_FLAG.search(xmp):
        return False, False
    candidates = []
    m = _RE_MVOFF.search(xmp)
    if m:
        candidates.append((int(m.group(1) or m.group(2)), 0))
    for item in _RE_ITEM.finditer(xmp):
        attrs = {k.decode(): v.decode() for k, v in _RE_ATTR.findall(item.group(1))}
        if attrs.get("Semantic") == "MotionPhoto" and attrs.get("Length", "").isdigit():
            candidates.append((int(attrs["Length"]), None))
        if attrs.get("Semantic") == "Primary" and attrs.get("Padding", "").isdigit():
            candidates = [(L, int(attrs["Padding"])) if p is None else (L, p) for L, p in candidates]
    for length, pad in candidates:
        pad = pad or 0
        if length > 0 and len(tail) == length + pad and _video_ok(tail[pad:], pol):
            return True, False
    return False, True  # declared but inconsistent


# ---------------------------------------------------------------- Samsung SEF
def _samsung(tail: bytes, pol: Policy = V1) -> tuple[bool, bool]:
    """Return (complete S_SEF, partial S^P_SEF).

    Trailer layout: [data blocks][SEFH dir][dirlen u32le]["SEFT"].
    Directory: "SEFH", version u32, count u32, count x (u16 0, u16 type,
    u32 back-offset from SEFH, u32 length). Data block: u16 0, u16 type,
    u32 name length, name, payload.
    """
    n = len(tail)
    if n < 16 or tail[-4:] != b"SEFT":
        return False, False
    dirlen, = struct.unpack("<I", tail[-8:-4])
    d0 = n - 8 - dirlen
    if d0 < 0 or tail[d0:d0 + 4] != b"SEFH" or dirlen < 12:
        return False, True
    count, = struct.unpack("<I", tail[d0 + 8:d0 + 12])
    if 12 + 12 * count > dirlen:
        return False, True
    mp_entries = []
    min_start = d0
    for i in range(count):
        e = d0 + 12 + 12 * i
        _, etype, back, length = struct.unpack("<HHII", tail[e:e + 12])
        start = d0 - back
        if start < 0 or start + length > d0:
            return False, True
        min_start = min(min_start, start)
        block = tail[start:start + length]
        if len(block) < 8:
            return False, True
        namelen, = struct.unpack("<I", block[4:8])
        name = block[8:8 + namelen]
        if name == b"MotionPhoto_Data":
            mp_entries.append(block[8 + namelen:])
    if len(mp_entries) != 1:
        return False, True
    if min_start != 0:            # blocks must start exactly at EOI (full coverage)
        return False, True
    if not _video_ok(mp_entries[0], pol):
        return False, True
    return True, False


def mpf_covers(tail: bytes, eoi: int, mpf) -> bool:
    """CIPA DC-007: the MP Entry list declares (offset, size) of every additional image relative to
    the MP header. True iff the declared images exactly tile the residual and each one is a
    JPEG stream (SOI ... EOI)."""
    if not mpf:
        return False
    base, hdr = mpf
    try:
        le = hdr[:2] == b"II"
        if hdr[:2] not in (b"II", b"MM"):
            return False
        u16 = (lambda b: struct.unpack("<H" if le else ">H", b)[0])
        u32 = (lambda b: struct.unpack("<I" if le else ">I", b)[0])
        ifd = u32(hdr[4:8])
        n = u16(hdr[ifd:ifd + 2])
        entries = None
        for i in range(n):
            e = hdr[ifd + 2 + 12 * i: ifd + 14 + 12 * i]
            if u16(e[0:2]) == 0xB002:
                cnt, off = u32(e[4:8]), u32(e[8:12])
                entries = hdr[off:off + cnt]
        if not entries or len(entries) % 16:
            return False
        spans = []
        for i in range(1, len(entries) // 16):            # entry 0 is the primary image
            e = entries[16 * i:16 * i + 16]
            size, off = u32(e[4:8]), u32(e[8:12])
            start = base + off - eoi                          # position inside the residual
            spans.append((start, start + size))
        spans.sort()
        pos = 0
        for a_, b_ in spans:
            if a_ != pos or b_ > len(tail) or tail[a_:a_ + 2] != b"\xff\xd8" or tail[b_ - 2:b_] != b"\xff\xd9":
                return False
            pos = b_
        return pos == len(tail) and bool(spans)
    except (struct.error, IndexError):
        return False


def is_micro_trailer(tail: bytes, max_len: int, extra: tuple = ()) -> bool:
    """v2 micro-trailer grammar M_k = {b^n : b in MICRO_BYTES, 1<=n<=k} U {(CR LF)^n : 2n<=k}."""
    n = len(tail)
    if n == 0 or n > max_len:
        return False
    if (tail[0] in MICRO_BYTES or tail[0] in extra) and tail.count(tail[0]) == n:
        return True
    return n % 2 == 0 and tail == b"\r\n" * (n // 2)


def validate(tail: bytes, context: dict, pol: Policy = V1) -> tuple[Verdict, str]:
    g_full = g_part = s_full = s_part = False
    if pol.jpeg_motion_google:
        g_full, g_part = _google(tail, context.get("xmp", b""), pol)
    if pol.jpeg_motion_samsung:
        s_full, s_part = _samsung(tail, pol)
    if g_full or s_full:
        return Verdict.L, "JPEG_MOTION_PHOTO_GOOGLE" if g_full else "JPEG_MOTION_PHOTO_SAMSUNG"
    if g_part or s_part:
        return Verdict.I, "JPEG_MOTION_PHOTO_PARTIAL"
    if pol.jpeg_micro_trailer and is_micro_trailer(tail, pol.jpeg_micro_max, (0xD9,) if pol.jpeg_micro_d9 else ()):
        return Verdict.L, "JPEG_MICRO_TRAILER"
    if pol.jpeg_zero_pad and tail == b"\x00" * len(tail):
        return Verdict.L, "JPEG_ZERO_PADDING"
    if pol.jpeg_mpf and mpf_covers(tail, context.get("eoi", 0), context.get("mpf")):
        return Verdict.L, "JPEG_MPF_DECLARED_IMAGES"
    if context.get("resync"):
        # the boundary was found after resynchronizing over corrupt entropy data: the evidence
        # cannot separate a corrupted stream from an append, so abstain rather than decide
        return Verdict.I, "JPEG_TRAILER_AFTER_CORRUPT_SCAN"
    return Verdict.S, "JPEG_UNRECOGNIZED_TRAILER"
