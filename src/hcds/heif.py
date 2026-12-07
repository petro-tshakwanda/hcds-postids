"""HEIF / AVIF (ISO/IEC 23008-12, ISO-BMFF) branch, policy v2.

The top-level box sequence must start with 'ftyp' and contain 'meta'. The logical end E is the
start of the first byte range that is not a well-formed top-level box of an expected type, or
the start of a box that can carry unbounded hidden data without being part of the image:
  * a 'free'/'skip' padding box whose payload is not all zero, or a third padding box;
  * a second 'mdat' box.
Zero-filled padding boxes (at most two) are admissible, which keeps the capacity of the
admitted structure to at most 2*log2(L) bits for files of length L.
No post-terminal residual is admissible.
"""
from __future__ import annotations

from . import isobmff
from .policy import V2, Policy
from .types import Parse, ParseState, Verdict

HEIF_BRANDS = {b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"hevm", b"hevs", b"mif1", b"mif2",
               b"msf1", b"avif", b"avis", b"avio"}
TOP_LEVEL = {b"ftyp", b"meta", b"mdat", b"free", b"skip", b"moov", b"uuid", b"moof", b"mfra", b"styp",
             b"sidx", b"emsg", b"wide", b"pdin", b"idat", b"prft"}


def identify(data: bytes) -> bool:
    if len(data) < 16 or data[4:8] != b"ftyp":
        return False
    size = int.from_bytes(data[0:4], "big")
    brands = {data[8:12]} | {data[i:i + 4] for i in range(16, min(size, 64), 4)}
    return bool(brands & HEIF_BRANDS)


def parse(data: bytes, pol: Policy = V2) -> Parse:
    if not identify(data):
        return Parse(ParseState.U, None, "HEIF_BAD_FTYP")
    seen_meta = False
    pads = mdats = 0
    end = 0
    for t, ps, be, start in isobmff.boxes_with_start(data):
        if t not in TOP_LEVEL:
            return Parse(ParseState.C, start, "HEIF_UNEXPECTED_TOP_LEVEL_BOX", {"meta": seen_meta})
        if t in (b"free", b"skip"):
            pads += 1
            if pads > 2 or data[ps:be].strip(b"\x00"):
                return Parse(ParseState.C, start, "HEIF_NONZERO_OR_EXCESS_PADDING_BOX", {"meta": seen_meta})
        if t == b"mdat":
            mdats += 1
            if mdats > 1:
                return Parse(ParseState.C, start, "HEIF_EXTRA_MDAT", {"meta": seen_meta})
        seen_meta |= t == b"meta"
        end = be
    if not seen_meta:
        return Parse(ParseState.U, None, "HEIF_NO_META")
    return Parse(ParseState.C, end, "HEIF_BOXES_RESOLVED", {"meta": True})


def validate(tail: bytes, context: dict, pol: Policy = V2) -> tuple[Verdict, str]:
    return Verdict.S, "HEIF_POST_BOX_RESIDUAL"
