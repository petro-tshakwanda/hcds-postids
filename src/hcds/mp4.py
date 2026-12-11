"""MP4 / QuickTime / 3GP branch (ISO/IEC 14496-12, 14496-14), policy v2.2.

Identification: an 'ftyp' box whose brands are not HEIF brands, or a QuickTime file whose first
box is 'moov', 'mdat', 'wide', 'free' or 'skip' and which contains a 'moov' box. The boundary is
the reference-coverage boundary of heif.parse_bmff_v22 with 'moov' (or fragments) required.
"""
from __future__ import annotations

from . import heif, isobmff
from .policy import V2, Policy
from .types import Parse, ParseState, Verdict

QT_FIRST = {b"moov", b"mdat", b"wide", b"free", b"skip"}


def identify(data: bytes) -> bool:
    if len(data) < 16:
        return False
    if data[4:8] == b"ftyp":
        return not heif.identify(data)
    if data[4:8] in QT_FIRST:
        types = [t for t, *_ in isobmff.boxes_with_start(data)]
        return b"moov" in types
    return False


def parse(data: bytes, pol: Policy = V2) -> Parse:
    if not identify(data):
        return Parse(ParseState.U, None, "MP4_BAD_HEADER")
    return heif.parse_bmff_v22(data, pol, "mp4", {b"moov", b"moof"})


def validate(tail: bytes, context: dict, pol: Policy = V2) -> tuple[Verdict, str]:
    return heif.validate_v22(tail, "MP4")
