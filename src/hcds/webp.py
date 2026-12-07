"""WebP (RIFF) branch, policy v2.

Logical end E = 8 + RIFF size (+1 pad byte if the size is odd). The chunk walk from offset 12
must end exactly at E, and the first chunk must be VP8, VP8L or VP8X; otherwise the state is U.
No post-RIFF structure is admissible (as for PNG after IEND).
"""
from __future__ import annotations

import struct

from .policy import V2, Policy
from .types import Parse, ParseState, Verdict

FIRST = {b"VP8 ", b"VP8L", b"VP8X"}


def identify(data: bytes) -> bool:
    return data[:4] == b"RIFF" and data[8:12] == b"WEBP"


def parse(data: bytes, pol: Policy = V2) -> Parse:
    n = len(data)
    if n < 20 or not identify(data):
        return Parse(ParseState.U, None, "WEBP_BAD_HEADER")
    size, = struct.unpack("<I", data[4:8])
    end = 8 + size + (size & 1)
    if end > n:
        return Parse(ParseState.U, None, "WEBP_TRUNCATED")
    pos, first = 12, None
    while pos < end:
        if pos + 8 > end:
            return Parse(ParseState.U, None, "WEBP_EOF_IN_CHUNK_HEADER")
        fourcc = data[pos:pos + 4]
        csize, = struct.unpack("<I", data[pos + 4:pos + 8])
        first = first or fourcc
        pos += 8 + csize + (csize & 1)
        if pos > end:
            return Parse(ParseState.U, None, "WEBP_CHUNK_OVERRUN")
    if first not in FIRST:
        return Parse(ParseState.U, None, "WEBP_BAD_FIRST_CHUNK")
    return Parse(ParseState.C, end, "WEBP_RIFF_RESOLVED")


def validate(tail: bytes, context: dict, pol: Policy = V2) -> tuple[Verdict, str]:
    return Verdict.S, "WEBP_POST_RIFF_RESIDUAL"
