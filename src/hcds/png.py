"""PNG parser P_PNG and validator V_PNG (manuscript Section IV-D1)."""
from __future__ import annotations

import struct
import zlib

from .policy import V1, Policy
from .types import Parse, ParseState, Verdict

SIGNATURE = b"\x89PNG\r\n\x1a\n"


def parse(data: bytes, pol: Policy = V1) -> Parse:
    """Resolve the IEND boundary.

    Checks signature, chunk framing, CRC of every chunk, IHDR first and IEND
    termination. Any failure yields state U (never a suspicious verdict).
    """
    if not data.startswith(SIGNATURE):
        return Parse(ParseState.U, None, "PNG_BAD_SIGNATURE")
    pos = len(SIGNATURE)
    n = len(data)
    first = True
    chunks = 0
    while True:
        if pos + 8 > n:
            return Parse(ParseState.U, None, "PNG_EOF_IN_CHUNK_HEADER")
        length, = struct.unpack(">I", data[pos:pos + 4])
        ctype = data[pos + 4:pos + 8]
        if length > 0x7FFFFFFF:
            return Parse(ParseState.U, None, "PNG_BAD_CHUNK_LENGTH")
        if not all(65 <= c <= 90 or 97 <= c <= 122 for c in ctype):
            return Parse(ParseState.U, None, "PNG_BAD_CHUNK_TYPE")
        end_data = pos + 8 + length
        if end_data + 4 > n:
            return Parse(ParseState.U, None, "PNG_EOF_IN_CHUNK")
        crc, = struct.unpack(">I", data[end_data:end_data + 4])
        if pol.png_crc_check and zlib.crc32(data[pos + 4:end_data]) & 0xFFFFFFFF != crc:
            return Parse(ParseState.U, None, "PNG_CRC_MISMATCH")
        if first and ctype != b"IHDR":
            return Parse(ParseState.U, None, "PNG_IHDR_NOT_FIRST")
        first = False
        chunks += 1
        pos = end_data + 4
        if ctype == b"IEND":
            return Parse(ParseState.C, pos, "PNG_IEND_RESOLVED", {"chunks": chunks})


def validate(tail: bytes, context: dict, pol: Policy = V1) -> tuple[Verdict, str]:
    """Rule: any residual after a valid IEND is suspicious under the policy."""
    return Verdict.S, "PNG_POST_IEND_RESIDUAL"
