"""GIF parser P_GIF and validator V_GIF (manuscript Sections IV-C3 and IV-F).

Admissible post-Trailer padding grammar (policy v1 and v2):
    P_GIF = {0x00^+, SP^+, (CR LF)^+}  U  W_{1:4},
    W_{1:4} = all strings of length 1..4 over {HT, LF, CR, SP}.
A stream resolved up to a complete block but lacking the 0x3B Trailer is admissible (state A).

Policy v2 adds LZW-consistency resolution of truncated streams. When the file ends inside the
image data of a frame, the frame's LZW code stream is decoded. If it is consistent up to the end
of the file (no invalid code, no pixels beyond width x height, nothing but padding after the End
of Information code), the file is a truncated GIF with no post-terminal residual: state A, reason
GIF_TRUNCATED_LZW_CONSISTENT. Otherwise the state stays U, with no decision forced.
"""
from __future__ import annotations

import struct

from .policy import V1, Policy
from .types import Parse, ParseState, Verdict


class _EOF(Exception):
    pass


def _subblocks(data: bytes, pos: int, collect: list | None = None) -> int:
    n = len(data)
    while True:
        if pos >= n:
            raise _EOF("EOF_IN_SUBBLOCK_SIZE")
        size = data[pos]
        pos += 1
        if size == 0:
            return pos
        if pos + size > n:
            if collect is not None:
                collect.append(data[pos:n])
            raise _EOF("EOF_IN_SUBBLOCK_DATA")
        if collect is not None:
            collect.append(data[pos:pos + size])
        pos += size


def lzw_consistent(stream: bytes, min_code: int, max_pixels: int) -> tuple[bool, str]:
    """Decode a (possibly truncated) GIF LZW stream; True if no inconsistency is found."""
    if not 2 <= min_code <= 8:
        return False, "BAD_MIN_CODE_SIZE"
    clear, eoi = 1 << min_code, (1 << min_code) + 1
    size, nxt, prev_len, have_prev = min_code + 1, eoi + 1, 0, False
    lengths = {}                       # code -> decoded string length (enough for consistency)
    bitbuf = nbits = pos = pixels = 0
    n = len(stream)
    while True:
        while nbits < size and pos < n:
            bitbuf |= stream[pos] << nbits
            nbits += 8
            pos += 1
        if nbits < size:
            return True, "TRUNCATED_CONSISTENT"          # ran out of data mid-code: fine
        code = bitbuf & ((1 << size) - 1)
        bitbuf >>= size
        nbits -= size
        if code == clear:
            size, nxt, have_prev = min_code + 1, eoi + 1, False
            lengths.clear()
            continue
        if code == eoi:
            rest = n - pos
            return (rest <= 1), ("EOI_CONSISTENT" if rest <= 1 else "DATA_AFTER_EOI")
        if code < clear:
            cur = 1
        elif code in lengths:
            cur = lengths[code]
        elif code == nxt and have_prev:
            cur = prev_len + 1
        else:
            return False, "INVALID_CODE"
        pixels += cur
        if pixels > max_pixels:
            return False, "PIXEL_OVERFLOW"
        if have_prev and nxt < 4096:
            lengths[nxt] = prev_len + 1
            nxt += 1
            if nxt == (1 << size) and size < 12:
                size += 1
        prev_len, have_prev = cur, True


def parse(data: bytes, pol: Policy = V1) -> Parse:
    n = len(data)
    if n < 13 or data[:6] not in (b"GIF87a", b"GIF89a"):
        return Parse(ParseState.U, None, "GIF_BAD_HEADER")
    flags = data[10]
    pos = 13
    if flags & 0x80:
        pos += 3 * (1 << ((flags & 0x07) + 1))
    if pos > n:
        return Parse(ParseState.U, None, "MALFORMED_PRIMARY__EOF_IN_GCT")
    frames = 0
    try:
        while True:
            if pos == n:
                if frames > 0 and pol.gif_missing_trailer_ok:
                    return Parse(ParseState.A, None, "GIF_MISSING_TRAILER_AT_BLOCK_BOUNDARY")
                return Parse(ParseState.U, None, "MALFORMED_PRIMARY__NO_TRAILER")
            b = data[pos]
            if b == 0x3B:
                return Parse(ParseState.C, pos + 1, "GIF_TRAILER_RESOLVED", {"frames": frames})
            if b == 0x21:  # extension
                if pos + 2 > n:
                    raise _EOF("EOF_IN_EXTENSION")
                pos = _subblocks(data, pos + 2)
            elif b == 0x2C:  # image descriptor
                if pos + 10 > n:
                    raise _EOF("EOF_IN_IMAGE_DESCRIPTOR")
                w, h = struct.unpack("<HH", data[pos + 5:pos + 9])
                pf = data[pos + 9]
                pos += 10
                if pf & 0x80:
                    pos += 3 * (1 << ((pf & 0x07) + 1))
                if pos + 1 > n:
                    raise _EOF("EOF_IN_LCT")
                min_code = data[pos]
                chunks: list[bytes] = []
                try:
                    pos = _subblocks(data, pos + 1, chunks)
                except _EOF as e:
                    if pol.gif_truncation_lzw and e.args[0] in ("EOF_IN_SUBBLOCK_DATA", "EOF_IN_SUBBLOCK_SIZE"):
                        ok, why = lzw_consistent(b"".join(chunks), min_code, max(1, w * h))
                        if ok:
                            return Parse(ParseState.A, None, "GIF_TRUNCATED_LZW_CONSISTENT",
                                         {"lzw": why, "frames": frames + 1})
                        return Parse(ParseState.U, None, f"MALFORMED_PRIMARY__{e.args[0]}__LZW_{why}")
                    raise
                frames += 1
            else:
                return Parse(ParseState.U, None, "MALFORMED_PRIMARY__UNKNOWN_BLOCK")
    except _EOF as e:
        return Parse(ParseState.U, None, f"MALFORMED_PRIMARY__{e.args[0]}")


def validate(tail: bytes, context: dict, pol: Policy = V1) -> tuple[Verdict, str]:
    n = len(tail)
    if pol.gif_pad_null and tail == b"\x00" * n:
        return Verdict.L, "GIF_NULL_PADDING"
    if pol.gif_pad_space and tail == b" " * n:
        return Verdict.L, "GIF_SPACE_PADDING"
    if pol.gif_pad_crlf and n % 2 == 0 and tail == b"\r\n" * (n // 2):
        return Verdict.L, "GIF_CRLF_PADDING"
    if pol.gif_pad_ws4 and 1 <= n <= 4 and all(c in b"\t\n\r " for c in tail):
        return Verdict.L, "GIF_SHORT_ASCII_PADDING"
    return Verdict.S, "GIF_UNRECOGNIZED_TRAILER"
