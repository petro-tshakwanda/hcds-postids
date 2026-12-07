"""PDF branch, policy v2.

Logical end E: the last '%%EOF' marker (plus one end-of-line) whose preceding 'startxref'
offset points to a cross-reference section ('xref' table or an indirect object, i.e. an xref
stream) located AFTER the previous '%%EOF' marker, i.e. inside the same revision. Genuine
incremental updates and linearized files satisfy this; a forged 'startxref <old offset> %%EOF'
appended after the real end does not move the boundary. Linearized files are the one case in
which the final 'startxref' points back to the first-page xref; there the boundary is accepted
only if it coincides with the file length /L declared in the linearization dictionary, which an
appended payload necessarily contradicts. If no marker validates, the state is U.

Admissible residual grammar (bounded capacity, as for GIF):
    P_PDF = {0x00^+, SP^+, LF^+, CR^+, (CR LF)^+}  U  W_{1:4}
"""
from __future__ import annotations

import re

from .policy import V2, Policy
from .types import Parse, ParseState, Verdict

_SX = re.compile(rb"startxref\s+(\d+)\s*$")
_OBJ = re.compile(rb"\d+\s+\d+\s+obj\b")
_LIN = re.compile(rb"/Linearized\s+[\d.]+[^>]*?/L\s+(\d+)", re.S)
EOL = (b"\r\n", b"\n", b"\r")


def identify(data: bytes) -> bool:
    return b"%PDF-" in data[:1024]


def _xref_ok(data: bytes, off: int) -> bool:
    if off <= 0 or off >= len(data):
        return False
    head = data[off:off + 64].lstrip(b"\x00\t\n\r\x0c ")
    return head.startswith(b"xref") or bool(_OBJ.match(head))


def parse(data: bytes, pol: Policy = V2) -> Parse:
    if not identify(data):
        return Parse(ParseState.U, None, "PDF_NO_HEADER")
    lin = _LIN.search(data[:2048])
    lin_len = int(lin.group(1)) if lin else None
    pos = len(data)
    while True:
        k = data.rfind(b"%%EOF", 0, pos)
        if k < 0:
            return Parse(ParseState.U, None, "PDF_NO_VALID_EOF")
        m = _SX.search(data[max(0, k - 256):k])
        prev = data.rfind(b"%%EOF", 0, k)
        end = k + 5
        for e in EOL:
            if data.startswith(e, end):
                end += len(e)
                break
        if m and _xref_ok(data, int(m.group(1))):
            if int(m.group(1)) > prev:
                return Parse(ParseState.C, end, "PDF_EOF_RESOLVED")
            if lin_len is not None and lin_len in (k + 5, end):
                return Parse(ParseState.C, end, "PDF_EOF_RESOLVED_LINEARIZED")
        pos = k


def validate(tail: bytes, context: dict, pol: Policy = V2) -> tuple[Verdict, str]:
    n = len(tail)
    if n and tail[0] in b"\x00 \n\r" and tail.count(tail[0]) == n:
        return Verdict.L, "PDF_PADDING_RUN"
    if n % 2 == 0 and tail == b"\r\n" * (n // 2):
        return Verdict.L, "PDF_CRLF_PADDING"
    if 1 <= n <= 4 and all(c in b"\t\n\r " for c in tail):
        return Verdict.L, "PDF_SHORT_WHITESPACE"
    return Verdict.S, "PDF_POST_EOF_RESIDUAL"
