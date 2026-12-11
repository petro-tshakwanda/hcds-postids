"""Algorithm 1 of the manuscript: HCD-S structural adjudication.

D_H(x) in {Clean, Legitimate, Suspicious, Indeterminate}; technical errors are a separate
execution state (status="ERROR") and are never mapped to Indeterminate.
The policy (hcds.policy.V1 / V2 / ablations) selects which rules are active.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Optional

from . import gif, heif, jpeg, mp4, pdf, png, tiff, webp
from .policy import V2, Policy
from .types import ParseState, Verdict


class Decision(str, Enum):
    CLEAN = "CLEAN"
    LEGITIMATE = "LEGITIMATE"
    SUSPICIOUS = "SUSPICIOUS"
    INDETERMINATE = "INDETERMINATE"


PROJECTION = {  # H_S(x), manuscript Eq. (2)
    Decision.SUSPICIOUS: 1,
    Decision.CLEAN: 0,
    Decision.LEGITIMATE: 0,
    Decision.INDETERMINATE: None,  # abstention
}

_MODULES = {"PNG": png, "JPEG": jpeg, "GIF": gif, "WEBP": webp, "HEIF": heif, "PDF": pdf, "TIFF": tiff, "MP4": mp4}


@dataclass
class Result:
    path: str
    sha256: str
    status: str                     # "OK" or "ERROR"
    fmt: Optional[str]
    parse_state: Optional[str]
    decision: Optional[str]
    h_s: Optional[int]              # 1, 0, or None (abstention / error)
    reason: str
    size: int
    end: Optional[int]
    residual: Optional[int]
    elapsed_ms: float
    policy: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def infer_format(data: bytes, pol: Policy = V2) -> Optional[str]:
    """f-hat(x): magic-number identification; None means 'empty set'."""
    if data.startswith(png.SIGNATURE):
        return "PNG"
    if data[:3] == b"\xff\xd8\xff":
        return "JPEG"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "GIF"
    if pol.webp and webp.identify(data):
        return "WEBP"
    if pol.heif and heif.identify(data):
        return "HEIF"
    if pol.pdf and pdf.identify(data):
        return "PDF"
    if pol.tiff and tiff.identify(data):
        return "TIFF"
    if pol.mp4 and mp4.identify(data):
        return "MP4"
    return None


def _decide(data: bytes, pol: Policy):
    fmt = infer_format(data, pol)
    if fmt is None:
        return fmt, None, Decision.INDETERMINATE, "FORMAT_UNIDENTIFIED", None, None
    mod = _MODULES[fmt]
    p = mod.parse(data, pol)
    if p.state is ParseState.U:
        return fmt, p.state, Decision.INDETERMINATE, p.reason, None, None
    if p.state is ParseState.A:
        return fmt, p.state, Decision.LEGITIMATE, p.reason, None, None
    tail = data[p.end:]
    if not tail:
        return fmt, p.state, Decision.CLEAN, p.reason, p.end, 0
    v, reason = mod.validate(tail, p.context, pol)
    if p.reason.startswith(("HEIF_", "MP4_")) and not p.reason.endswith("_BOXES_RESOLVED"):
        reason = p.reason            # the parser already located the anomalous structure
    d = {Verdict.L: Decision.LEGITIMATE, Verdict.I: Decision.INDETERMINATE, Verdict.S: Decision.SUSPICIOUS}[v]
    return fmt, p.state, d, reason, p.end, len(tail)


def adjudicate_bytes(data: bytes, path: str = "<bytes>", pol: Policy = V2) -> Result:
    t0 = time.perf_counter()
    sha = hashlib.sha256(data).hexdigest()
    try:
        fmt, q, d, reason, end, delta = _decide(data, pol)
        if d is Decision.INDETERMINATE and pol.force_unresolved:   # ablation only
            d, reason = Decision(pol.force_unresolved), f"FORCED:{reason}"
        status, hs, dec = "OK", PROJECTION[d], d.value
        qv = q.value if q is not None else None
    except Exception as exc:  # technical error: separate execution state
        fmt = qv = dec = hs = end = delta = None
        reason, status = f"TECHNICAL_ERROR:{type(exc).__name__}", "ERROR"
    return Result(path, sha, status, fmt, qv, dec, hs, reason, len(data), end, delta,
                  (time.perf_counter() - t0) * 1e3, pol.policy_id)


def adjudicate(path: str | Path, pol: Policy = V2) -> Result:
    p = Path(path)
    try:
        data = p.read_bytes()
    except OSError as exc:
        return Result(str(p), "", "ERROR", None, None, None, None,
                      f"TECHNICAL_ERROR:{type(exc).__name__}", 0, None, None, 0.0, pol.policy_id)
    return adjudicate_bytes(data, str(p), pol)
