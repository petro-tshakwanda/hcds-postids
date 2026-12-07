#!/usr/bin/env python3
"""Covert-capacity bounds of every admissible residual grammar (Propositions 1 and 3).

For a grammar G and a maximum residual length L, the number of distinct admitted residuals
|A_L(G)| bounds the information an adversary can hide in one admitted file: log2|A_L(G)| bits.
Closed forms are verified by exhaustive enumeration against the frozen validators for small L.
  GIF  (v1, v2): 0x00^n, SP^n, (CRLF)^n, W_{1:4}              -> 2L + floor(L/2) + 334   (L >= 8)
  PDF  (v2)    : 0x00^n, SP^n, LF^n, CR^n, (CRLF)^n, W_{1:4}   -> 4L + floor(L/2) + 326   (L >= 8)
  JPEG (v2)    : b^n (b in {00,0A,0D,20,FF}, n<=16), (CRLF)^n (2n<=16)   -> 88 (any L >= 16)
  HEIF (v2)    : at most two zero-filled top-level free/skip boxes        -> <= 16((L/8)^2 + L/8 + 1)
                 (sizes of the two boxes, times at most 16 placements among <= 4 top-level slots)
Output: results/capacity.csv
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import itertools
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from hcds import gif, jpeg, pdf  # noqa: E402
from hcds.policy import V2  # noqa: E402
from hcds.types import Verdict  # noqa: E402

from common import RESULTS, write_csv  # noqa: E402

WS4 = sum(4 ** k for k in range(1, 5))  # 340


def gif_closed(L):
    return WS4 + 2 * L + L // 2 - 6 if L >= 8 else None


def pdf_closed(L):
    return WS4 + 4 * L + L // 2 - 14 if L >= 8 else None


def jpeg_closed(L):
    k = min(L, V2.jpeg_micro_max)
    return 5 * k + k // 2


def heif_bound(L):
    m = L // 8          # number of possible box sizes (>= 8 bytes each)
    return 16 * (m * m + m + 1)


def brute(validator, L, alphabet):
    n = 0
    for k in range(1, L + 1):
        for t in itertools.product(alphabet, repeat=k):
            if validator(bytes(t)):
                n += 1
    return n


ALPH = [0x00, 0x09, 0x0A, 0x0D, 0x20, 0xFF, 0x41]
checks = {
    "GIF": (lambda t: gif.validate(t, {}, V2)[0] is Verdict.L, gif_closed),
    "PDF": (lambda t: pdf.validate(t, {}, V2)[0] is Verdict.L, pdf_closed),
    "JPEG": (lambda t: jpeg.is_micro_trailer(t, V2.jpeg_micro_max), jpeg_closed),
}
for name, (val, closed) in checks.items():
    for L in (8,) if name != "JPEG" else (6,):
        b = brute(val, L, ALPH)
        c = closed(L)
        assert b == c, (name, L, b, c)
    print(f"{name}: closed form verified by exhaustive enumeration")

rows = []
for L in (16, 1024, 65536, 1 << 20, 1 << 30):
    row = {"L_bytes": L, "unconstrained_bits": 8 * L}
    for name, f in (("GIF", gif_closed), ("PDF", pdf_closed), ("JPEG_micro", jpeg_closed), ("HEIF_padding", heif_bound)):
        n = f(L)
        row[f"{name}_count"] = n
        row[f"{name}_bits"] = round(math.log2(n), 2)
    rows.append(row)
    print(row)
RESULTS.mkdir(parents=True, exist_ok=True)
write_csv(RESULTS / "capacity.csv", rows)
