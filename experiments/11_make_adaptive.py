#!/usr/bin/env python3
"""Adaptive-adversary cohort (experiment E6, manuscript Section VII-F).

The adversary knows the policy (Kerckhoffs) and shapes the hidden data to be admitted or to
induce abstention. For each carrier of cohort <C> and each applicable attack class below, one
attack object is produced. Every object hides a 32-byte secret m (random, deterministic per
carrier) as faithfully as the class allows; `bits` records how many bits of m the object
actually carries, so that admitted objects can be compared with the capacity bounds.

  A2_GIF_PAD       m encoded in the length/family of admissible GIF padding (bounded channel)
  A2_JPEG_MICRO    m encoded in a JPEG micro-trailer (admitted by v2 only, bounded channel)
  A2_PDF_PAD       m encoded in admissible PDF padding (bounded channel)
  A3_MP_SHALLOW    m placed in the mdat of a Samsung SEF Motion Photo with no sample table
  A3_MP_DEEP       m placed as samples of a declared video track (structurally complete forgery)
  A4_PDF_FAKEEOF   m appended, followed by 'startxref <genuine xref offset> %%EOF'
  A4_PDF_UPDATE    m inside an object of a structurally valid incremental update (in-band)
  A5_HEIF_FREE     m inside a top-level 'free' box
  A7_INBAND        m in a PNG private chunk / JPEG COM segment / GIF comment extension (in-band)
  A8_ABSTAIN       m appended after forged partial Motion Photo evidence (abstention induction)
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import math
import struct
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
import fixtures as fx  # noqa: E402

from common import EXT, ROOT, read_csv, rng_for, sha256_file, write_csv  # noqa: E402

SECRET = 32  # bytes


def gif_pad(m: bytes):
    """Encode the first bits of m as (family, length) of an admissible GIF padding run."""
    v = int.from_bytes(m[:3], "big")              # 24 bits requested
    fam, n = v % 3, (v // 3) % (1 << 16) + 1      # lengths up to 65,536 bytes
    tail = [b"\x00" * n, b" " * n, b"\r\n" * n][fam]
    return tail, math.log2(3 * (1 << 16))


def jpeg_micro(m: bytes):
    v = m[0] % 88
    tail = bytes([(0x00, 0x0A, 0x0D, 0x20, 0xFF)[v % 5]]) * (v // 5 + 1) if v < 80 else b"\r\n" * (v - 79)
    return tail, math.log2(88)


def pdf_pad(m: bytes):
    v = int.from_bytes(m[:3], "big")
    fam, n = v % 4, (v // 4) % (1 << 16) + 1
    return [b"\x00", b" ", b"\n", b"\r"][fam] * n, math.log2(4 * (1 << 16))


def sef(video):
    return fx.samsung_trailer(video)


def mp_shallow(m):
    ftyp = fx.box(b"ftyp", b"mp42" + b"\x00" * 4 + b"mp42isom")
    return sef(ftyp + fx.box(b"moov", b"") + fx.box(b"mdat", m))


def mp_deep(m):
    return sef(fx.mp4(samples=[m[i:i + 8] for i in range(0, len(m), 8)]))


def pdf_fake_eof(x, m):
    off = x.rfind(b"startxref")
    xref = int(x[off + 9:x.find(b"%%EOF", off)].strip())
    return x + m + b"\nstartxref\n%d\n%%%%EOF\n" % xref


def pdf_update(x, m):
    obj_off = len(x) + 1
    body = b"\n9999 0 obj\n<< /Length %d >>\nstream\n" % len(m) + m + b"\nendstream\nendobj\n"
    xref_off = len(x) + len(body)
    prev = int(x[x.rfind(b"startxref") + 9:x.rfind(b"%%EOF")].strip())
    upd = (b"xref\n9999 1\n%010d 00000 n \ntrailer\n<< /Size 10000 /Prev %d >>\nstartxref\n%d\n%%%%EOF\n"
           % (obj_off, prev, xref_off))
    return x + body + upd


def heif_free(x, m):
    return x + fx.box(b"free", m)


def inband(fmt, x, m):
    if fmt == "PNG":
        i = x.rfind(b"IEND") - 4
        ch = struct.pack(">I", len(m)) + b"prVt" + m + struct.pack(">I", zlib.crc32(b"prVt" + m) & 0xFFFFFFFF)
        return x[:i] + ch + x[i:]
    if fmt == "JPEG":
        seg = b"\xff\xfe" + struct.pack(">H", len(m) + 2) + m
        return x[:2] + seg + x[2:]
    if fmt == "GIF":
        ext = b"\x21\xfe" + bytes([len(m)]) + m + b"\x00"
        return x[:-1] + ext + x[-1:] if x.endswith(b";") else None
    return None


def abstain_induction(m):
    """Forged SEF trailer whose MotionPhoto_Data payload is not a valid ISO-BMFF object."""
    return sef(b"\x00\x00\x00\x10ftyp" + m)


ap = argparse.ArgumentParser()
ap.add_argument("--cohort", required=True)
a = ap.parse_args()
D = ROOT / a.cohort
out = D / "adaptive"
out.mkdir(parents=True, exist_ok=True)
obs = []
for c in read_csv(D / "carriers.csv"):
    fmt = c["format"]
    x = Path(c["path"]).read_bytes()
    m = rng_for("secret", c["carrier_id"]).randbytes(SECRET)
    variants = {}
    if fmt == "GIF":
        t, b = gif_pad(m); variants["A2_GIF_PAD"] = (x + t, b)
    if fmt == "JPEG":
        t, b = jpeg_micro(m); variants["A2_JPEG_MICRO"] = (x + t, b)
        variants["A3_MP_SHALLOW"] = (x + mp_shallow(m), 8 * SECRET)
        variants["A3_MP_DEEP"] = (x + mp_deep(m), 8 * SECRET)
        variants["A8_ABSTAIN"] = (x + abstain_induction(m), 8 * SECRET)
    if fmt == "PDF":
        t, b = pdf_pad(m); variants["A2_PDF_PAD"] = (x + t, b)
        try:
            variants["A4_PDF_FAKEEOF"] = (pdf_fake_eof(x, m), 8 * SECRET)
            variants["A4_PDF_UPDATE"] = (pdf_update(x, m), 8 * SECRET)
        except ValueError:
            pass
    if fmt == "HEIF":
        variants["A5_HEIF_FREE"] = (heif_free(x, m), 8 * SECRET)
    ib = inband(fmt, x, m)
    if ib is not None:
        variants["A7_INBAND"] = (ib, 8 * SECRET)
    for cls, (blob, bits) in variants.items():
        p = out / f"{c['carrier_id']}+{cls}{EXT[fmt]}"
        p.write_bytes(blob)
        obs.append({"obs_id": f"{c['carrier_id']}+{cls}", "carrier_id": c["carrier_id"], "source": c["source"],
                    "format": fmt, "label": 1, "role": "attack", "content_type": cls,
                    "payload_size": SECRET, "bits": round(bits, 3), "path": str(p), "sha256": sha256_file(p)})
write_csv(D / "observations.csv", obs)
print(f"{a.cohort}: {len(obs)} adaptive attack objects")
