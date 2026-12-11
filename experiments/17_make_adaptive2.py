#!/usr/bin/env python3
"""Adaptive-adversary cohort for policy v2.2 (experiment E6b, manuscript Section VII-F).

Same threat model as 11_make_adaptive.py (the adversary knows the policy; a 32-byte secret m per
carrier; `bits` = bits of m the object carries). Classes, by carrier format:

  A2_BMFF_ZERO_PAD   HEIF/MP4: m (16 bits) encoded in the size of a zero-filled 'free' box  (bounded)
  A2_TIFF_ZERO_PAD   TIFF: m (16 bits) encoded in the length of a zero tail                   (bounded)
  A5_SEFD_CODE       HEIF: m (53 bits) encoded in the digits of bounded SEF records (UTC, MCC) (bounded)
  A5_SEFD_FREE       HEIF: m in an SEF record outside the bounded grammar
  A6_BMFF_EXTRA_MDAT HEIF/MP4: m in an extra 'mdat' box that nothing references
  A6_BMFF_DUP_META   HEIF/MP4: m in an extra 'mdat' referenced by a forged SECOND 'meta' box
  A6_BMFF_FORGED_REF HEIF: m in an extra 'mdat' referenced by a forged item in the real 'iloc';
                     MP4: m as samples of a forged track added to the real 'moov'  (structurally complete forgery)
  A9_TIFF_PRIVATE    TIFF: m as the value of a private tag (in-band metadata)
  A9_TIFF_POINTER    TIFF: m appended and pointed to by a private LONG tag (declared, unmodelled reference)
  A8_TRUNC_HEADER    HEIF/MP4: m appended after a box header that declares more bytes than remain
                     (abstention induction)
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import math
import struct
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tests"))
sys.path.insert(0, str(REPO / "src"))
import fixtures as fx  # noqa: E402
from hcds import isobmff  # noqa: E402

from common import EXT, ROOT, read_csv, rng_for, sha256_file, write_csv  # noqa: E402

SECRET = 32


def u(b):
    return int.from_bytes(b, "big")


def bmff_zero_pad(x, m):
    v = u(m[:2])
    return x + fx.box(b"free", b"\x00" * v), 16.0


def tiff_zero_pad(x, m):
    return x + b"\x00" * (u(m[:2]) + 1), 16.0


def sefd_code(x, m):
    v = u(m[:7]) & ((1 << 53) - 1)
    utc, mcc = v % (10 ** 13), (v // (10 ** 13)) % 1000
    rec = fx.sef([(0x0A01, b"Image_UTC_Data", b"%013d" % utc), (0x0AA1, b"MCC_Data", b"%03d" % mcc)])
    bits = math.log2(10 ** 13) + math.log2(1000) if v < 10 ** 16 else math.log2(10 ** 13)
    return x + fx.box(b"sefd", rec), min(53.0, bits)


def sefd_free(x, m):
    return x + fx.box(b"sefd", fx.sef([(0x0A30, b"Unknown_Data", m)])), 8 * SECRET


def extra_mdat(x, m):
    return x + fx.box(b"mdat", m), 8 * SECRET


def dup_meta(x, m):
    start = len(x)
    hdlr = fx.full(b"hdlr", 0, b"\x00" * 4 + b"pict" + b"\x00" * 13)

    def meta(off):
        iloc = fx.full(b"iloc", 0, bytes([0x44, 0x00]) + struct.pack(">HHHHII", 1, 1, 0, 1, off, len(m)))
        return fx.full(b"meta", 0, hdlr + iloc)
    mt = meta(0)
    mt = meta(start + len(mt) + 8)
    return x + mt + fx.box(b"mdat", m), 8 * SECRET


def _rewrite_box(x, path_spans, new_child_bytes):
    """Append bytes at the end of the innermost box of path_spans [(start, end), ...] (outermost
    first) and grow every enclosing box size; returns (new file, insertion offset, delta)."""
    ins = path_spans[-1][1]
    delta = len(new_child_bytes)
    y = bytearray(x[:ins] + new_child_bytes + x[ins:])
    for st, _ in path_spans:
        size = u(y[st:st + 4])
        if size == 1:
            y[st + 8:st + 16] = (u(y[st + 8:st + 16]) + delta).to_bytes(8, "big")
        else:
            y[st:st + 4] = (size + delta).to_bytes(4, "big")
    return bytes(y), ins, delta


def heif_forged_ref(x, m):
    """Add an item to the real iloc (rebuilt as version 1, 8-byte offsets), pointing at a new mdat."""
    top = list(isobmff.boxes_with_start(x))
    meta = next(b for b in top if b[0] == b"meta")
    il = isobmff._find(x, meta[1] + 4, meta[2], [b"iloc"])
    if not il:
        return None
    ps, be = il[0]
    ilst = ps - 8
    ver = x[ps]
    if ver != 0 and ver != 1:
        return None
    a, b = x[ps + 4], x[ps + 5]
    off_sz, len_sz, base_sz = a >> 4, a & 15, b >> 4
    idx_sz = (b & 15) if ver == 1 else 0
    if off_sz not in (4, 8) or len_sz not in (4, 8) or base_sz not in (0, 4, 8) or idx_sz:
        return None
    count = u(x[ps + 6:ps + 8])
    # the new item: one extent appended as a 4-byte offset/length pair needs constant entry size
    new_id = 0xFFF0
    entry = struct.pack(">H", new_id) + (b"\x00\x00" if ver == 1 else b"") + b"\x00\x00" + b"\x00" * base_sz \
        + struct.pack(">H", 1) + b"\x00" * off_sz + b"\x00" * len_sz
    y, ins, delta = _rewrite_box(x, [(meta[3], meta[2]), (ilst, be)], entry)
    y = bytearray(y)
    y[ps + 6:ps + 8] = (count + 1).to_bytes(2, "big")
    # shift every existing absolute extent that lies after the insertion point
    p = ps + 8
    for _ in range(count):
        p += 2 + (2 if ver == 1 else 0) + 2
        base = u(y[p:p + base_sz]); p += base_sz
        n_ext = u(y[p:p + 2]); p += 2
        for _ in range(n_ext):
            eo = u(y[p:p + off_sz])
            if base + eo >= ins:
                y[p:p + off_sz] = (eo + delta).to_bytes(off_sz, "big")
            p += off_sz + len_sz
    # the new entry's extent points at the payload of a new mdat appended at the end
    target = len(y) + 8
    q = p + 2 + (2 if ver == 1 else 0) + 2 + base_sz + 2
    y[q:q + off_sz] = target.to_bytes(off_sz, "big")
    y[q + off_sz:q + off_sz + len_sz] = len(m).to_bytes(len_sz, "big")
    # chunk offsets of tracks (sequences) also shift
    _shift_chunk_offsets(y, ins, delta)
    return bytes(y) + fx.box(b"mdat", m), 8 * SECRET


def _shift_chunk_offsets(y, ins, delta):
    top = list(isobmff.boxes_with_start(bytes(y)))
    for t, ps, be, st in top:
        if t != b"moov":
            continue
        for kind in (b"stco", b"co64"):
            for cps, cbe in isobmff._find(bytes(y), ps, be, [b"trak", b"mdia", b"minf", b"stbl", kind]):
                n = u(y[cps + 4:cps + 8])
                w = 4 if kind == b"stco" else 8
                for i in range(n):
                    o = cps + 8 + w * i
                    v = u(y[o:o + w])
                    if v >= ins:
                        y[o:o + w] = (v + delta).to_bytes(w, "big")


def mp4_forged_track(x, m):
    """Add a 'vide' track whose single chunk is m, stored in a new mdat at the end of the file."""
    top = list(isobmff.boxes_with_start(x))
    moov = next((b for b in top if b[0] == b"moov"), None)
    if moov is None:
        return None
    samples = [m[i:i + 8] for i in range(0, len(m), 8)]
    hdlr = fx.full(b"hdlr", 0, b"\x00" * 4 + b"vide" + b"\x00" * 12 + b"v\x00")

    def trak(off):
        stsz = fx.full(b"stsz", 0, struct.pack(">II", 0, len(samples)) + b"".join(struct.pack(">I", len(s)) for s in samples))
        stsc = fx.full(b"stsc", 0, struct.pack(">I", 1) + struct.pack(">III", 1, len(samples), 1))
        stco = fx.full(b"stco", 0, struct.pack(">II", 1, off))
        return fx.box(b"trak", fx.box(b"mdia", hdlr + fx.box(b"minf", fx.box(b"stbl", stsz + stsc + stco))))
    t0 = trak(0)
    y, ins, delta = _rewrite_box(x, [(moov[3], moov[2])], t0)
    y = bytearray(y)
    _shift_chunk_offsets(y, ins, delta)
    target = len(y) + 8
    # patch the forged track's stco (it is the last stco inside the grown moov)
    stco_pos = bytes(y).rfind(b"stco", ins, ins + delta)
    y[stco_pos + 12:stco_pos + 16] = target.to_bytes(4, "big")
    return bytes(y) + fx.box(b"mdat", m), 8 * SECRET


def tiff_with_tag(x, tag, typ, count, value_bytes_or_offset):
    """Relocate IFD0 to the end of the file with one extra entry (classic TIFF only)."""
    le = x[:2] == b"II"
    E = "<" if le else ">"
    if struct.unpack(E + "H", x[2:4])[0] == 43:
        return None
    off = struct.unpack(E + "I", x[4:8])[0]
    n = struct.unpack(E + "H", x[off:off + 2])[0]
    entries = [x[off + 2 + 12 * i: off + 14 + 12 * i] for i in range(n)]
    nxt = x[off + 2 + 12 * n: off + 6 + 12 * n]
    entries.append(struct.pack(E + "HHI", tag, typ, count) + value_bytes_or_offset)
    entries.sort(key=lambda e: struct.unpack(E + "H", e[:2])[0])
    return E, entries, nxt


def tiff_private(x, m):
    r = tiff_with_tag(x, 65000, 7, len(m), b"\x00" * 4)
    if r is None:
        return None
    E, entries, nxt = r
    val_off = len(x) + (len(x) % 2)
    body = x + b"\x00" * (len(x) % 2) + m
    ifd_off = len(body) + (len(body) % 2)
    entries = [e if struct.unpack(E + "H", e[:2])[0] != 65000 else e[:8] + struct.pack(E + "I", val_off) for e in entries]
    out = body + b"\x00" * (len(body) % 2) + struct.pack(E + "H", len(entries)) + b"".join(entries) + nxt
    return out[:4] + struct.pack(E + "I", ifd_off) + out[8:], 8 * SECRET


def tiff_pointer(x, m):
    r = tiff_with_tag(x, 65001, 4, 1, b"\x00" * 4)
    if r is None:
        return None
    E, entries, nxt = r
    ifd_off = len(x) + (len(x) % 2)
    ifd = struct.pack(E + "H", len(entries)) + b"".join(entries) + nxt
    m_off = ifd_off + len(ifd)
    entries = [e if struct.unpack(E + "H", e[:2])[0] != 65001 else e[:8] + struct.pack(E + "I", m_off) for e in entries]
    ifd = struct.pack(E + "H", len(entries)) + b"".join(entries) + nxt
    out = x + b"\x00" * (len(x) % 2) + ifd + m
    return out[:4] + struct.pack(E + "I", ifd_off) + out[8:], 8 * SECRET


def trunc_header(x, m):
    return x + (len(m) + 4096).to_bytes(4, "big") + b"mdat" + m, 8 * SECRET


GEN = {
    "HEIF": [("A2_BMFF_ZERO_PAD", bmff_zero_pad), ("A5_SEFD_CODE", sefd_code), ("A5_SEFD_FREE", sefd_free),
             ("A6_BMFF_EXTRA_MDAT", extra_mdat), ("A6_BMFF_DUP_META", dup_meta),
             ("A6_BMFF_FORGED_REF", heif_forged_ref), ("A8_TRUNC_HEADER", trunc_header)],
    "MP4": [("A2_BMFF_ZERO_PAD", bmff_zero_pad), ("A6_BMFF_EXTRA_MDAT", extra_mdat),
            ("A6_BMFF_DUP_META", dup_meta), ("A6_BMFF_FORGED_REF", mp4_forged_track), ("A8_TRUNC_HEADER", trunc_header)],
    "TIFF": [("A2_TIFF_ZERO_PAD", tiff_zero_pad), ("A9_TIFF_PRIVATE", tiff_private), ("A9_TIFF_POINTER", tiff_pointer)],
}

ap = argparse.ArgumentParser()
ap.add_argument("--cohort", default="ADAPT2")
a = ap.parse_args()
D = ROOT / a.cohort
out = D / "adaptive"
out.mkdir(parents=True, exist_ok=True)
obs, skipped = [], 0
for c in read_csv(D / "carriers.csv"):
    fmt = c["format"]
    x = Path(c["path"]).read_bytes()
    m = rng_for("secret2", c["carrier_id"]).randbytes(SECRET)
    for cls, fn in GEN.get(fmt, []):
        try:
            r = fn(x, m)
        except (struct.error, IndexError, ValueError, StopIteration):
            r = None
        if r is None:
            skipped += 1
            continue
        blob, bits = r
        p = out / f"{c['carrier_id']}+{cls}{EXT[fmt]}"
        p.write_bytes(blob)
        obs.append({"obs_id": f"{c['carrier_id']}+{cls}", "carrier_id": c["carrier_id"], "source": c["source"],
                    "format": fmt, "label": 1, "role": "attack", "content_type": cls, "payload_size": SECRET,
                    "bits": round(bits, 3), "path": str(p), "sha256": sha256_file(p)})
write_csv(D / "observations.csv", obs)
print(f"{a.cohort}: {len(obs)} adaptive attack objects ({skipped} not constructible)")
