#!/usr/bin/env python3
"""A1-APPEND: create one post-terminal append derivative x+ = x || p per carrier.

Factorial design: 4 content types x 4 payload sizes, balanced within each
format (carriers are shuffled with the frozen seed and assigned to strata
round-robin). Payload bytes are a deterministic function of (seed, carrier_id).

Output: $HCDS_DATA/<cohort>/observations.csv with one row per observation
(benign carrier and its attack derivative), carrier_id being the paired unit.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import base64
from pathlib import Path

from common import CONTENT_TYPES, EXT, FORMATS, ROOT, SIZES, read_csv, rng_for, sha256_file, write_csv

WORDS = ("lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor "
         "incididunt ut labore et dolore magna aliqua payload config token host port").split()


def _fragment_pool(d):
    if not d:
        # built-in donors: headers of common non-image file types (no executable content)
        return [b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n" * 64,
                b"PK\x03\x04\x14\x00\x00\x00\x08\x00" + bytes(range(256)) * 64,
                b"\x7fELF\x02\x01\x01\x00" + bytes(56) + bytes(range(256)) * 64,
                b"<html><head><title>x</title></head><body>" + b"<p>data</p>" * 1500]
    return [p.read_bytes() for p in sorted(Path(d).rglob("*")) if p.is_file() and p.stat().st_size >= 1024]


def payload(kind, size, r, pool):
    if kind == "TEXT":
        s = b""
        while len(s) < size:
            s += r.choice(WORDS).encode() + b" "
        return s[:size]
    if kind == "RANDOM":
        return r.randbytes(size)
    if kind == "ENCODED":
        return base64.b64encode(r.randbytes(size))[:size]
    if kind == "FILE_FRAGMENT":
        donor = r.choice(pool)
        while len(donor) < size:
            donor += donor
        off = r.randrange(0, len(donor) - size + 1)
        return donor[off:off + size]
    raise ValueError(kind)


ap = argparse.ArgumentParser()
ap.add_argument("--cohort", required=True)
ap.add_argument("--fragment-pool", help="directory of donor files for FILE_FRAGMENT")
ap.add_argument("--benign-only", action="store_true", help="carriers only (benign background cohort)")
a = ap.parse_args()

carriers = read_csv(ROOT / a.cohort / "carriers.csv")
pool = _fragment_pool(a.fragment_pool)
outdir = ROOT / a.cohort / "derivatives"
outdir.mkdir(parents=True, exist_ok=True)
strata = [(c, s) for c in CONTENT_TYPES for s in SIZES]
obs = []
for fmt in FORMATS:
    group = [c for c in carriers if c["format"] == fmt]
    if not group:
        continue
    rng_for("strata", a.cohort, fmt).shuffle(group)
    for i, c in enumerate(group):
        kind, size = strata[i % len(strata)]
        p = payload(kind, size, rng_for("payload", c["carrier_id"]), pool)
        src = Path(c["path"])
        dst = outdir / f"{c['carrier_id']}+A1{EXT[fmt]}"
        dst.write_bytes(src.read_bytes() + p)
        base = {"carrier_id": c["carrier_id"], "source": c["source"], "format": fmt}
        obs.append({**base, "obs_id": c["carrier_id"], "label": 0, "role": "benign",
                    "content_type": "", "payload_size": 0, "path": str(src), "sha256": c["sha256"]})
        if a.benign_only:
            dst.unlink()
            continue
        obs.append({**base, "obs_id": c["carrier_id"] + "+A1", "label": 1, "role": "attack",
                    "content_type": kind, "payload_size": size, "path": str(dst),
                    "sha256": sha256_file(dst)})
write_csv(ROOT / a.cohort / "observations.csv", obs)
print(f"{len(obs)} observations -> {ROOT / a.cohort / 'observations.csv'}")
