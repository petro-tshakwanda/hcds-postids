#!/usr/bin/env python3
"""Build a frozen, SHA-256-deduplicated carrier manifest for one cohort.

Example (VALIDATION-D, SUN397 stratum):
  python experiments/01_make_manifest.py --cohort VALD --source SUN397 \
      --root /datasets/SUN397 --format JPEG --n 106142 \
      --exclude manifests/VALF.csv manifests/PANELB.csv

If a published manifest already exists in manifests/, DO NOT regenerate it:
use 02_build_carriers.py directly so that the exact files are reused.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
from pathlib import Path

from common import EXT, read_csv, rng_for, sha256_file, write_csv

MAGIC = {"JPEG": (b"\xff\xd8\xff",), "PNG": (b"\x89PNG\r\n\x1a\n",), "GIF": (b"GIF87a", b"GIF89a")}

ap = argparse.ArgumentParser()
ap.add_argument("--cohort", required=True)
ap.add_argument("--source", required=True)
ap.add_argument("--root", required=True, type=Path)
ap.add_argument("--format", required=True, choices=list(MAGIC))
ap.add_argument("--n", type=int, required=True)
ap.add_argument("--exclude", nargs="*", default=[], help="manifests whose sha256 must not reappear")
ap.add_argument("--out", type=Path)
a = ap.parse_args()

excluded = set()
for m in a.exclude:
    excluded |= {r["sha256"] for r in read_csv(m)}

files = sorted(p for p in a.root.rglob("*") if p.is_file())
seen, pool = set(), []
for p in files:
    with open(p, "rb") as fh:
        head = fh.read(8)
    if not any(head.startswith(m) for m in MAGIC[a.format]):
        continue  # identify by content, not extension
    h = sha256_file(p)
    if h in seen or h in excluded:
        continue
    seen.add(h)
    pool.append((str(p.relative_to(a.root)), h))

rng = rng_for("manifest", a.cohort, a.source)
rng.shuffle(pool)
if len(pool) < a.n:
    raise SystemExit(f"only {len(pool)} unique {a.format} files available, {a.n} requested")
rows = [{"carrier_id": f"{a.cohort}-{a.source}-{i:07d}", "cohort": a.cohort, "source": a.source,
         "format": a.format, "relpath": rp, "sha256": h} for i, (rp, h) in enumerate(pool[:a.n])]
out = a.out or Path("manifests") / f"{a.cohort}_{a.source}.csv"
write_csv(out, rows)
print(f"wrote {len(rows)} rows -> {out}")
