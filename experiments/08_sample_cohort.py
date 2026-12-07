#!/usr/bin/env python3
"""Draw a carrier cohort from the frozen corpus index (manifests/corpora/index.csv).

Sampling is deterministic (SHA-256 of seed|cohort|sha256 orders the candidates) and stratified
by source: each source contributes at most ceil(n / #sources) files per format, the remainder
being filled from the sources that still have files. Files larger than --max-bytes are skipped
to bound the volume of network captures.
  python3 experiments/08_sample_cohort.py --cohort PAIRED --role CONF \
          --per-format JPEG=1600 PNG=1600 GIF=1600 WEBP=400 HEIF=400 PDF=400
Writes $HCDS_DATA/<cohort>/carriers.csv and manifests/cohorts/<cohort>.csv.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import hashlib
import math
from collections import defaultdict
from pathlib import Path

from common import RAW, ROOT, SEED, INDEX, read_csv, write_csv

ap = argparse.ArgumentParser()
ap.add_argument("--cohort", required=True)
ap.add_argument("--role", nargs="+", default=["CONF"])
ap.add_argument("--per-format", nargs="+", required=True, help="FMT=N ...")
ap.add_argument("--max-bytes", type=int, default=4 << 20)
ap.add_argument("--exclude-cohorts", nargs="*", default=[])
a = ap.parse_args()

want = {k: int(v) for k, v in (x.split("=") for x in a.per_format)}
excluded = set()
for c in a.exclude_cohorts:
    excluded |= {r["sha256"] for r in read_csv(Path(__file__).resolve().parents[1] / "manifests" / "cohorts" / f"{c}.csv")}
rows = [r for r in read_csv(INDEX) if r["role"] in a.role and r["format"] in want
        and int(r["size"]) <= a.max_bytes and r["sha256"] not in excluded]
key = lambda r: hashlib.sha256(f"{SEED}|{a.cohort}|{r['sha256']}".encode()).hexdigest()
out = []
for fmt, n in want.items():
    by_src = defaultdict(list)
    for r in rows:
        if r["format"] == fmt:
            by_src[r["source"]].append(r)
    for v in by_src.values():
        v.sort(key=key)
    chosen, quota = [], math.ceil(n / max(1, len(by_src)))
    for v in by_src.values():
        chosen += v[:quota]
    if len(chosen) < n:                       # fill from remaining files, still deterministic
        rest = sorted((r for v in by_src.values() for r in v[quota:]), key=key)
        chosen += rest[: n - len(chosen)]
    chosen = sorted(chosen, key=key)[:n]
    if len(chosen) < n:
        print(f"WARNING {fmt}: only {len(chosen)} of {n} available")
    for i, r in enumerate(chosen):
        out.append({"carrier_id": f"{a.cohort}-{fmt}-{i:05d}", "cohort": a.cohort, "source": r["source"],
                    "format": fmt, "relpath": r["relpath"], "sha256": r["sha256"], "path": str(RAW / r["relpath"])})
write_csv(ROOT / a.cohort / "carriers.csv", out)
write_csv(Path(__file__).resolve().parents[1] / "manifests" / "cohorts" / f"{a.cohort}.csv", out,
          ["carrier_id", "cohort", "source", "format", "relpath", "sha256"])
print(f"{a.cohort}: {len(out)} carriers", {f: sum(r['format'] == f for r in out) for f in want})
