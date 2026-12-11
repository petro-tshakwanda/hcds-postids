#!/usr/bin/env python3
"""Second-wave cohorts (manuscript Section VI-C), built only from CONF2 sources of index_wave2.csv.

  PAIRED2  every CONF2 file in JPEG, HEIF, TIFF or MP4, each paired with an A1-APPEND derivative
           (run 03_make_derivatives.py --cohort PAIRED2 afterwards);
  ADAPT2   a deterministic sample (by SHA-256 rank) of CONF2 HEIF, TIFF and MP4 carriers for the
           adaptive classes of policy v2.2 (run 17_make_adaptive2.py --cohort ADAPT2), disjoint from
           nothing (adaptive objects are new files) but written to their own folder.
Writes $HCDS_DATA/<COHORT>/carriers.csv and manifests/cohorts/<COHORT>.csv.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import hashlib
from pathlib import Path

from common import ROOT, SEED, read_csv, write_csv

REPO = Path(__file__).resolve().parents[1]
RAW2 = ROOT / "raw2"
idx = [r for r in read_csv(REPO / "manifests" / "corpora" / "index_wave2.csv") if r["role"] == "CONF2"]
key = lambda r: hashlib.sha256(f"{SEED}|wave2|{r['sha256']}".encode()).hexdigest()


def write(cohort, rows):
    out = []
    for i, r in enumerate(sorted(rows, key=lambda r: (r["format"], key(r)))):
        out.append({"carrier_id": f"{cohort}-{r['format']}-{i:05d}", "cohort": cohort, "source": r["source"],
                    "format": r["format"], "relpath": r["relpath"], "sha256": r["sha256"],
                    "path": str(RAW2 / r["relpath"])})
    (ROOT / cohort).mkdir(parents=True, exist_ok=True)
    write_csv(ROOT / cohort / "carriers.csv", out)
    write_csv(REPO / "manifests" / "cohorts" / f"{cohort}.csv", [{k: v for k, v in o.items() if k != "path"} for o in out])
    print(cohort, len(out))


write("PAIRED2", [r for r in idx if r["format"] in ("JPEG", "HEIF", "TIFF", "MP4")])
adapt = []
for f, n in (("HEIF", 44), ("TIFF", 150), ("MP4", 150)):
    adapt += sorted((r for r in idx if r["format"] == f), key=key)[:n]
write("ADAPT2", adapt)
