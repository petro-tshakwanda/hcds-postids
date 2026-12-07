#!/usr/bin/env python3
"""Adjudicate every indexed (benign) file under one or more policies (experiment E1).

  python3 experiments/10_benign_scan.py --policies v1 v2 [--roles CONF DEV STRESS] [--jobs N]
Writes results/benign/<policy>.csv: sha256, source, role, format, status, decision, h_s, reason,
residual, size. Policies may be ablations, e.g. v2-no:gif_pad_null.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import csv
import os
import sys
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from hcds.adjudicate import adjudicate  # noqa: E402
from hcds.policy import get  # noqa: E402

from common import INDEX, RAW, RESULTS, read_csv  # noqa: E402

FIELDS = ["sha256", "source", "role", "format", "status", "parse_state", "decision", "h_s", "reason",
          "residual", "size"]
_POL = None


def _init(name):
    global _POL
    _POL = get(name)


def _one(r):
    res = adjudicate(RAW / r["relpath"], _POL)
    return {"sha256": r["sha256"], "source": r["source"], "role": r["role"], "format": r["format"],
            "status": res.status, "parse_state": res.parse_state or "", "decision": res.decision or "",
            "h_s": "" if res.h_s is None else res.h_s, "reason": res.reason,
            "residual": "" if res.residual is None else res.residual, "size": res.size}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--policies", nargs="+", default=["v1", "v2"])
    ap.add_argument("--roles", nargs="+", default=["CONF", "DEV", "STRESS"])
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    a = ap.parse_args()
    rows = [r for r in read_csv(INDEX) if r["role"] in a.roles]
    out_dir = RESULTS / "benign"
    out_dir.mkdir(parents=True, exist_ok=True)
    for name in a.policies:
        with Pool(a.jobs, initializer=_init, initargs=(name,)) as pool:
            res = pool.map(_one, rows, chunksize=256)
        fn = out_dir / f"{name.replace(':', '_').replace(',', '+')}.csv"
        with open(fn, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=FIELDS)
            w.writeheader()
            w.writerows(res)
        susp = sum(r["decision"] == "SUSPICIOUS" for r in res)
        ind = sum(r["decision"] == "INDETERMINATE" for r in res)
        print(f"{name}: {len(res)} files, SUSPICIOUS={susp}, INDETERMINATE={ind} -> {fn}")


if __name__ == "__main__":
    main()
