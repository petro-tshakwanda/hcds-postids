#!/usr/bin/env python3
"""Run HCD-S on every observation of a cohort under one or more policies.

  python3 experiments/14_run_hcds.py --cohort PAIRED --policies v1 v2
Writes $HCDS_DATA/<cohort>/hcds_<policy>.csv (and hcds.csv = the first policy, used by
20_compose.py). The SHA-256 of the hcds sources is written to hcds_provenance.txt.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import hashlib
import sys
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import hcds  # noqa: E402
from hcds.adjudicate import adjudicate  # noqa: E402
from hcds.policy import get  # noqa: E402

from common import ROOT, read_csv, write_csv  # noqa: E402

KEEP = ("obs_id", "carrier_id", "label", "format", "source", "content_type", "payload_size")
_POL = None


def _init(name):
    global _POL
    _POL = get(name)


def _one(o):
    r = adjudicate(o["path"], _POL).to_dict()
    row = {k: o.get(k, "") for k in KEEP}
    row.update({"status": r["status"], "parse_state": r["parse_state"] or "", "decision": r["decision"] or "",
                "h_s": "" if r["h_s"] is None else r["h_s"], "reason": r["reason"],
                "residual": "" if r["residual"] is None else r["residual"]})
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cohort", required=True)
    ap.add_argument("--policies", nargs="+", default=["v2"])
    ap.add_argument("--jobs", type=int, default=None)
    a = ap.parse_args()
    src = Path(hcds.__file__).parent
    digest = hashlib.sha256(b"".join(p.read_bytes() for p in sorted(src.glob("*.py")))).hexdigest()
    obs = read_csv(ROOT / a.cohort / "observations.csv")
    for i, name in enumerate(a.policies):
        with Pool(a.jobs, initializer=_init, initargs=(name,)) as pool:
            rows = pool.map(_one, obs, chunksize=64)
        tag = name.replace(":", "_").replace(",", "+")
        write_csv(ROOT / a.cohort / f"hcds_{tag}.csv", rows)
        if i == 0:
            write_csv(ROOT / a.cohort / "hcds.csv", rows)
        n1 = sum(r["decision"] == "SUSPICIOUS" for r in rows)
        print(f"{a.cohort} [{name}]: {len(rows)} observations, SUSPICIOUS={n1}")
    (ROOT / a.cohort / "hcds_provenance.txt").write_text(
        f"hcds_version={hcds.__version__}\npolicies={' '.join(a.policies)}\nsource_sha256={digest}\n")


if __name__ == "__main__":
    main()
