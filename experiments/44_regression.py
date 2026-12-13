#!/usr/bin/env python3
"""Regression check of an implementation change (v2.3): re-adjudicate every file and object whose
decision the article reports, with every policy, and compare decision AND reason code with the
stored results. Exit status 1 on any difference.

    python3 experiments/44_regression.py            # wave 1 + wave 2 benign files and all cohorts
"""
import argparse, csv, os, sys
from multiprocessing import Pool
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
from hcds.adjudicate import adjudicate                 # noqa: E402
from hcds.policy import get                            # noqa: E402

W1 = {"v2": "v2.csv", "v21c": "v21c_posthoc.csv", "v22": "v22.csv", "v221": "v221.csv"}
_POL = None


def _init(p):
    global _POL
    _POL = get(p)


def _one(path):
    r = adjudicate(path, _POL)
    return r.decision, r.reason


def check(label, items, policy, jobs):
    with Pool(jobs, initializer=_init, initargs=(policy,)) as pool:
        got = pool.map(_one, [p for p, _, _ in items], chunksize=256)
    diff = [(p, d, r, g) for (p, d, r), g in zip(items, got) if (d, r) != g]
    print(f"{label:28s} {policy:5s} {len(items):7d} objects, {len(diff)} differences", flush=True)
    for x in diff[:5]:
        print("   ", x)
    return len(diff)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.environ.get("HCDS_DATA") or "/data")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    a = ap.parse_args()
    data, bad = Path(a.data), 0
    for pol, fn in W1.items():
        rows = list(csv.DictReader(open(REPO / "results" / "benign" / fn)))
        idx = {r["sha256"]: r["relpath"] for r in csv.DictReader(open(REPO / "manifests/corpora/index.csv"))}
        items = [(str(data / "raw" / idx[r["sha256"]]), r["decision"], r["reason"]) for r in rows if r["sha256"] in idx]
        bad += check("wave1 benign", items, pol, a.jobs)
    idx2 = {r["sha256"]: r["relpath"] for r in csv.DictReader(open(REPO / "manifests/corpora/index_wave2.csv"))}
    for pol in W1:
        rows = list(csv.DictReader(open(REPO / "results" / "benign_wave2" / f"{pol}.csv")))
        items = [(str(data / "raw2" / idx2[r["sha256"]]), r["decision"], r["reason"]) for r in rows]
        bad += check("wave2 benign", items, pol, a.jobs)
    for coh in ("PAIRED", "TRUNC", "ADAPT", "BG", "PAIRED2", "ADAPT2"):
        obs = {r["obs_id"]: r["path"].replace("$HCDS_DATA", str(data)) for r in csv.DictReader(open(data / coh / "observations.csv"))}
        for pol in ("v1", "v2", "v21c", "v22", "v221"):
            f = REPO / "results" / "campaign" / coh / f"hcds_{pol}.csv"
            if not f.exists():
                continue
            rows = list(csv.DictReader(open(f)))
            items = [(obs[r["obs_id"]], r["decision"], r["reason"]) for r in rows]
            bad += check(f"cohort {coh}", items, pol, a.jobs)
    print("TOTAL DIFFERENCES:", bad)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
