#!/usr/bin/env python3
"""Single-rule ablations of policy v2 (experiment E4, manuscript Table 'ablation').

For every rule r of hcds.policy.Policy, the policy v2-no:r is evaluated on
  * the benign CONF corpus (manifests/corpora/index.csv, role CONF): FP and abstentions;
  * the paired A1-APPEND cohort (--paired): TPR on attack objects, FP/abstention on carriers;
  * the truncation cohort (--trunc): abstentions and false admissions;
  * the adaptive cohort (--adaptive): admitted attack objects;
plus the abstention-forcing ablations v2-force:SUSPICIOUS and v2-force:CLEAN.
Output: results/ablation.csv (one row per policy) with differences relative to v2.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import sys
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from hcds.adjudicate import adjudicate  # noqa: E402
from hcds.policy import Policy, get  # noqa: E402

from common import INDEX, RAW, RESULTS, ROOT, read_csv, write_csv  # noqa: E402

_POL = None


def _init(n):
    global _POL
    _POL = get(n)


def _dec(path):
    r = adjudicate(path, _POL)
    return r.decision or "ERROR"


def run(policy, paths, jobs):
    with Pool(jobs, initializer=_init, initargs=(policy,)) as p:
        return p.map(_dec, paths, chunksize=256)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--paired", default="PAIRED")
    ap.add_argument("--trunc", default="TRUNC")
    ap.add_argument("--adaptive", default="ADAPT")
    ap.add_argument("--jobs", type=int, default=None)
    a = ap.parse_args()
    benign = [str(RAW / r["relpath"]) for r in read_csv(INDEX) if r["role"] == "CONF"]
    cohorts = {}
    for name in (a.paired, a.trunc, a.adaptive):
        f = ROOT / name / "observations.csv"
        if f.exists():
            cohorts[name] = read_csv(f)
    policies = ["v2"] + [f"v2-no:{r}" for r in Policy.rule_names()] + ["v2-force:SUSPICIOUS", "v2-force:CLEAN", "v1"]
    rows, ref = [], None
    for pol in policies:
        d = run(pol, benign, a.jobs)
        row = {"policy": pol, "benign_n": len(d), "benign_fp": d.count("SUSPICIOUS"),
               "benign_abstain": d.count("INDETERMINATE")}
        for name, obs in cohorts.items():
            dd = run(pol, [o["path"] for o in obs], a.jobs)
            att = [x for x, o in zip(dd, obs) if o["label"] == "1"]
            ben = [x for x, o in zip(dd, obs) if o["label"] == "0"]
            row[f"{name}_attack_n"] = len(att)
            row[f"{name}_attack_detected"] = att.count("SUSPICIOUS")
            row[f"{name}_attack_abstain"] = att.count("INDETERMINATE")
            row[f"{name}_attack_admitted"] = sum(x in ("CLEAN", "LEGITIMATE") for x in att)
            row[f"{name}_benign_n"] = len(ben)
            row[f"{name}_benign_fp"] = ben.count("SUSPICIOUS")
            row[f"{name}_benign_abstain"] = ben.count("INDETERMINATE")
        if pol == "v2":
            ref = dict(row)
        for k in list(row):
            if k != "policy" and not k.endswith("_n"):
                row[f"d_{k}"] = row[k] - ref[k]
        rows.append(row)
        print(pol, {k: v for k, v in row.items() if not k.startswith("d_")})
    RESULTS.mkdir(parents=True, exist_ok=True)
    write_csv(RESULTS / "ablation.csv", rows)


if __name__ == "__main__":
    main()
