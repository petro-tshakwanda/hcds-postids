#!/usr/bin/env python3
"""Summarize the runs that need the network (laptop): engines with full rule sets, and the third wave.

  python3 experiments/53_summarize_laptop.py engines --data results/campaign_v23_fullrules
  python3 experiments/53_summarize_laptop.py wave3   --data $HCDS_DATA
Writes results/engines_full/{engine_numbers.json,engines_full.csv} and
results/benign_wave3/summary.json, which 50b_report_v23.py turns into macros and switches.

Recovery is measured against each engine's OWN sensitivity (co-author comment 1):
  R_FN(e) = |attacks missed by e and flagged by HCD-S| / |attacks missed by e|,
on the PDET cohort (payloads that the rule sets can match) and on PAIRED (inert payloads).
"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import beta

REPO = Path(__file__).resolve().parents[1]
R = REPO / "results"
ENG = ["snort", "suricata", "zeek", "clamav", "any"]


def cp(k, n):
    lo = 0.0 if k == 0 else beta.ppf(0.025, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(0.975, k + 1, n - k)
    return 100 * lo, 100 * hi


def fmt(x, d=2):
    return f"{x:,.{d}f}".replace(",", "{,}")


def engines(data):
    out, rows = {}, []
    rd = lambda c: pd.read_csv(Path(data) / c / "composed.csv", dtype=str, keep_default_na=False)
    bg = rd("BG")
    for coh in ("PDET", "PAIRED"):
        p = Path(data) / coh / "composed.csv"
        if not p.exists():
            continue
        d = rd(coh)
        d = d[~d.content_type.str.startswith("CTRL")]          # payload-alone controls are not metrics
        att, ben = d[d.label == "1"], pd.concat([d[d.label == "0"], bg])
        hsA, hsB = att.HCDS == "1", ben.HCDS == "1"
        for e in ENG:
            if (att[f"NATIVE_{e}"] == "NA").all():
                continue
            tA, tB = att[f"NATIVE_{e}"] == "1", ben[f"NATIVE_{e}"] == "1"
            pA, pB = att[f"POST_{e}"] == "1", ben[f"POST_{e}"] == "1"
            neg = ~tA; rec = int((neg & hsA).sum())
            nA, nB, nN = len(att), len(ben), int(neg.sum())
            k = f"Full{coh.title()}{e.title()}"
            vals = dict(TPR=100 * tA.mean(), FPR=100 * tB.mean(), PostTPR=100 * pA.mean(), PostFPR=100 * pB.mean(),
                        RFN=100 * rec / nN if nN else np.nan)
            for m, v in vals.items():
                out[k + m] = fmt(v, 3 if "FPR" in m else 2)
            lo, hi = cp(rec, nN) if nN else (np.nan, np.nan)
            out[k + "RFNCI"] = f"{fmt(lo)}--{fmt(hi)}"; out[k + "Neg"] = f"{nN:,}".replace(",", "{,}")
            rows.append(dict(cohort=coh, engine=e, n_attack=nA, n_benign=nB, tpr0=vals["TPR"], fpr0=vals["FPR"],
                             native_neg=nN, recovered=rec, rfn=vals["RFN"], rfn_lo=lo, rfn_hi=hi,
                             tpr_post=vals["PostTPR"], fpr_post=vals["PostFPR"]))
    (R / "engines_full").mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(R / "engines_full/engines_full.csv", index=False)
    for lock in (Path(data) / "RULES.lock", Path("/opt/hcds/rules/RULES.lock")):
        if lock.exists():
            (R / "engines_full/RULES.lock").write_text(lock.read_text())
            out["FullRulesMode"] = lock.read_text().splitlines()[0].split(":", 1)[1].strip()
            break
    (R / "engines_full/engine_numbers.json").write_text(json.dumps(out, indent=1))
    print(pd.DataFrame(rows).round(3).to_string(index=False))


def wave3(data):
    b = pd.read_csv(R / "benign_wave3" / "v221.csv")
    b = b[b.role == "CONF3"]
    fp, n = int((b.decision == "SUSPICIOUS").sum()), len(b)
    lo, hi = cp(fp, n)
    out = {"WthreeN": f"{n:,}".replace(",", "{,}"), "WthreeNsrc": str(b.source.nunique()), "WthreeFP": str(fp),
           "WthreeFPR": fmt(100 * fp / n), "WthreeFPRCI": f"{fmt(lo)}--{fmt(hi)}",
           "WthreeAbst": str(int((b.decision == "INDETERMINATE").sum()))}
    # clusters = producers: camera model (Commons), zip thread (Govdocs1), uploaded item (Internet Archive)
    idx = pd.read_csv(REPO / "manifests/corpora/index_wave3.csv")[["sha256", "relpath"]]
    b = b.merge(idx, on="sha256", how="left")
    def cluster(rel):
        parts = str(rel).split("/")
        return "/".join(parts[:2]) if parts[0] == "w3_commons" else "/".join(parts[:3])
    b["cluster"] = b.relpath.map(cluster)
    out["WthreeNclusters"] = str(b.cluster.nunique())
    g = b.groupby("cluster").agg(n=("decision", "size"), fp=("decision", lambda x: int((x == "SUSPICIOUS").sum())))
    rng = np.random.default_rng(1)
    bs = [100 * g.fp.values[i].sum() / g.n.values[i].sum() for i in (rng.integers(0, len(g), len(g)) for _ in range(10000))]
    out["WthreeBoot"] = f"{fmt(np.percentile(bs, 2.5))}--{fmt(np.percentile(bs, 97.5))}"
    big = g[g.n >= 20]                                     # worst producer among those with >= 20 files
    w = (big.fp / big.n).idxmax() if len(big) else (g.fp / g.n).idxmax(); out["WthreeWorst"] = w.replace("_", "\\_"); out["WthreeWorstFPR"] = fmt(100 * g.fp[w] / g.n[w])
    for src, x in b.groupby("source"):
        k = {"w3_govdocs": "Govdocs", "w3_commons": "Commons", "w3_archive": "Archive"}.get(src, "Other")
        out[f"WthreeN{k}"] = f"{len(x):,}".replace(",", "{,}")
        out[f"WthreeFPR{k}"] = fmt(100 * (x.decision == "SUSPICIOUS").mean())
    for fm, x in b.groupby("format"):
        k = fm.title().replace("Mp4", "MpFour")
        out[f"WthreeN{k}"] = f"{len(x):,}".replace(",", "{,}")
        out[f"WthreeFPR{k}"] = fmt(100 * (x.decision == "SUSPICIOUS").mean())
    p3 = Path(data) / "PAIRED3" / "hcds_v221.csv"
    if p3.exists():
        a = pd.read_csv(p3); a = a[a.label == 1]
        t = int((a.decision == "SUSPICIOUS").sum()); lo, hi = cp(t, len(a))
        out.update({"WthreePairN": f"{len(a):,}".replace(",", "{,}"), "WthreeTPR": fmt(100 * t / len(a)),
                    "WthreeTPRCI": f"{fmt(lo)}--{fmt(hi)}", "WthreeMiss": str(int(a.decision.isin(["CLEAN", "LEGITIMATE"]).sum()))})
    (R / "benign_wave3/summary.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["engines", "wave3"])
    ap.add_argument("--data", required=True)
    a = ap.parse_args()
    engines(a.data) if a.what == "engines" else wave3(a.data)
