#!/usr/bin/env python3
"""Metrics and inference (manuscript Section VII-A5 and VII-C5).

For every decision column of composed.csv (or baselines.csv):
  TPR, literal FPR, strict benign error, PCR, decision coverage, with exact
  Clopper-Pearson 95 % CIs; strata by format / content type / payload size.
Paired comparisons (method vs reference) on the carrier_id unit:
  * difference in TPR / PCR / strict benign error with a 10,000-replicate
    carrier-cluster bootstrap 95 % percentile CI;
  * exact McNemar test on PCR discordances, Holm-corrected across comparisons.
False-negative recovery R_FN^(m) over attacks with native decision N.
Output: $HCDS_DATA/<cohort>/stats/*.csv and a printed summary.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import random
from collections import defaultdict

from scipy.stats import beta, binomtest

from common import ROOT, SEED, read_csv, write_csv


def cp(k, n, a=0.05):
    if n == 0:
        return float("nan"), float("nan")
    lo = 0.0 if k == 0 else beta.ppf(a / 2, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(1 - a / 2, k + 1, n - k)
    return lo, hi


def val(v):
    return int(v) if v in ("0", "1", 0, 1) else v


def pair_table(rows, col):
    """carrier_id -> (benign decision, attack decision)."""
    t = defaultdict(dict)
    for r in rows:
        t[r["carrier_id"]][int(r["label"])] = val(r[col])
    return {c: (d.get(0), d.get(1)) for c, d in t.items() if 0 in d and 1 in d}


def metrics(pairs):
    n = len(pairs)
    tp = sum(a == 1 for _, a in pairs)
    fp = sum(b == 1 for b, _ in pairs)
    berr = sum(b != 0 for b, _ in pairs)
    pc = sum(b == 0 and a == 1 for b, a in pairs)
    nd = sum((b not in (0, 1)) + (a not in (0, 1)) for b, a in pairs)
    return dict(n_pairs=n, TP=tp, FP=fp, benign_err=berr, pair_correct=pc,
                TPR=tp / n, FPR=fp / n, BER=berr / n, PCR=pc / n, coverage=1 - nd / (2 * n))


def fmt_ci(k, n):
    lo, hi = cp(k, n)
    return f"{100*k/n:.4f} [{100*lo:.4f}, {100*hi:.4f}]"


def holm(ps):
    order = sorted(range(len(ps)), key=lambda i: ps[i])
    adj, run = [0.0] * len(ps), 0.0
    for r, i in enumerate(order):
        run = max(run, min(1.0, (len(ps) - r) * ps[i]))
        adj[i] = run
    return adj


def bootstrap_diff(pa, pb, stat, B, seed):
    keys = list(pa)
    rng = random.Random(seed)
    obs = stat([pa[k] for k in keys]) - stat([pb[k] for k in keys])
    ds = []
    for _ in range(B):
        s = [keys[rng.randrange(len(keys))] for _ in keys]
        ds.append(stat([pa[k] for k in s]) - stat([pb[k] for k in s]))
    ds.sort()
    return obs, ds[int(0.025 * B)], ds[int(0.975 * B) - 1]


ap = argparse.ArgumentParser()
ap.add_argument("--cohort", required=True)
ap.add_argument("--table", default="composed.csv")
ap.add_argument("--methods", nargs="+", default=["HCDS", "MIN_PT", "P1", "P4", "P5"])
ap.add_argument("--reference", default=None, help="method compared against all others")
ap.add_argument("--B", type=int, default=10000)
ap.add_argument("--strata", nargs="*", default=["format", "content_type", "payload_size"])
a = ap.parse_args()
D = ROOT / a.cohort
rows = read_csv(D / a.table)
out = []
P = {}
for m in a.methods:
    pt = pair_table(rows, m)
    P[m] = pt
    k = metrics(list(pt.values()))
    k["method"], k["stratum"] = m, "ALL"
    out.append(k)
    print(f"{m:14s} TPR {fmt_ci(k['TP'], k['n_pairs'])}  FPR {fmt_ci(k['FP'], k['n_pairs'])}  "
          f"PCR {fmt_ci(k['pair_correct'], k['n_pairs'])}  cov {100*k['coverage']:.3f}")
    # strata: attack-side attributes come from the attack row of each pair
    attr = {r["carrier_id"]: r for r in rows if r["label"] == "1"}
    for s in a.strata:
        groups = defaultdict(list)
        for c, d in pt.items():
            groups[attr[c][s]].append(d)
        for g, ds in sorted(groups.items()):
            k = metrics(ds)
            k["method"], k["stratum"] = m, f"{s}={g}"
            out.append(k)
write_csv(D / "stats" / f"metrics_{a.table.split('.')[0]}.csv", out,
          ["method", "stratum", "n_pairs", "TP", "FP", "benign_err", "pair_correct",
           "TPR", "FPR", "BER", "PCR", "coverage"])

# false-negative recovery for every native engine column present
for m in ("snort", "suricata", "zeek", "clamav"):
    nc = f"NATIVE_{m}"
    if nc in rows[0]:
        fn = [r for r in rows if r["label"] == "1" and r[nc] == "0"]
        rec = sum(r["HCDS"] == "1" for r in fn)
        if fn:
            print(f"R_FN[{m}] = {rec}/{len(fn)} = {fmt_ci(rec, len(fn))}")

if a.reference:
    comps, ps = [], []
    for m in a.methods:
        if m == a.reference:
            continue
        pa, pb = P[a.reference], P[m]
        common_keys = set(pa) & set(pb)
        pa = {k: pa[k] for k in common_keys}
        pb = {k: pb[k] for k in common_keys}
        ok = lambda d: d[0] == 0 and d[1] == 1
        b10 = sum(ok(pa[k]) and not ok(pb[k]) for k in common_keys)
        b01 = sum(ok(pb[k]) and not ok(pa[k]) for k in common_keys)
        p = binomtest(b10, b10 + b01, 0.5).pvalue if b10 + b01 else 1.0
        stats = {}
        for name, f in (("dPCR", lambda L: sum(ok(d) for d in L) / len(L)),
                        ("dTPR", lambda L: sum(d[1] == 1 for d in L) / len(L)),
                        ("dBER", lambda L: sum(d[0] != 0 for d in L) / len(L))):
            stats[name] = bootstrap_diff(pa, pb, f, a.B, SEED)
        comps.append({"reference": a.reference, "method": m, "b10": b10, "b01": b01, "p_exact": float(p),
                      **{f"{k}": f"{100*v[0]:.3f} [{100*v[1]:.3f}, {100*v[2]:.3f}]" for k, v in stats.items()}})
        ps.append(p)
    for c, ph in zip(comps, holm(ps)):
        c["p_holm"] = float(ph)
        print(c)
    if comps:
        write_csv(D / "stats" / "paired_comparisons.csv", comps)
