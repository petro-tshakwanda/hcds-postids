#!/usr/bin/env python3
"""Calibrated M/G/1 capacity projection (Pollaczek-Khinchine), manuscript Eqs. (mg1_*).

W(l) = S_cal + l E[S^2]_cal / (2 (1 - l/mu)),  E[S^2]_cal = (1 + Cs^2) S_cal^2,
S_cal = 1/mu_eff. lambda_max(W_SLA) = sup{l < mu : W(l) <= W_SLA}.
By default the manuscript's calibrated parameters (Table VIII) are used, so the
script reproduces Table IX exactly; with --cost it recalibrates from your own
31_cost_bench.py output (mu_eff = measured throughput, Cs^2 from service times).
"""
import argparse
import csv

from scipy.optimize import brentq

PAPER = {  # method: (mu_eff objects/s, Cs^2)
    "HCD-S": (118.217, 9.752), "ExifTool": (15.864, 14.024), "Binwalk-Def.": (73.206, 1.852),
    "Binwalk-Exh.": (69.948, 3.357), "Native val.": (47.522, 4.756)}

ap = argparse.ArgumentParser()
ap.add_argument("--cost", help="stats/cost.csv from 31_cost_bench.py")
ap.add_argument("--sla-ms", nargs="+", type=float, default=[100, 250])
a = ap.parse_args()
params = PAPER
if a.cost:
    with open(a.cost) as fh:
        params = {r["method"]: (float(r["throughput_obj_s"]), float(r["cs2"]))
                  for r in csv.DictReader(fh) if r.get("regime", "COST-B") == "COST-B"}


def lam_max(mu, cs2, w):
    s = 1 / mu
    es2 = (1 + cs2) * s * s
    W = lambda l: s + l * es2 / (2 * (1 - l / mu))
    if W(0) > w:
        return 0.0
    return brentq(lambda l: W(l) - w, 0.0, mu * (1 - 1e-12))


print("method".ljust(14), *(f"{w:.0f} ms".rjust(10) for w in a.sla_ms))
for m, (mu, cs2) in params.items():
    print(m.ljust(14), *(f"{lam_max(mu, cs2, w / 1e3):10.3f}" for w in a.sla_ms))
