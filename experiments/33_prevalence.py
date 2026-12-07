#!/usr/bin/env python3
"""Low-prevalence projection (manuscript Eqs. (postids_expected_counts)-(postids_ppv_threshold)).

Inputs are counts: TP/attacks from VALIDATION-F, FP/benign from VALIDATION-D.
Defaults are the manuscript's counts, so the script reproduces Table XIII and
the PPV values quoted in the text. Conservative scenario = exact lower 95 %
bound on TPR with exact upper 95 % bound on FPR.
"""
import argparse

from scipy.stats import beta


def cp(k, n):
    lo = 0.0 if k == 0 else beta.ppf(0.025, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(0.975, k + 1, n - k)
    return lo, hi


ap = argparse.ArgumentParser()
ap.add_argument("--tp", type=int, default=4800)
ap.add_argument("--n-attack", type=int, default=4800)
ap.add_argument("--backgrounds", nargs="+",
                default=["VALIDATION-D:2815:300000", "SUN397:2758:106142", "Excl.SUN397:57:193858"])
a = ap.parse_args()
t = a.tp / a.n_attack
t_lo = cp(a.tp, a.n_attack)[0]
print(f"TPR = {t:.6f} (lower 95% bound {t_lo:.6f})")
for bg in a.backgrounds:
    name, fp, n = bg.split(":")
    f = int(fp) / int(n)
    f_hi = cp(int(fp), int(n))[1]
    pstar, pstar_c = f / (t + f), f_hi / (t_lo + f_hi)
    print(f"\n[{name}] FPR = {100*f:.4f}%  break-even pi* = {100*pstar:.4f}% (conservative {100*pstar_c:.4f}%)")
    for pi in (1e-1, 1e-2, 1e-3, 1e-4, 5e-6):
        ppv = t * pi / (t * pi + f * (1 - pi))
        print(f"  pi={100*pi:<8g}%  PPV={100*ppv:7.3f}%  FP per TP={f*(1-pi)/(t*pi):10.3f}  "
              f"E[FP] per 1e6={1e6*(1-pi)*f:9.1f}")
    for q in (0.5, 0.9, 0.95, 0.99):
        print(f"  prevalence for PPV>={q:.2f}: {100*q*f/(t*(1-q)+q*f):.4f}%")
