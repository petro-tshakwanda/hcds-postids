#!/usr/bin/env python3
"""Figures 2-4 of the article (benign rates by source, truncated GIFs, adaptive attacks).

  python3 experiments/51_figures.py --out ../manuscript/figs
Reads results/benign/v2.csv and $HCDS_DATA/{TRUNC,ADAPT}/hcds_{v1,v2}.csv (or the copies in
results/campaign/ with HCDS_DATA=results/campaign). IEEE widths: 3.5 in (column), 7.16 in (page).
"""
import argparse
import os
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from scipy.stats import beta  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
D = Path(os.environ.get("HCDS_DATA", REPO / "data"))
R = Path(os.environ.get("HCDS_RESULTS", REPO / "results"))
FMT_ORDER = ["PDF", "WEBP", "HEIF", "GIF", "PNG", "JPEG"]
COLORS = {"JPEG": "#2166ac", "PNG": "#1b9e77", "GIF": "#7570b3", "WEBP": "#d95f02", "HEIF": "#e7298a", "PDF": "#666666"}
OUTC = {"Admitted (Clean/Legitimate)": "#4472c4", "Abstained (Indeterminate)": "#bfbfbf", "Flagged (Suspicious)": "#ed7d31"}
FLOOR = 0.003   # position of zero-event markers on the log axis (%)

plt.rcParams.update({"font.family": "serif", "font.size": 8, "axes.titlesize": 8, "axes.labelsize": 8,
                     "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7, "axes.spines.top": False,
                     "axes.spines.right": False, "savefig.dpi": 400, "savefig.bbox": "tight",
                     "pdf.fonttype": 42, "ps.fonttype": 42})


def cp(k, n):
    lo = 0.0 if k == 0 else beta.ppf(0.025, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(0.975, k + 1, n - k)
    return lo, hi


def outcome(dec):
    n = len(dec)
    return {"Admitted (Clean/Legitimate)": 100 * dec.isin(["CLEAN", "LEGITIMATE"]).sum() / n,
            "Abstained (Indeterminate)": 100 * (dec == "INDETERMINATE").sum() / n,
            "Flagged (Suspicious)": 100 * (dec == "SUSPICIOUS").sum() / n}


def fig_sources(out):
    b = pd.read_csv(R / "benign" / "v2.csv")
    b = b[b.role == "CONF"]
    g = b.groupby(["source", "format"]).agg(n=("decision", "size"), fp=("decision", lambda d: (d == "SUSPICIOUS").sum()),
                                            ab=("decision", lambda d: (d == "INDETERMINATE").sum())).reset_index()
    g = g[g.n >= 50]
    rows = []
    for fm in FMT_ORDER:
        gf = g[g.format == fm]
        ev = gf[(gf.fp > 0) | (gf.ab > 0)].sort_values("n")
        zero = gf[(gf.fp == 0) & (gf.ab == 0)]
        if len(zero):
            fn = {"WEBP": "WebP"}.get(fm, fm)
            rows.append(dict(lab=f"{len(zero)} other {fn} source{'s' if len(zero) > 1 else ''} (n={zero.n.sum():,})",
                             format=fm, n=zero.n.sum(), fp=0, ab=0))
        for r in ev.itertuples():
            nm = r.source.replace("cam_metadata_extractor", "camera corpus")
            for pre in ("gen_", "jpg_", "png_", "gif_", "webp_", "pdf_"):
                nm = nm.replace(pre, "")
            rows.append(dict(lab=f"{nm.replace('_', ' ')} ({fm}, n={r.n:,})", format=fm, n=r.n, fp=r.fp, ab=r.ab))
    G = pd.DataFrame(rows)
    fig, axes = plt.subplots(1, 2, figsize=(6.3, 4.0), sharey=True, gridspec_kw={"wspace": 0.06})
    for ax, col, title in ((axes[0], "fp", "False positives"), (axes[1], "ab", "Abstentions")):
        for i, r in enumerate(G.itertuples()):
            k, n = getattr(r, col), r.n
            lo, hi = cp(k, n)
            ax.plot([max(100 * lo, FLOOR), 100 * hi], [i, i], color=COLORS[r.format], lw=1)
            if k == 0:
                ax.plot(FLOOR, i, marker="o", mfc="white", mec=COLORS[r.format], ms=4, zorder=3)
            else:
                ax.plot(100 * k / n, i, marker="o", color=COLORS[r.format], ms=4, zorder=3)
        ax.set_xscale("log"); ax.set_xlim(FLOOR * 0.7, 100)
        ax.set_xticks([FLOOR, 0.01, 0.1, 1, 10, 100]); ax.set_xticklabels(["0", "0.01", "0.1", "1", "10", "100"])
        ax.set_title(title + " on benign files (v2)", loc="left"); ax.set_xlabel("Rate (%), log scale")
    axes[0].set_yticks(range(len(G))); axes[0].set_yticklabels(G.lab); axes[0].set_ylim(-0.7, len(G) - 0.3)
    fig.savefig(out / "fig_benign_by_source.png"); plt.close(fig)
    print("fig_benign_by_source:", len(G), "rows, n =", int(G.n.sum()))


def fig_truncation(out):
    bars, labs = [], []
    for kind, label in (("0", "Benign cut"), ("1", "Cut + append")):
        for pol in ("v1", "v2"):
            t = pd.read_csv(D / "TRUNC" / f"hcds_{pol}.csv", dtype={"label": str})
            x = t[(t.format == "GIF") & (t.label.astype(str) == kind)]
            bars.append(outcome(x.decision)); labs.append(f"{label}, {pol}")
    fig, ax = plt.subplots(figsize=(2.95, 2.0))
    left = np.zeros(4)
    for cname, col in OUTC.items():
        vals = np.array([b[cname] for b in bars])
        ax.barh(range(4), vals, left=left, color=col, label=cname.split(" (")[0], height=0.62); left += vals
    ax.set_yticks(range(4)); ax.set_yticklabels(labs); ax.invert_yaxis(); ax.set_xlim(0, 100)
    ax.set_xticks([0, 25, 50, 75, 100]); ax.set_xlabel(f"Share of GIF objects (%), n = {len(x):,} each")
    ax.legend(loc="upper center", bbox_to_anchor=(0.3, -0.32), ncol=3, frameon=False, columnspacing=0.8, handlelength=1.0)
    fig.savefig(out / "fig_truncation.png"); plt.close(fig)
    print("fig_truncation:", labs)


def fig_adaptive(out):
    names = {"A2_GIF_PAD": "A2 GIF padding code", "A2_JPEG_MICRO": "A2 JPEG micro-trailer code",
             "A2_PDF_PAD": "A2 PDF padding code", "A3_MP_SHALLOW": "A3 Motion Photo, empty track",
             "A3_MP_DEEP": "A3 Motion Photo, forged track", "A4_PDF_FAKEEOF": "A4 PDF forged %%EOF",
             "A4_PDF_UPDATE": "A4 PDF incremental update", "A5_HEIF_FREE": "A5 HEIF free box",
             "A7_INBAND": "A7 in-band chunk/segment", "A8_ABSTAIN": "A8 abstention induction"}
    order = list(names)
    fig, axes = plt.subplots(1, 2, figsize=(6.2, 2.9), sharey=True, gridspec_kw={"wspace": 0.08})
    for ax, pol in zip(axes, ("v1", "v2")):
        a = pd.read_csv(D / "ADAPT" / f"hcds_{pol}.csv")
        vals = [outcome(a[a.content_type == c].decision) for c in order]
        left = np.zeros(len(order))
        for cname, col in OUTC.items():
            v = np.array([x[cname] for x in vals])
            ax.barh(range(len(order)), v, left=left, color=col, height=0.62, label=cname.split(" (")[0]); left += v
        ax.set_xlim(0, 100); ax.set_xticks([0, 25, 50, 75, 100])
        ax.set_xticklabels(["0", "25", "50", "75", ""] if pol == "v1" else ["0", "25", "50", "75", "100"])
        ax.set_xlabel("Share of attack objects (%)"); ax.set_title(f"Policy {pol}", loc="left")
    axes[0].set_yticks(range(len(order)))
    axes[0].set_yticklabels([f"{names[c]} ({(a.content_type == c).sum()})" for c in order]); axes[0].invert_yaxis()
    axes[1].legend(loc="upper center", bbox_to_anchor=(-0.05, -0.22), ncol=3, frameon=False)
    fig.savefig(out / "fig_adaptive.png"); plt.close(fig)
    print("fig_adaptive: done")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(REPO.parent / "manuscript" / "figs"))
    out = Path(ap.parse_args().out); out.mkdir(parents=True, exist_ok=True)
    fig_sources(out); fig_truncation(out); fig_adaptive(out)
