#!/usr/bin/env python3
"""Tables and numbers added in release 2.3 (answer to the co-author review).

  python3 experiments/50b_report_v23.py --out ../manuscript
Reads results/{robust,limits,fuzz,validators}/ and $HCDS_DATA/PDET, and, when present,
results/engines_full/ (engines with full rule sets) and results/benign_wave3/ (third wave).
Writes <out>/tables/tab_v23_*.tex and <out>/numbers_v23.tex. Every result that is not yet
available sets a LaTeX switch to false (\\fullrulesfalse, \\wavethreefalse), and the manuscript
then states the limitation instead of a number: no placeholder ever reaches the PDF.
"""
import argparse
import json
import os
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import beta

REPO = Path(__file__).resolve().parents[1]
D = Path(os.environ.get("HCDS_DATA") or REPO / "data")
R = Path(os.environ.get("HCDS_RESULTS") or REPO / "results")
FMT = ["JPEG", "PNG", "GIF", "WEBP", "HEIF", "PDF", "TIFF", "MP4"]
FN = {"WEBP": "WebP"}
TN = {"qpdf": "Qpdf", "jhove": "Jhove", "tiffinfo": "Tiffinfo", "mp4box": "MpFourBox"}
M: dict[str, str] = {}
SW: dict[str, bool] = {}


def cp(k, n):
    lo = 0.0 if k == 0 else beta.ppf(0.025, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(0.975, k + 1, n - k)
    return 100 * lo, 100 * hi


def f(x, d=2):
    return "--" if x is None or (isinstance(x, float) and np.isnan(x)) else f"{x:,.{d}f}".replace(",", "{,}")


def n(x):
    return f"{int(x):,}".replace(",", "{,}")


def mac(k, v):
    M[k] = v


def table(name, header, rows, caption, label, colspec, wide=False, note=None):
    env = "table*" if wide else "table"
    width = "\\textwidth" if wide else "\\columnwidth"
    L = [f"\\begin{{{env}}}[t]", "\\centering", f"\\caption{{{caption}}}", f"\\label{{{label}}}",
         "\\scriptsize", "\\setlength{\\tabcolsep}{1.8pt}", "\\renewcommand{\\arraystretch}{1.08}",
         f"\\begin{{tabular*}}{{{width}}}{{@{{\\extracolsep{{\\fill}}}}{colspec}}}", "\\toprule",
         " & ".join(header) + " \\\\", "\\midrule"]
    for r in rows:
        L.append("\\midrule" if r == "MID" else " & ".join(str(c) for c in r) + " \\\\")
    L += ["\\bottomrule", "\\end{tabular*}"]
    if note:
        L.append(f"\\par\\vspace{{2pt}}\\parbox{{{width}}}{{\\raggedright {note}}}")
    L += [f"\\end{{{env}}}", ""]
    (OUT / "tables" / f"{name}.tex").write_text("\n".join(L))


# ------------------------------------------------------------------ policy x format (one final policy)
def policy_format():
    P = pd.read_csv(R / "robust/policy_by_format.csv")
    rows = []
    for fm in FMT + ["ALL"]:
        r = [FN.get(fm, fm) if fm != "ALL" else "\\textbf{All}"]
        for pol in ("v2", "v22", "v221"):
            x = P[(P.policy == pol) & (P.format == fm)].iloc[0]
            r += [f(x.tpr, 1), f(x.fpr, 2)]
        x = P[(P.policy == "v221") & (P.format == fm)].iloc[0]
        r += [n(x.n_attack), n(x.n_benign), n(x.attack_abst), f(x.fpr_alert, 2)]
        if fm == "ALL":
            rows.append("MID")
        rows.append(r)
    table("tab_v23_policy_format",
          ["Format", "\\multicolumn{2}{c}{v2}", "\\multicolumn{2}{c}{v2.2}", "\\multicolumn{2}{c}{\\textbf{v2.2.1}}",
           "Att.", "Ben.", "Abst.", "FPR$_\\bot$"],
          [["", "TPR", "FPR", "TPR", "FPR", "TPR", "FPR", "", "", "", ""]] + rows,
          "Every Policy on Every Format (Attacks: PAIRED and PAIRED2; Benign: CONF and Third-Party CONF2), \\%",
          "tab:policyformat", "l rr rr rr rrrr", wide=True,
          note="TPR and FPR in \\%. Att./Ben.: attack and benign objects; Abst.: abstentions on attacks under v2.2.1; "
               "FPR$_\\bot$: FPR of v2.2.1 when every abstention counts as an alert. v2 cannot parse TIFF or MP4 "
               "(it abstains on them). v2.2.1 is the final policy; see Section~\\ref{subsec:final} for its status.")
    for fm in FMT + ["ALL"]:
        x = P[(P.policy == "v221") & (P.format == fm)].iloc[0]
        k = fm.capitalize().replace("Mp4", "MpFour")
        mac(f"FinTPR{k}", f(x.tpr, 2)); mac(f"FinFPR{k}", f(x.fpr, 2))
        mac(f"FinTPRCI{k}", f"{f(x.tpr_lo, 2)}--{f(x.tpr_hi, 2)}"); mac(f"FinAbst{k}", n(x.attack_abst))
        mac(f"FinNatt{k}", n(x.n_attack)); mac(f"FinNben{k}", n(x.n_benign)); mac(f"FinFPRalert{k}", f(x.fpr_alert, 2))
        mac(f"FinTPRalert{k}", f(x.tpr_alert, 2))
    for pol in ("v2", "v22"):
        x = P[(P.policy == pol) & (P.format == "ALL")].iloc[0]
        mac(f"Pol{pol.replace('2', 'Two')}TPRAll", f(x.tpr, 2))
    x = P[(P.policy == "v22") & (P.format == "MP4")].iloc[0]; mac("PolvTwoTwoTPRMpFour", f(x.tpr, 2))
    x = P[(P.policy == "v22") & (P.format == "HEIF")].iloc[0]; mac("PolvTwoTwoTPRHeif", f(x.tpr, 2))


# ------------------------------------------------------------------ specificity per source
def robust_fpr():
    S = pd.read_csv(R / "robust/fpr_summary.csv")
    B = pd.read_csv(R / "robust/fpr_by_source.csv")
    name = {"w1_CONF": "Wave 1, CONF", "w2_CONF2_third": "Wave 2, third-party", "w2_CONF2_gen": "Wave 2, generated",
            "w2_CONF2_all": "Wave 2, all"}
    rows = []
    for st in ("w1_CONF", "w2_CONF2_third", "w2_CONF2_gen"):
        for pol in ("v2", "v221"):
            x = S[(S.policy == pol) & (S.set == st)].iloc[0]
            worst = "--" if x.worst_fp == 0 else f"{x.worst_source.replace('_', '\\_')} {f(x.worst_fpr, 1)}"
            rows.append([name[st] if pol == "v2" else "", "v2" if pol == "v2" else "v2.2.1", n(x.files), n(x.sources),
                         n(x.fp), f(x.fpr, 3), f"{f(x.cp_lo, 3)}--{f(x.cp_hi, 3)}", f"{f(x.boot_lo, 3)}--{f(x.boot_hi, 3)}",
                         f"{f(x.loso_min, 3)}--{f(x.loso_max, 3)}", worst, f(x.fpr_alert, 2)])
    table("tab_v23_fpr_sources",
          ["Set", "Policy", "Files", "Src.", "FP", "FPR", "File CI", "Source CI", "LOSO", "Worst source (FPR)", "FPR$_\\bot$"],
          rows, "Benign False-Positive Rate With File-Level and Source-Level Uncertainty, \\%", "tab:fprsrc",
          "llrrrrrrrlr", wide=True,
          note="File CI: exact Clopper--Pearson interval treating files as independent. Source CI: percentile interval of "
               "a bootstrap that resamples whole sources (10{,}000 draws). LOSO: range of the FPR when one source is left "
               "out. Worst source: highest FPR among sources with at least one false positive. FPR$_\\bot$: abstentions "
               "counted as alerts. Generated: files written by Pillow and FFmpeg for this study.")
    for st, k in (("w1_CONF", "One"), ("w2_CONF2_third", "Third"), ("w2_CONF2_gen", "Gen"), ("w2_CONF2_all", "TwoAll")):
        for pol in ("v2", "v221"):
            x = S[(S.policy == pol) & (S.set == st)].iloc[0]; p = "vTwo" if pol == "v2" else "Fin"
            mac(f"Src{p}{k}FP", n(x.fp)); mac(f"Src{p}{k}FPR", f(x.fpr, 3 if k == "One" else 2))
            mac(f"Src{p}{k}N", n(x.files)); mac(f"Src{p}{k}Nsrc", n(x.sources))
            mac(f"Src{p}{k}CI", f"{f(x.cp_lo, 3 if k == 'One' else 2)}--{f(x.cp_hi, 3 if k == 'One' else 2)}")
            mac(f"Src{p}{k}Boot", f"{f(x.boot_lo, 3 if k == 'One' else 2)}--{f(x.boot_hi, 3 if k == 'One' else 2)}")
            mac(f"Src{p}{k}LOSO", f"{f(x.loso_min, 3 if k == 'One' else 2)}--{f(x.loso_max, 3 if k == 'One' else 2)}")
            mac(f"Src{p}{k}Worst", x.worst_source.replace("_", "\\_") if x.worst_fp else "--")
            mac(f"Src{p}{k}WorstFPR", f(x.worst_fpr, 2)); mac(f"Src{p}{k}WorstN", n(x.worst_n)); mac(f"Src{p}{k}WorstFP", n(x.worst_fp))
            mac(f"Src{p}{k}TopTwo", n(x.top2_fp)); mac(f"Src{p}{k}Alert", f(x.fpr_alert, 2))
    # camera corpus alone (deployment class with its own threshold)
    for pol, p in (("v2", "vTwo"), ("v221", "Fin")):
        c = B[(B.policy == pol) & (B.source == "cam_metadata_extractor") & (B.wave == "w1")].iloc[0]
        mac(f"Cam{p}FPR", f(c.fpr, 2)); mac(f"Cam{p}FP", n(c.fp)); mac(f"Cam{p}N", n(c.n))
        mac(f"Cam{p}CI", f"{f(c.ci_lo, 2)}--{f(c.ci_hi, 2)}"); mac(f"Cam{p}Abst", n(c.abst)); mac(f"Cam{p}Alert", f(c.fpr_alert, 2))
    W2 = B[(B.policy == "v221") & (B.wave == "w2")]
    mac("WtwoThirdSrcWithFP", n((W2[W2.producer != "generated"].fp > 0).sum()))


# ------------------------------------------------------------------ paired tests
def paired_tests():
    T = pd.read_csv(R / "robust/paired_tests.csv")
    T = T[T.metric.isin(["TPR", "FPR"])]
    nm = {"v1": "v1", "v2": "v2", "v21c": "v2.1c", "v22": "v2.2", "v221": "v2.2.1"}
    rows = []
    for _, x in T.iterrows():
        p = x.p_holm
        ps = "$<10^{-300}$" if p == 0 else ("$<0.001$" if p < 1e-3 else f(p, 3))
        rows.append([x.cohort, f"{nm[x.a]}$\\to${nm[x.b]}", x.metric, n(x.only_b), n(x.only_a),
                     f"{x.diff_pp:+.2f}", f"{f(x.diff_lo, 2)}--{f(x.diff_hi, 2)}", f(x.cohen_h, 2), ps])
    table("tab_v23_paired", ["Cohort", "Change", "Metric", "$b$", "$c$", "$\\Delta$ (pp)", "Cluster CI", "$h$", "$p_{\\mathrm{Holm}}$"],
          rows, "Paired Comparisons of Policies (Exact McNemar, Holm Correction)", "tab:paired_tests", "lllrrrrrr",
          note="$b$, $c$: discordant pairs (only the later, only the earlier policy flags). $\\Delta$: change of the rate "
               "in percentage points, with a 95\\% bootstrap interval that resamples carriers. $h$: Cohen's effect size. "
               "TPR is measured on the appended derivatives, FPR on their carriers. Holm correction over the ten tests.")
    for _, x in T.iterrows():
        k = f"Pt{x.cohort.title().replace('2', 'Two')}{nm[x.a].replace('.', '').replace('v', 'v')}{nm[x.b].replace('.', '')}{x.metric}"
        k = k.replace("1", "One").replace("2", "Two").replace("c", "c")
        mac(k + "Diff", f"{x.diff_pp:+.2f}"); mac(k + "H", f(x.cohen_h, 2))
        mac(k + "P", "<10^{-300}" if x.p_holm == 0 else ("<0.001" if x.p_holm < 1e-3 else f(x.p_holm, 3)))


# ------------------------------------------------------------------ latency CIs
def latency():
    L = pd.read_csv(R / "robust/latency_ci.csv")
    def g(s, q):
        r = L[(L.series == s) & (L.q == q)]
        return None if r.empty else r.iloc[0]
    for s, k in (("HCDS-v2", "Off"),):
        for q in (50, 99):
            r = g(s, q)
            if r is not None:
                mac(f"Lat{k}P{'fifty' if q == 50 else 'nn'}", f(r.ms, 3)); mac(f"Lat{k}P{'fifty' if q == 50 else 'nn'}CI", f"{f(r.lo, 3)}--{f(r.hi, 3)}")
    (R / "robust/latency_series.txt").write_text("\n".join(sorted(L.series.unique())))


# ------------------------------------------------------------------ detectable payloads
def pdet():
    full = R / "campaign_v23_fullrules" / "PDET"
    p = (full if (full / "composed.csv").exists() else D / "PDET") / "hcds_v221.csv"
    if not p.exists():
        SW["pdet"] = False; return
    SW["pdet"] = True
    d = pd.read_csv(p); d["ct"] = d.content_type.fillna("carrier")
    comp = full / "composed.csv"
    eng = None
    if comp.exists():                                   # engines with full rule sets on the same objects
        eng = pd.read_csv(comp, dtype=str, keep_default_na=False)
        eng["ct"] = eng.content_type.replace("", "carrier")
    groups = [("EICAR", "EICAR test string"), ("PE", "PE header stub"), ("R_BASESTART_B64", "Base64 in BaseStart-/-BaseEnd"),
              ("R_B64_AT_FOR_A", "Base64 with `@' for `A'"), ("R_B64_REVERSED", "Reversed Base64"),
              ("R_ZIP_AFTER_IEND", "ZIP archive after IEND"), ("R_JS_AFTER_IEND", "JavaScript after IEND"),
              ("R_PHP_AFTER_EOI", "PHP after EOI"), ("R_SECOND_JPEG", "Second JPEG after EOI"),
              ("CTRL_EICAR", "EICAR alone (control)"), ("CTRL_PE", "PE header alone (control)"), ("carrier", "Carriers (benign)")]
    rows = []
    for ct, lab in groups:
        x = d[d.ct == ct]
        if x.empty:
            continue
        sus, ind = int((x.decision == "SUSPICIOUS").sum()), int((x.decision == "INDETERMINATE").sum())
        r = [lab, n(len(x))]
        if eng is not None:
            e = eng[eng.ct == ct]
            for c in ("NATIVE_snort", "NATIVE_suricata", "NATIVE_clamav"):
                r.append(f(100 * (e[c] == "1").mean(), 1))
            r.append(f(100 * (e[["NATIVE_snort", "NATIVE_suricata", "NATIVE_zeek", "NATIVE_clamav"]] == "1").any(axis=1).mean(), 1))
        r += [f(100 * sus / len(x), 1), n(ind)]
        if ct == "CTRL_EICAR":
            rows.append("MID")
        rows.append(r)
    hdr = ["Payload class", "Objects"] + (["Snort", "Suricata", "ClamAV", "Any engine"] if eng is not None else []) + ["HCD-S", "Abst."]
    table("tab_v23_pdet", hdr, rows,
          "Detectable Payloads and Replicas of Documented Trailer Layouts: Engines With Full Rule Sets and HCD-S v2.2.1, \\% Flagged",
          "tab:pdet", "l" + "r" * (len(hdr) - 1), wide=eng is not None,
          note="Payloads appended to PAIRED carriers of six formats (replicas: JPEG and PNG carriers); replicas reproduce "
               "the layout of published campaigns with inert content (Section~\\ref{subsec:realworld}). Engines: Snort~3 "
               "with the Community rules, Suricata~8 with Emerging Threats Open, ClamAV with the official database "
               "(versions in the package); Zeek raised no alert on any object. Any engine: at least one of the four. "
               "HCD-S: \\sus; Abst.: \\ind\\ by HCD-S. Controls: the payload transferred alone, without a carrier. "
               "On carriers, every flag is a false positive.")
    att = d[(d.label == 1) & ~d.ct.str.startswith("CTRL")]
    mac("PdetN", n(len(att))); mac("PdetSus", n((att.decision == "SUSPICIOUS").sum()))
    mac("PdetRate", f(100 * (att.decision == "SUSPICIOUS").mean(), 2))
    mac("PdetAbst", n((att.decision == "INDETERMINATE").sum()))
    mac("PdetAdm", n(att.decision.isin(["CLEAN", "LEGITIMATE"]).sum()))
    mac("PdetCarriers", n((d.ct == "carrier").sum())); mac("PdetCarrierFP", n(((d.ct == "carrier") & (d.decision == "SUSPICIOUS")).sum()))
    mac("PdetReplicaN", n(att.ct.str.startswith("R_").sum()))
    if eng is not None:
        e = eng[eng.ct == "EICAR"]; mac("PdetClamEicarApp", f(100 * (e.NATIVE_clamav == "1").mean(), 1))
        e = eng[eng.ct == "CTRL_EICAR"]; mac("PdetClamEicarAlone", f(100 * (e.NATIVE_clamav == "1").mean(), 0))
        nonedet = [lab for ct, lab in groups if ct.startswith("R_") and
                   not (eng[eng.ct == ct][["NATIVE_snort", "NATIVE_suricata", "NATIVE_zeek", "NATIVE_clamav"]] == "1").any(axis=1).any()]
        mac("PdetUndetectedClasses", n(len(nonedet)))


# ------------------------------------------------------------------ standard validators
def validators():
    p = R / "validators/summary.csv"
    if not p.exists():
        SW["validators"] = False; return
    SW["validators"] = True
    S = pd.read_csv(p)
    P = pd.read_csv(R / "robust/policy_by_format.csv"); P = P[P.policy == "v221"].set_index("format")
    rows = []
    tools = {"qpdf": "\\texttt{qpdf --check}", "jhove": "JHOVE", "tiffinfo": "\\texttt{tiffinfo}", "mp4box": "MP4Box"}
    for (fm, tool), g in sorted(S.groupby(["format", "tool"]), key=lambda kv: (FMT.index(kv[0][0]), kv[0][1])):
        att = g[(g.label == 1) & g.cohort.isin(["PAIRED", "PAIRED2"])]
        ben = g[(g.label == 0) & g.cohort.str.startswith("BENIGN")]      # CONF + third-party CONF2, as for HCD-S
        ta, tb = int(att.n.sum()), int(ben.n.sum())
        fa, fb, sb = int(att.flagged.sum()), int(ben.flagged.sum()), int(ben.strict.sum())
        h = P.loc[fm]
        rows.append([FN.get(fm, fm), tools.get(tool, tool), n(ta), f(100 * fa / ta, 1), f(h.tpr, 1),
                     n(tb), f(100 * fb / tb, 2), f(100 * sb / tb, 2) if tool == "jhove" else "--", f(h.fpr, 2)])
        k = f"Val{TN[tool]}{fm.title().replace('Mp4', 'MpFour')}"
        mac(k + "TPR", f(100 * fa / ta, 1)); mac(k + "FPR", f(100 * fb / tb, 2)); mac(k + "Strict", f(100 * sb / tb, 2))
    adapt = S[S.cohort.isin(["ADAPT2"]) & (S.label == 1)]
    for tool, g in adapt.groupby("tool"):
        mac(f"Val{TN[tool]}AdaptFlag", f(100 * g.flagged.sum() / g.n.sum(), 1))
    table("tab_v23_validators", ["Format", "Tool", "Appended", "TPR$_t$", "TPR$_H$", "Benign", "FPR$_t$", "Strict$_t$", "FPR$_H$"], rows,
          "Standard Validators and HCD-S v2.2.1 on the Same Appended and Benign Files", "tab:validators", "llrrrrrrr",
          note="TPR: share of appended files (PAIRED for PDF, PAIRED2 otherwise) that the tool reports as malformed "
               "(JHOVE: not well-formed; MP4Box: an ISO-file diagnostic; \\texttt{tiffinfo}, \\texttt{qpdf}: an error or "
               "warning). FPR: the same on the benign CONF and third-party CONF2 files. Strict: JHOVE reports anything "
               "other than well-formed and valid. Subscript $t$: the tool; $H$: HCD-S v2.2.1 (\\sus), whose TPR covers all appended files of the format (Table~\\ref{tab:policyformat}). Rates in \\%.")


# ------------------------------------------------------------------ limits, sensitivity, queue, P5
def limits():
    base = R / "limits"
    if not (base / "scaling_slopes.csv").exists():
        SW["limits"] = False; return
    SW["limits"] = True
    S = pd.read_csv(base / "scaling_slopes.csv"); C = pd.read_csv(base / "scaling.csv")
    rows = []
    for fm in FMT:
        b = S[(S.format == fm) & (S["mode"] == "body")]; r = S[(S.format == fm) & (S["mode"] == "residue")]
        if b.empty:
            continue
        b, r = b.iloc[0], r.iloc[0] if not r.empty else None
        rows.append([FN.get(fm, fm), f(b.slope, 2), f"{b.max_size / 2**20:,.0f}", f(b.ms_at_max, 0), f(b.mb_per_s, 0),
                     f(b.peak_mib_at_max, 1), f(r.slope, 2) if r is not None else "--", f(r.mb_per_s, 0) if r is not None else "--"])
        mac(f"Lim{fm.title().replace('Mp4', 'MpFour')}Slope", f(b.slope, 2))
    table("tab_v23_scaling", ["Format", "Slope", "Max MiB", "ms", "MiB/s", "Peak MiB", "Slope$_r$", "MiB/s$_r$"], rows,
          "Cost Against File Size (Synthetic Files, Policy v2.2.1, One Core)", "tab:scaling", "lrrrrrrr",
          note="Slope: exponent $b$ of a log--log fit $t\\propto N^b$ over files of 64\\,KiB and more ($b=1$: linear). "
               "Body: the file itself grows; $r$: a 4\\,KiB carrier followed by a growing appended residue. "
               "Peak MiB: peak memory allocated by the adjudicator at the largest size.")
    mac("LimSlopeMax", f(S.slope.max(), 2)); mac("LimSlopeMin", f(S.slope.min(), 2))
    mac("LimMaxMiB", n(round(S.max_size.max() / 2**20)))
    mac("LimMBsMin", f(S[S["mode"] == "body"].mb_per_s.min(), 0))
    pages = C[C["mode"].astype(str).str.startswith("pages=")]
    if not pages.empty:
        last = pages.iloc[-1]; mac("LimTiffPagesDecision", str(last.decision).title()); mac("LimTiffPagesReason", str(last.reason).replace("_", "\\_"))
    # sensitivity
    if (base / "sensitivity.csv").exists():
        T = pd.read_csv(base / "sensitivity.csv"); T = T[T.cohort == "ALL"]
        rows = []
        nm = {"tau_small_inconsistency": "$\\tau$ (bytes)", "max_padding_boxes": "Padding boxes", "jpeg_micro_max": "Micro-trailer $n$"}
        dflt = {"tau_small_inconsistency": 64, "max_padding_boxes": 2, "jpeg_micro_max": 16}
        for _, x in T.iterrows():
            v = x.value if x.value < 2**20 else "$2^{20}$"
            mark = "$^\\ast$" if x.value == dflt[x.constant] else ""
            rows.append([nm[x.constant], f"{v}{mark}", n(x.benign_fp), n(x.benign_abst), n(x.detected), n(x.abstained), n(x.admitted)])
        table("tab_v23_sensitivity", ["Constant", "Value", "Ben. FP", "Ben. \\ind", "Att. \\sus", "Att. \\ind", "Att. adm."], rows,
              "Sensitivity of the Hand-Set Constants (Benign CONF/CONF2 and All Attack Cohorts of the Affected Formats)",
              "tab:sensitivity", "llrrrrr", note="$^\\ast$ value of the final policy. Attacks: PAIRED, PAIRED2, ADAPT and ADAPT2 "
              "objects of the affected formats (HEIF and MP4 for $\\tau$ and padding boxes, JPEG for micro-trailers).")
        for c in nm:
            g = T[T.constant == c]
            mac(f"Sens{c.title().replace('_', '')}FPRange", f"{n(g.benign_fp.min())}--{n(g.benign_fp.max())}")
            mac(f"Sens{c.title().replace('_', '')}AdmRange", f"{n(g.admitted.min())}--{n(g.admitted.max())}")
    if (base / "queue.csv").exists():
        Q = pd.read_csv(base / "queue.csv")
        q = Q[(Q.workers == 2) & (Q.rho == 1.2) & (Q.queue_bound.astype(str) == "64")]
        if not q.empty:
            mac("QueueOverflowTwoOneTwo", f(q.iloc[0].overflow_share, 1)); mac("QueuePnnTwoOneTwo", f(q.iloc[0].p99_ms, 1))
        q = Q[(Q.workers == 2) & (Q.rho == 0.9) & (Q.queue_bound.astype(str) == "64")]
        if not q.empty:
            mac("QueueOverflowTwoNine", f(q.iloc[0].overflow_share, 2)); mac("QueuePnnTwoNine", f(q.iloc[0].p99_ms, 2))
        q = Q[(Q.workers == 2) & (Q.rho == 1.2) & (Q.queue_bound.astype(str) == "none")]
        if not q.empty:
            mac("QueuePnnTwoOneTwoNone", f(q.iloc[0].p99_ms / 1000, 1))
        mu = Q[Q.workers == 1].objects_per_s.max() / Q[Q.workers == 1].rho.max()
        mac("QueueMuOne", n(round(mu)))
        rows = []
        for _, x in Q[Q.workers.isin([1, 2, 4])].iterrows():
            rows.append([n(x.workers), f(x.rho, 2), str(x.queue_bound), str(x.deadline_ms if x.deadline_ms == "none" else f(float(x.deadline_ms), 0)),
                         f(x.objects_per_s, 0), f(x.overflow_share, 2), f(x.p50_ms, 2), f(x.p99_ms, 1)])
        table("tab_v23_queue", ["Workers", "Load $\\rho$", "Bound", "Deadline ms", "Objects/s", "Over bound \\%", "P50 ms", "P99 ms"],
              rows, "Overload Simulation of the Adjudication Queue (FCFS, Measured Service Times)", "tab:queue", "rrrrrrrr",
              note="Objects that exceed the queue bound or would start after the deadline are handled by the overload "
                   "policy (fail-closed: held or blocked and reported as \\ind; fail-open: forwarded unadjudicated). "
                   "Delays are those of adjudicated objects.")
    if (base / "p5_value.csv").exists():
        P5 = pd.read_csv(base / "p5_value.csv")
        mac("PfiveCpuAtOnePct", f(P5[P5.native_alert_rate == 0.01].cpu_saved_share.iloc[0], 0))


# ------------------------------------------------------------------ fuzzing
def fuzz():
    p = R / "fuzz/fuzz_v221.csv"
    if not p.exists():
        SW["fuzz"] = False; return
    SW["fuzz"] = True
    F = pd.read_csv(p)
    rows = [[FN.get(x.format, x.format), n(x.inputs), n(x.errors), n(x.slow), n(x.nondet), f(x.max_ms, 1), f(x.max_ms_per_mb, 1)]
            for x in F.itertuples()]
    table("tab_v23_fuzz", ["Format", "Inputs", "Errors", "Slow", "Non-det.", "Max ms", "Max ms/MiB"], rows,
          "Mutation Fuzzing of the Final Implementation (Policy v2.2.1)", "tab:fuzz", "lrrrrrr",
          note="Inputs mutate benign seeds of each format with nine operators (bit flips, byte runs, length-field "
               "overwrites, truncation, duplication and splicing). Errors: exceptions or status other than OK. Slow: more "
               "than $\\max(250\\,\\mathrm{ms},250\\,\\mathrm{ms/MiB})$. Non-det.: different decision on re-run (1\\% sample).")
    mac("FuzzN", n(F.inputs.sum())); mac("FuzzPerFormat", n(F.inputs.min()))
    mac("FuzzFail", n(F.errors.sum() + F.slow.sum() + F.nondet.sum())); mac("FuzzMaxMs", f(F.max_ms.max(), 1))
    reg = list((REPO / "tests/fuzz_regressions").glob("*.bin"))
    mac("FuzzRegressions", n(len(reg)))


# ------------------------------------------------------------------ laptop results (optional)
def engines_full():
    p = R / "engines_full" / "engine_numbers.json"
    SW["fullrules"] = p.exists()
    if not p.exists():
        return
    M.update(json.loads(p.read_text()))
    E = pd.read_csv(R / "engines_full" / "engines_full.csv")
    nm = {"snort": "Snort~3", "suricata": "Suricata~8", "zeek": "Zeek~8", "clamav": "ClamAV", "any": "Any engine"}
    rows = []
    for coh in ("PDET", "PAIRED"):
        if coh == "PAIRED":
            rows.append("MID")
        for x in E[E.cohort == coh].itertuples():
            rows.append([coh if x.engine == "snort" else "", nm[x.engine], f(x.tpr0, 2), f(x.fpr0, 3), n(x.native_neg),
                         f(x.rfn, 2), f"{f(x.rfn_lo, 2)}--{f(x.rfn_hi, 2)}", f(x.tpr_post, 2), f(x.fpr_post, 3)])
    table("tab_v23_engines_full", ["Cohort", "Engine", "TPR$_0$", "FPR$_0$", "Misses", "$R_{\\mathrm{FN}}$", "95\\% CI",
                                    "TPR$_{\\mathrm{Post}}$", "FPR$_{\\mathrm{Post}}$"], rows,
          "Engines With Full Rule Sets and the Post-IDS Composition With HCD-S v2.2.1, \\%", "tab:enginesfull",
          "llrrrrrrr", wide=True,
          note="TPR$_0$, FPR$_0$: the engine alone. Misses: appended objects the engine did not flag. $R_{\\mathrm{FN}}$: "
               "share of those misses that HCD-S flagged, i.e.\\ recovery measured against the engine's own sensitivity. "
               "TPR$_{\\mathrm{Post}}$, FPR$_{\\mathrm{Post}}$: engine followed by HCD-S, Eq.~\\eqref{eq:dpost}. "
               "Benign: the carriers of the cohort and the BG background. Rule snapshot of 12 December 2026: Snort Community "
               "4{,}045 rules, ET Open 53{,}737 rules, ClamAV database 28209.")
    for x in E.itertuples():
        k = f"Full{x.cohort.title()}{x.engine.title()}"
        mac(k + "TPR", f(x.tpr0, 2)); mac(k + "RFN", f(x.rfn, 2))


def wave3():
    p = R / "benign_wave3" / "summary.json"
    SW["wavethree"] = p.exists()
    if not p.exists():
        return
    M.update(json.loads(p.read_text()))
    b = pd.read_csv(R / "benign_wave3" / "v221.csv"); b = b[b.role == "CONF3"]
    idx = pd.read_csv(REPO / "manifests/corpora/index_wave3.csv")[["sha256", "relpath"]]
    b = b.merge(idx, on="sha256", how="left")
    src = {"w3_govdocs": "Govdocs1", "w3_commons": "Commons cameras", "w3_archive": "Archive uploads"}
    rows = []
    for (s_, fm), x in b.groupby(["source", "format"]):
        fp = int((x.decision == "SUSPICIOUS").sum()); lo, hi = cp(fp, len(x))
        rows.append([src[s_], FN.get(fm, fm), n(len(x)), n(fp), f(100 * fp / len(x), 2), f"{f(lo, 2)}--{f(hi, 2)}",
                     n((x.decision == "INDETERMINATE").sum()), n((x.decision == "LEGITIMATE").sum())])
    fp = int((b.decision == "SUSPICIOUS").sum()); lo, hi = cp(fp, len(b))
    rows += ["MID", ["\\textbf{All}", "", n(len(b)), n(fp), f(100 * fp / len(b), 2), f"{f(lo, 2)}--{f(hi, 2)}",
                     n((b.decision == "INDETERMINATE").sum()), n((b.decision == "LEGITIMATE").sum())]]
    table("tab_v23_wave3", ["Producers", "Format", "Files", "FP", "FPR \\%", "95\\% CI", "Abst.", "Leg."], rows,
          "Third Wave: Frozen Policy v2.2.1 on Producers Not Used Before (Benign Files)", "tab:wave3", "llrrrrrr",
          note="Pre-registered wave (Section~\\ref{subsec:wave3protocol}): ten Govdocs1 threads, 40 originals of each of "
               "16 camera models from Wikimedia Commons, and original MP4 and TIFF uploads to the Internet Archive, "
               "deduplicated against earlier waves. Abst.: \\ind; Leg.: \\leg.")
    # camera models (supplement)
    c = b[b.source == "w3_commons"].copy(); c["cam"] = c.relpath.str.split("/").str[1].str.replace("_", " ")
    g = c.groupby("cam").agg(nf=("decision", "size"), fp=("decision", lambda x: int((x == "SUSPICIOUS").sum())),
                             ind=("decision", lambda x: int((x == "INDETERMINATE").sum())),
                             med=("residual", lambda r: r[c.loc[r.index, "decision"] == "SUSPICIOUS"].median()))
    g = g.sort_values(["fp", "nf"], ascending=[False, False])
    rows = [[k.replace("_", "\\_"), n(x.nf), n(x.fp), f(100 * x.fp / x.nf, 1), n(x.ind),
             "--" if x.fp == 0 else n(round(x.med))] for k, x in g.iterrows()]
    table("tab_v23_cameras", ["Camera model", "Files", "FP", "FPR \\%", "\\ind", "Median residual (bytes)"], rows,
          "Third Wave: Camera Originals by Model (Wikimedia Commons, Policy v2.2.1)", "tab:cameras", "lrrrrr",
          note="FP: JPEG\\_UNRECOGNIZED\\_TRAILER in every case. Residual: bytes after the end-of-image marker of the "
               "primary image, for the false positives.")
    top3 = g.head(3)
    mac("WthreeCamTopThreeFP", n(top3.fp.sum())); mac("WthreeCamFP", n(g.fp.sum()))
    mac("WthreeCamZeroModels", n((g.fp == 0).sum())); mac("WthreeCamModels", n(len(g)))
    for i, (k, x) in enumerate(top3.iterrows()):
        w = ["One", "Two", "Three"][i]
        mac(f"WthreeCam{w}", k); mac(f"WthreeCam{w}FP", n(x.fp)); mac(f"WthreeCam{w}N", n(x.nf))
    gd = b[b.source == "w3_govdocs"]
    mac("WthreeGovFP", n((gd.decision == "SUSPICIOUS").sum()))
    ar = b[(b.source == "w3_archive")]
    for fm in ("MP4", "TIFF"):
        x = ar[ar.format == fm]; k = fm.title().replace("Mp4", "MpFour")
        mac(f"WthreeArch{k}N", n(len(x))); mac(f"WthreeArch{k}FP", n((x.decision == "SUSPICIOUS").sum()))
        mac(f"WthreeArch{k}FPR", f(100 * (x.decision == "SUSPICIOUS").mean(), 2))


def live_laptop():
    base = R / "campaign_v23_fullrules" / "PAIRED" / "live"
    S = [json.loads(p.read_text()) for p in base.glob("*/summary.json")] if base.exists() else []
    SW["livefull"] = bool(S)
    if not S:
        return
    L = pd.DataFrame(S)
    hi = L[(L.mbps == 500) & (L.alert_rule == "gif")]
    mac("LfRuns", n(len(L))); mac("LfRepsFiveHundred", n(len(hi[hi.policy == "P3"])))
    mac("LfDrops", n(L.kernel_drops.sum())); mac("LfRecon", n(int((L.files_reconstructed == L.objects_sent).sum())))
    for pol in ("P3", "P5"):
        x = hi[hi.policy == pol]; k = "PThree" if pol == "P3" else "PFive"
        mac(f"Lf{k}PnnMin", f(x.e2e_ms_p99.min(), 1)); mac(f"Lf{k}PnnMax", f(x.e2e_ms_p99.max(), 1))
        mac(f"Lf{k}Pfifty", f(x.e2e_ms_p50.median(), 1))
    mac("LfSat", n(int((hi.e2e_ms_p99 > 1000).sum())))
    nr = L[L.alert_rule == "none"]
    if not nr.empty:
        mac("LfNoneAlerted", n(nr.alerted.iloc[0])); mac("LfNoneShare", f(100 * nr.alerted.iloc[0] / nr.objects_sent.iloc[0], 2))
    mac("LfCpus", "22")


def write():
    L = ["% Generated by experiments/50b_report_v23.py -- do not edit by hand."]
    for k in ("pdet", "validators", "limits", "fuzz", "fullrules", "wavethree", "livefull"):
        L.append(f"\\newif\\if{k}\\{k}{'true' if SW.get(k) else 'false'}")
    for k, v in sorted(M.items()):
        safe = "".join(ch for ch in k if ch.isalpha())
        assert safe == k, k
        L.append(f"\\newcommand{{\\{k}}}{{{v}}}")
    (OUT / "numbers_v23.tex").write_text("\n".join(L) + "\n")
    (R / "key_numbers_v23.json").write_text(json.dumps({"switches": SW, "numbers": M}, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(REPO / "paper"))
    a = ap.parse_args()
    OUT = Path(a.out); (OUT / "tables").mkdir(parents=True, exist_ok=True)
    for part in (policy_format, robust_fpr, paired_tests, latency, pdet, validators, limits, fuzz, engines_full, wave3, live_laptop):
        part()
    write()
    print(f"{len(M)} numbers; switches {SW}")
