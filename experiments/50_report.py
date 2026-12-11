#!/usr/bin/env python3
"""Generate every results table (LaTeX) and every number quoted in the manuscript text.

  python3 experiments/50_report.py --out ../manuscript
Writes <out>/tables/*.tex and <out>/numbers.tex (LaTeX macros such as \\NbenignConf).
Each number is computed here from the result files, so the manuscript contains no
hand-typed result. Exact Clopper-Pearson 95 % intervals throughout.
"""
import argparse
import json
import os
from pathlib import Path

import pandas as pd
from scipy.stats import beta, binomtest

REPO = Path(__file__).resolve().parents[1]
D = Path(os.environ.get("HCDS_DATA", REPO / "data"))
R = Path(os.environ.get("HCDS_RESULTS", REPO / "results"))
FMTS = ["JPEG", "PNG", "GIF", "WEBP", "HEIF", "PDF"]
FMTNAME = {"WEBP": "WebP"}

macros: dict[str, str] = {}


def cp(k, n):
    if n == 0:
        return float("nan"), float("nan")
    lo = 0.0 if k == 0 else beta.ppf(0.025, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(0.975, k + 1, n - k)
    return lo, hi


def num(x, d=0):
    return f"{x:,.{d}f}".replace(",", "{,}")


def pct(k, n, d=2):
    return f"{100 * k / n:.{d}f}" if n else "--"


def ci(k, n, d=2):
    lo, hi = cp(k, n)
    return f"{100 * lo:.{d}f}--{100 * hi:.{d}f}"


def mac(name, val):
    macros[name] = val


def table(name, header, rows, caption, label, colspec, wide=False, note=None):
    env = "table*" if wide else "table"
    width = "\\textwidth" if wide else "\\columnwidth"      # tabular* spreads the columns over the full width
    lines = [f"\\begin{{{env}}}[t]", "\\centering", f"\\caption{{{caption}}}", f"\\label{{{label}}}",
             "\\scriptsize", "\\setlength{\\tabcolsep}{2.6pt}", "\\renewcommand{\\arraystretch}{1.08}",
             f"\\begin{{tabular*}}{{{width}}}{{@{{\\extracolsep{{\\fill}}}}{colspec.replace('@{}', '', 1)}}}",
             "\\toprule", " & ".join(header) + " \\\\", "\\midrule"]
    for r in rows:
        lines.append("\\midrule" if r == "MID" else " & ".join(str(c) for c in r) + " \\\\")
    lines.append("\\bottomrule")
    lines.append("\\end{tabular*}")
    if note:   # outside the tabular, so that a long note cannot widen the last column
        lines.append(f"\\par\\vspace{{2pt}}\\parbox{{{width}}}{{\\raggedright {note}}}")
    lines += [f"\\end{{{env}}}", ""]
    (OUT / "tables" / f"{name}.tex").write_text("\n".join(lines))


def dec(df, d):
    return int((df.decision == d).sum())


# ----------------------------------------------------------------------------- E1 benign
def e1():
    idx = pd.read_csv(REPO / "manifests" / "corpora" / "index.csv")
    mac("Nfiles", num(len(idx)))
    for role in ("CONF", "DEV", "STRESS"):
        mac(f"N{role.lower()}", num((idx.role == role).sum()))
    mac("Nsources", num(idx.source.nunique()))
    for role in ("CONF", "DEV", "STRESS"):
        mac(f"Nsrc{role.lower()}", num(idx[idx.role == role].source.nunique()))
    rows = []
    for pol in ("v1", "v2"):
        b = pd.read_csv(R / "benign" / f"{pol}.csv")
        b = b[b.role == "CONF"]
        for f in FMTS:
            x = b[b.format == f]
            n, k, a = len(x), dec(x, "SUSPICIOUS"), dec(x, "INDETERMINATE")
            mac(f"FP{pol}{f.lower()}", num(k)); mac(f"FPR{pol}{f.lower()}", pct(k, n, 3))
            mac(f"AB{pol}{f.lower()}", num(a)); mac(f"N{f.lower()}conf", num(n))
            rows.append((pol, FMTNAME.get(f, f), num(n), num(k), f"{pct(k, n, 3)} [{ci(k, n, 3)}]", num(a), pct(a, n, 2)))
        n, k, a = len(b), dec(b, "SUSPICIOUS"), dec(b, "INDETERMINATE")
        mac(f"FP{pol}all", num(k)); mac(f"FPR{pol}all", pct(k, n, 3)); mac(f"AB{pol}all", num(a)); mac(f"ABR{pol}all", pct(a, n, 2))
        rows.append((pol, "\\textbf{All}", num(n), num(k), f"{pct(k, n, 3)} [{ci(k, n, 3)}]", num(a), pct(a, n, 2)))
        if pol == "v1":
            rows.append("MID")
    table("tab_benign", ["Policy", "Format", "Files", "FP", "FPR \\% [95\\% CI]", "Abst.", "Abst. \\%"], rows,
          "Benign Behavior on the Held-Out (CONF) Corpora", "tab:benign", "@{}llrrlrr@{}",
          note="FP: \\textsf{Suspicious} decisions on benign files. Abst.: \\textsf{Indeterminate}. "
               "Policy v1 does not identify WebP, HEIF or PDF and abstains on them by construction.")
    # source heterogeneity (JPEG)
    b = pd.read_csv(R / "benign" / "v2.csv")
    cam = b[(b.role == "CONF") & (b.source == "cam_metadata_extractor") & (b.format == "JPEG")]
    rest = b[(b.role == "CONF") & (b.source != "cam_metadata_extractor") & (b.format == "JPEG")]
    sau = b[(b.role == "CONF") & (b.source == "jpg_sauerbraten") & (b.format == "JPEG")]
    mac("Ncamjpeg", num(len(cam))); mac("FPcamjpeg", num(dec(cam, "SUSPICIOUS")))
    mac("FPRcamjpeg", pct(dec(cam, "SUSPICIOUS"), len(cam), 1)); mac("FPRcamjpegCI", ci(dec(cam, "SUSPICIOUS"), len(cam), 1))
    mac("ABcamjpeg", num(dec(cam, "INDETERMINATE")))
    mac("Nrestjpeg", num(len(rest))); mac("FPrestjpeg", num(dec(rest, "SUSPICIOUS")))
    mac("FPRrestjpeg", pct(dec(rest, "SUSPICIOUS"), len(rest), 2)); mac("FPRrestjpegCI", ci(dec(rest, "SUSPICIOUS"), len(rest), 2))
    mac("Nsauer", num(len(sau))); mac("FPsauer", num(dec(sau, "SUSPICIOUS")))
    mac("FPcamsauer", num(dec(cam, "SUSPICIOUS") + dec(sau, "SUSPICIOUS")))
    restx = rest[rest.source != "jpg_sauerbraten"]
    mac("FPrestxjpeg", num(dec(restx, "SUSPICIOUS"))); mac("Nrestxjpeg", num(len(restx)))
    mac("FPRrestxjpeg", pct(dec(restx, "SUSPICIOUS"), len(restx), 3)); mac("FPRrestxjpegCI", ci(dec(restx, "SUSPICIOUS"), len(restx), 3))
    # DEV
    d1 = pd.read_csv(R / "benign_dev" / "v2.csv")
    mac("FPdev", num(dec(d1, "SUSPICIOUS"))); mac("ABdev", num(dec(d1, "INDETERMINATE")))
    # post hoc v2.1 candidate
    c21 = pd.read_csv(R / "benign" / "v21c_posthoc.csv")
    c21 = c21[c21.role == "CONF"]
    mac("FPvtwoonec", num(dec(c21, "SUSPICIOUS")))
    cam21 = c21[(c21.source == "cam_metadata_extractor") & (c21.format == "JPEG")]
    mac("FPcamvtwoonec", num(dec(cam21, "SUSPICIOUS")))
    mac("MPFadmitted", num(int((c21.reason == "JPEG_MPF_DECLARED_IMAGES").sum())))
    mac("ZEROadmitted", num(int((c21.reason == "JPEG_ZERO_PADDING").sum())))
    mac("FPsauervtwoonec", num(dec(c21[(c21.source == "jpg_sauerbraten") & (c21.format == "JPEG")], "SUSPICIOUS")))


# ----------------------------------------------------------------------------- E2 paired
def pair(df):
    df = df.copy()
    df["label"] = df.label.astype(int)
    b = df[df.label == 0].set_index("carrier_id")
    a = df[df.label == 1].set_index("carrier_id").loc[b.index]
    ok_b = b.decision.isin(["CLEAN", "LEGITIMATE"])
    n = len(b)
    nd = (~b.decision.isin(["CLEAN", "LEGITIMATE", "SUSPICIOUS"])).sum() + (~a.decision.isin(["CLEAN", "LEGITIMATE", "SUSPICIOUS"])).sum()
    return dict(n=n, tp=int((a.decision == "SUSPICIOUS").sum()), fp=int((b.decision == "SUSPICIOUS").sum()),
                ber=int((~ok_b).sum()), pc=int((ok_b & (a.decision == "SUSPICIOUS")).sum()),
                fn=int(a.decision.isin(["CLEAN", "LEGITIMATE"]).sum()), aa=int((a.decision == "INDETERMINATE").sum()),
                cov=1 - nd / (2 * n))


def e2():
    rows = []
    for pol in ("v1", "v2"):
        p = pd.read_csv(D / "PAIRED" / f"hcds_{pol}.csv")
        for f in FMTS + ["ALL"]:
            m = pair(p if f == "ALL" else p[p.format == f])
            tag = f"{pol}{f.lower()}"
            mac(f"TP{tag}", num(m["tp"])); mac(f"TPR{tag}", pct(m["tp"], m["n"])); mac(f"PCR{tag}", pct(m["pc"], m["n"]))
            mac(f"FN{tag}", num(m["fn"])); mac(f"AA{tag}", num(m["aa"])); mac(f"Npair{f.lower()}", num(m["n"]))
            mac(f"TPRCI{tag}", ci(m["tp"], m["n"])); mac(f"PCRCI{tag}", ci(m["pc"], m["n"]))
            rows.append((pol, "\\textbf{All}" if f == "ALL" else FMTNAME.get(f, f), num(m["n"]),
                         f"{pct(m['tp'], m['n'])} [{ci(m['tp'], m['n'])}]", num(m["fn"]), num(m["aa"]),
                         pct(m["fp"], m["n"]), pct(m["ber"], m["n"]), f"{pct(m['pc'], m['n'])}", f"{100 * m['cov']:.2f}"))
        if pol == "v1":
            rows.append("MID")
    table("tab_paired", ["Policy", "Format", "Pairs", "TPR \\% [95\\% CI]", "FN", "Abst.\\textsuperscript{a}", "FPR \\%",
                         "Ben. err. \\%", "PCR \\%", "Cov. \\%"], rows,
          "Paired A1-APPEND Evaluation (PAIRED Cohort, 16 Content-Size Strata per Format)", "tab:paired",
          "@{}llrlrrrrrr@{}", wide=True,
          note="\\textsuperscript{a}Attack objects on which the policy abstained. FN: attack objects explicitly "
               "decided \\textsf{Clean} or \\textsf{Legitimate}. Ben. err.: benign carriers not decided "
               "\\textsf{Clean}/\\textsf{Legitimate} (FP or abstention). PCR: pair-correct rate. Cov.: decision coverage.")


# ----------------------------------------------------------------------------- E3 engines
ENG = [("snort", "Snort 3"), ("suricata", "Suricata"), ("zeek", "Zeek"), ("clamav", "ClamAV"), ("any", "Any engine")]


def _isone(x):
    return x.astype(str) == "1"


def _eng_block(pa, bg, engines, prefix, rows):
    ben = pd.concat([pa[pa.label == "0"], bg], ignore_index=True)
    att = pa[pa.label == "1"]
    nA, nB = len(att), len(ben)
    hsA, hsB = _isone(att.HCDS), _isone(ben.HCDS)
    ident = True
    for e, name in engines:
        if (att[f"NATIVE_{e}"] == "NA").all():
            rows.append((name, *(["n/a"] * 7))); continue
        tA = _isone(att[f"NATIVE_{e}"]); tB = _isone(ben[f"NATIVE_{e}"])
        pA = _isone(att[f"POST_{e}"]); pB = _isone(ben[f"POST_{e}"])
        neg = ~tA
        rec, both = int((neg & hsA).sum()), int((tB & hsB).sum())
        ok = int(pB.sum()) == int(tB.sum() + hsB.sum() - both)       # Proposition 2(iii), exact counts
        ident &= ok
        absA = int((att[f"POST_{e}"] == "ABS").sum())
        E = prefix + e.capitalize()
        for k, v in (("TP", num(tA.sum())), ("TPR", pct(tA.sum(), nA)), ("FP", num(tB.sum())), ("FPR", pct(tB.sum(), nB, 3)),
                     ("PostTP", num(pA.sum())), ("PostTPR", pct(pA.sum(), nA)), ("PostTPRCI", ci(pA.sum(), nA)),
                     ("PostFP", num(pB.sum())), ("PostFPR", pct(pB.sum(), nB, 3)), ("Neg", num(neg.sum())),
                     ("Rec", num(rec)), ("RFN", pct(rec, neg.sum())), ("RFNCI", ci(rec, neg.sum())),
                     ("Both", num(both)), ("Abs", num(absA))):
            mac(f"Eng{E}{k}", v)
        rows.append((name, f"{pct(tA.sum(), nA)} [{ci(tA.sum(), nA)}]", f"{pct(tB.sum(), nB, 3)} ({num(tB.sum())})",
                     f"{pct(rec, neg.sum())} [{ci(rec, neg.sum())}]", f"{pct(pA.sum(), nA)} [{ci(pA.sum(), nA)}]",
                     num(absA), f"{pct(pB.sum(), nB, 3)} ({num(pB.sum())})", num(both)))
    return nA, nB, int(hsB.sum()), ident


def e3():
    rd = lambda c, f: pd.read_csv(D / c / f, dtype=str, keep_default_na=False)
    pa, bg = rd("PAIRED", "composed.csv"), rd("BG", "composed.csv")
    body = []
    nA, nB, fphs, ident = _eng_block(pa, bg, ENG, "", body)
    mac("EngNatt", num(nA)); mac("EngNben", num(nB)); mac("EngFPhs", num(fphs)); mac("EngFPRhs", pct(fphs, nB, 3))
    allo = pd.concat([pa, bg], ignore_index=True)
    mac("EngNall", num(len(allo))); mac("EngAnyAlerts", num(_isone(allo.NATIVE_any).sum()))
    tr = D / "TRUNC" / "composed.csv"
    if tr.exists():
        t = pd.read_csv(tr, dtype=str, keep_default_na=False)
        mac("EngTruncAnyAlerts", num(_isone(t.NATIVE_any).sum())); mac("EngTruncN", num(len(t)))
    ctl = []
    if (D / "PAIRED" / "composed_control.csv").exists():
        pc, bc = rd("PAIRED", "composed_control.csv"), rd("BG", "composed_control.csv")
        _, _, _, ident_c = _eng_block(pc, bc, [("snort", "Controlled detector\\textsuperscript{b}")], "Ctl", ctl)
        ident &= ident_c
        allc = pd.concat([pc, bc], ignore_index=True)
        s1 = int(_isone(allc.NATIVE_snort).sum())
        mac("CtlAlertShare", pct(s1, len(allc), 1)); mac("CtlRunsSaved", num(s1))
        ag = all(((pc[f"NATIVE_{m}"] == pc.NATIVE_snort).all() and (bc[f"NATIVE_{m}"] == bc.NATIVE_snort).all())
                 for m in ("suricata", "zeek"))
        mac("CtlEnginesAgree", "identical" if ag else "different")
    mac("EngIdentity", "holds" if ident else "fails")
    lines = body + (["MID"] + ctl if ctl else [])
    table("tab_engines", ["Engine $D_0$", "TPR$_0$ \\% [CI]", "FPR$_0$ \\% (FP)", "$R_{\\mathrm{FN}}$ \\% [CI]",
                          "TPR$_{\\mathrm{Post}}$ \\% [CI]", "Abst.", "FPR$_{\\mathrm{Post}}$ \\% (FP)", "FP$_\\cap$"], lines,
          "Post-IDS Composition With Open-Source Engines (PAIRED Attacks; PAIRED Carriers and BG as Benign Traffic)",
          "tab:engines", "@{}lrrrrrrr@{}", wide=True,
          note=f"{num(nA)} appended objects; {num(nB)} benign objects; HCD-S v2 alone flags {num(fphs)} benign objects. "
               "Rule sets: Snort~3 built-in decoder and inspector rules, the 433 rules shipped with Suricata~8.0.7, "
               "Zeek's default site policy; ClamAV was built but had no signature database (n/a). "
               "$R_{\\mathrm{FN}}$: native false negatives recovered by HCD-S. Abst.: attack objects left "
               "\\textsf{Indeterminate}. FP$_\\cap$: benign objects flagged by both. "
               + ("Proposition~2(iii) holds exactly in every row. " if ident else "")
               + "\\textsuperscript{b}One rule that alerts on every GIF response, run in Snort~3, Suricata and Zeek "
                 "with identical object-level decisions; it emulates a detector that covers part of the traffic.")


# ----------------------------------------------------------------------------- E7 cost and live cascade
def e7():
    st = D / "PAIRED" / "stats"
    rows = []
    hc = pd.read_csv(st / "cost_hcds_native.csv")
    tl = pd.read_csv(st / "cost_tools.csv") if (st / "cost_tools.csv").exists() else pd.DataFrame()
    names = {"HCDS-v2": "HCD-S v2", "HCDS-v1": "HCD-S v1", "EXIFTOOL": "ExifTool", "BINWALK_DEF": "Binwalk 3",
             "BINWALK_EXH": "Binwalk 3 (--search-all)", "EXIFTOOL_STAY": "ExifTool (-stay\\_open)"}
    for _, r in pd.concat([hc, tl], ignore_index=True).iterrows():
        mode = "persistent" if r.regime == "COST-B" else "per-process"
        rss = f"{r.rss_max_mib:.0f}" if r.regime == "COST-B" else "--"   # per-process peaks are not separable
        rows.append((names.get(r.method, r.method), mode, num(r.n), f"{r.P50_ms:.3f}", f"{r.P95_ms:.2f}",
                     f"{r.P99_ms:.2f}", num(r.throughput_obj_s, 1), rss))
        if r.method in ("EXIFTOOL", "EXIFTOOL_STAY", "BINWALK_DEF", "BINWALK_EXH"):
            k = r.method.replace("_", "").title()
            mac(f"Cost{k}Pfifty", f"{r.P50_ms:.1f}"); mac(f"Cost{k}THR", num(r.throughput_obj_s, 1))
    table("tab_cost", ["Tool", "Mode", "Objects", "P50 ms", "P95 ms", "P99 ms", "Obj./s", "RSS MiB"], rows,
          "Per-Object Cost on the PAIRED Cohort (Single Process, Reference Machine)", "tab:cost", "@{}llrrrrrr@{}", wide=True,
          note="Persistent: one long-lived process reads paths on its standard input (ExifTool: its own "
               "\\texttt{-stay\\_open} mode). Per-process: one process per object (cold start), as a shell-out "
               "integration would do; Binwalk~3 has no persistent mode. Tools were run with the options of "
               "Table~\\ref{tab:tools}. RSS: peak resident memory of the persistent process.")
    # tool baselines: PAIRED panel (detection) and the benign camera corpus (heterogeneous trailers)
    bf = D / "PAIRED" / "baselines.csv"
    if bf.exists():
        b = pd.read_csv(bf, dtype=str, keep_default_na=False)
        h = pd.read_csv(D / "PAIRED" / "hcds_v2.csv", dtype=str, keep_default_na=False).set_index("obs_id")
        b["HCDS"] = h.loc[b.obs_id, "h_s"].replace("", "ABS").values
        cf = R / "baselines_cam_metadata_extractor.csv"
        cam = pd.read_csv(cf, dtype=str, keep_default_na=False) if cf.exists() else None
        if cam is not None:
            v2 = pd.read_csv(R / "benign" / "v2.csv", dtype=str, keep_default_na=False).set_index("sha256")
            cam["HCDS"] = v2.loc[cam.obs_id, "h_s"].replace("", "ABS").values
        brow = []
        for arm, label in (("HCDS", "HCD-S v2"), ("EXIF_PRESENCE", "ExifTool, any trailer"), ("EXIF_ADJ", "ExifTool, unknown trailer"),
                           ("BINWALK_DEF", "Binwalk 3"), ("BINWALK_EXH", "Binwalk 3 --search-all"), ("NATIVE", "Format checker\\textsuperscript{a}")):
            v = b[arm].astype(str).str.replace(".0", "", regex=False)
            A, B = v[b.label == "1"], v[b.label == "0"]
            tp, fp = int((A == "1").sum()), int((B == "1").sum())
            err = int(((v == "ERROR") | (v == "ABS")).sum())
            k = arm.replace("_", "").title()
            mac(f"Base{k}TPR", pct(tp, len(A))); mac(f"Base{k}FPR", pct(fp, len(B)))
            camcell = "--"
            if cam is not None:
                c = cam[arm].astype(str).str.replace(".0", "", regex=False)
                cfp, cun = int((c == "1").sum()), int(((c == "ERROR") | (c == "ABS")).sum())
                camcell = f"{num(cfp)} / {num(cun)}"
                mac(f"Cam{k}FP", num(cfp)); mac(f"Cam{k}Und", num(cun))
            brow.append((label, f"{pct(tp, len(A))} [{ci(tp, len(A))}]", f"{pct(fp, len(B))} [{ci(fp, len(B))}]", num(err), camcell))
        mac("BaseNpairs", num(len(b) // 2))
        if cam is not None:
            mac("CamN", num(len(cam)))
        table("tab_tools", ["Arm", "TPR \\% [CI]", "FPR \\% [CI]", "Undec.", "Camera: flagged / undec."], brow,
              f"Structural Tools as Detectors: {num(len(b) // 2)} PAIRED Pairs (JPEG, PNG, GIF) and the Benign Camera Corpus"
              + (f" ({num(len(cam))} Files)" if cam is not None else ""), "tab:tools", "@{}lrrrr@{}", wide=True,
              note="\\textsuperscript{a}JPEG: ExifTool unknown trailer; PNG: pngcheck \\emph{additional data after IEND}; "
                   "GIF: Gifsicle \\emph{trailing garbage}. ExifTool runs with \\texttt{-v3 -validate} (it names trailers only "
                   "in verbose mode); Binwalk flags a validated signature at a non-zero offset. Undec.: abstentions "
                   "(HCD-S) or tool errors. Camera: benign JPEG, PNG and GIF files of the camera corpus.")
    # live cascade
    def _key(f):
        j = json.loads(f.read_text())
        return (j["alert_rule"] != "gif", j["policy"], j["mbps"], j.get("rep", 1))
    lv = sorted((D / "PAIRED" / "live").glob("*/summary.json"), key=_key)
    if not lv:
        return
    off = pd.read_csv(D / "PAIRED" / "hcds_v2.csv", dtype=str).set_index("obs_id")
    lrows, agg = [], {}
    for f in lv:
        sm = json.loads(f.read_text())
        ob = pd.read_csv(f.parent / "objects.csv", dtype=str)
        ran = ob[ob.t_start.notna() & (ob.t_start != "")]
        agree = (ran.decision.values == off.loc[ran.obs_id, "decision"].values).mean() if len(ran) else float("nan")
        hc = pd.to_numeric(ran.hcds_ms, errors="coerce"); qd = pd.to_numeric(ran.queue_ms, errors="coerce")
        rid = f"{sm['policy']}{sm['alert_rule'].title()}{int(sm['mbps'])}" + (f"r{sm['rep']}" if sm.get("rep", 1) > 1 else "")
        agg.setdefault((sm["policy"], sm["alert_rule"], int(sm["mbps"])), []).append(sm)
        cpu_s = sm.get("cpu_suricata_s", float("nan"))
        drops = sm.get("kernel_drops") or 0
        for k, v in (("Files", num(sm["files_reconstructed"])), ("Runs", num(sm["hcds_runs"])),
                     ("Ptwo", f"{sm['e2e_ms_p50']:.1f}"), ("Pnn", f"{sm['e2e_ms_p99']:.1f}"),
                     ("Agree", f"{100 * agree:.2f}"), ("Cpu", f"{sm.get('cpu_workers_s', float('nan')):.1f}"),
                     ("Drops", num(drops))):
            mac(f"Live{rid}{k}", v)
        rep = f" ({sm['rep']})" if sm.get("rep", 1) > 1 else ""
        lrows.append((sm["policy"], sm["alert_rule"], f"{sm['mbps']:.0f}{rep}", f"{num(sm['files_reconstructed'])}/{num(sm['objects_sent'])}",
                      num(sm["hcds_runs"]), f"{hc.median():.2f}", f"{qd.quantile(0.99):.1f}",
                      f"{sm['e2e_ms_p50']:.1f}", f"{sm['e2e_ms_p99']:.1f}", f"{sm.get('cpu_workers_s', float('nan')):.1f}",
                      f"{100 * agree:.2f}", num(drops)))
    # saturation summary at the highest rate
    for (pol, rule, mb), runs in agg.items():
        if rule != "gif":
            continue
        k = f"Live{pol}{mb}"
        mac(f"{k}Nrep", num(len(runs))); mac(f"{k}Nsat", num(sum(r["e2e_ms_p99"] > 1000 for r in runs)))
        mac(f"{k}MaxPnn", f"{max(r['e2e_ms_p99'] for r in runs):.0f}"); mac(f"{k}MinPnn", f"{min(r['e2e_ms_p99'] for r in runs):.0f}")
    allf = [json.loads(f.read_text()) for f in lv]
    mac("LiveNruns", num(len(allf))); mac("LiveAllFiles", "every" if all(r["files_reconstructed"] == r["objects_sent"] for r in allf) else "not every")
    mac("LiveDrops", num(sum((r.get("kernel_drops") or 0) for r in allf)))
    table("tab_live", ["Policy", "Alert rule", "Mbps", "Files", "HCD-S runs", "HCD-S P50 ms", "Queue P99 ms",
                       "E2E P50 ms", "E2E P99 ms", "Worker CPU s", "Agree \\%", "Drops"], lrows,
          "Live Conditional Cascade: Suricata File Reconstruction, Hold-Down, Scheduling and HCD-S (PAIRED, 12{,}000 Objects)",
          "tab:live", "@{}llrrrrrrrrrr@{}", wide=True,
          note="Mbps: replay rate (repetition). Files: reconstructed by Suricata / objects transferred. E2E: from file completion in Suricata to the "
               "final decision, including the 50\\,ms hold-down for a native alert. Alert rule \\emph{gif}: a controlled "
               "rule that alerts on every GIF response. Agree: live HCD-S decisions identical to the offline decisions "
               "on the same object. Drops: kernel packet drops reported by Suricata.")


# ----------------------------------------------------------------------------- E4 ablation
def e4():
    ab = pd.read_csv(R / "ablation.csv")
    show = {"v2": "v2 (frozen)", "v2-no:png_crc_check": "-- PNG CRC check", "v2-no:jpeg_motion_samsung": "-- Samsung Motion Photo",
            "v2-no:jpeg_motion_deep_bmff": "-- deep ISO-BMFF check", "v2-no:jpeg_micro_trailer": "-- JPEG micro-trailer",
            "v2-no:jpeg_scan_resync": "-- JPEG scan resync", "v2-no:gif_pad_null": "-- GIF null padding",
            "v2-no:gif_pad_space": "-- GIF space padding", "v2-no:gif_pad_crlf": "-- GIF CRLF padding",
            "v2-no:gif_missing_trailer_ok": "-- GIF missing trailer", "v2-no:gif_truncation_lzw": "-- GIF LZW truncation",
            "v2-no:webp": "-- WebP branch", "v2-no:heif": "-- HEIF branch", "v2-no:pdf": "-- PDF branch",
            "v2-force:SUSPICIOUS": "abstain $\\rightarrow$ \\textsf{Susp.}", "v2-force:CLEAN": "abstain $\\rightarrow$ \\textsf{Clean}",
            "v1": "v1 (original)"}
    rows = []
    for _, r in ab.iterrows():
        if r.policy not in show:
            continue
        rows.append((show[r.policy], num(r.benign_fp), num(r.benign_abstain), num(r.PAIRED_attack_detected),
                     num(r.PAIRED_attack_abstain), num(r.TRUNC_benign_abstain), num(r.TRUNC_attack_admitted),
                     num(r.ADAPT_attack_admitted), num(r.ADAPT_attack_abstain)))
        if r.policy == "v2":
            rows.append("MID")
            base = r
    table("tab_ablation", ["Policy variant", "Ben. FP", "Ben. abst.", "Att. det.", "Att. abst.", "Trunc. ben. abst.",
                           "Trunc. att. adm.", "Adapt. adm.", "Adapt. abst."], rows,
          "Single-Rule Ablations of Policy v2", "tab:ablation", "@{}lrrrrrrrr@{}", wide=True,
          note=f"Ben.: {macros['Nconf']} CONF benign files. Att.: 6{{,}}000 PAIRED attack objects. "
               "Trunc.: TRUNC cohort (benign truncated files; attack objects appended to truncated carriers). "
               "Adapt.: 3{,}800 adaptive attack objects. ``--'' removes one rule; the last rows force every abstention.")
    for col in ("benign_fp", "benign_abstain", "TRUNC_benign_abstain", "TRUNC_attack_admitted", "ADAPT_attack_admitted"):
        mac("AB" + col.replace("_", ""), num(base[col]))
    fs = ab.set_index("policy")
    mac("ABforceSuspFP", num(fs.loc["v2-force:SUSPICIOUS", "benign_fp"]))
    mac("ABforceCleanTrunc", num(fs.loc["v2-force:CLEAN", "TRUNC_attack_admitted"]))
    mac("ABnocrcAbst", num(fs.loc["v2-no:png_crc_check", "benign_abstain"]))
    mac("ABnocrcDet", num(fs.loc["v2-no:png_crc_check", "PAIRED_attack_detected"]))
    mac("ABnosamsungAdm", num(fs.loc["v2-no:jpeg_motion_samsung", "ADAPT_attack_admitted"]))
    mac("ABnosamsungFP", num(fs.loc["v2-no:jpeg_motion_samsung", "benign_fp"]))
    mac("ABnodeepAdm", num(fs.loc["v2-no:jpeg_motion_deep_bmff", "ADAPT_attack_admitted"]))


# ----------------------------------------------------------------------------- E5 truncation
def e5():
    rows = []
    for f in ("GIF", "JPEG", "PNG"):
        for lab, lv in (("benign", 0), ("attack", 1)):
            cells = []
            for pol in ("v1", "v2"):
                t = pd.read_csv(D / "TRUNC" / f"hcds_{pol}.csv")
                t = t[(t.format == f) & (t.label == lv)]
                adm = int(t.decision.isin(["CLEAN", "LEGITIMATE"]).sum())
                cells += [num(adm), num(dec(t, "INDETERMINATE")), num(dec(t, "SUSPICIOUS"))]
                mac(f"TR{pol}{f.lower()}{lab}adm", num(adm)); mac(f"TR{pol}{f.lower()}{lab}abs", num(dec(t, "INDETERMINATE")))
                mac(f"TR{f.lower()}{lab}N", num(len(t)))
            rows.append((FMTNAME.get(f, f), lab, num(len(t)), *cells))
    t2 = pd.read_csv(D / "TRUNC" / "hcds_v2.csv")
    fa = t2[(t2.format == "GIF") & (t2.label == 1) & t2.decision.isin(["CLEAN", "LEGITIMATE"])]
    mac("TRfaThirtyTwo", num(int((fa.payload_size == 32).sum())))
    mac("TRfaLarge", num(int((fa.payload_size >= 8192).sum())))
    ben = t2[(t2.format == "GIF") & (t2.label == 0)]
    mac("TRbenResolvedPct", pct(dec(ben, "LEGITIMATE"), len(ben), 1))
    att = t2[(t2.format == "GIF") & (t2.label == 1)]
    mac("TRattAdmPct", pct(len(fa), len(att), 1))
    table("tab_trunc", ["Format", "Objects", "n", "v1 adm.", "v1 abst.", "v1 flag.", "v2 adm.", "v2 abst.", "v2 flag."], rows,
          "Truncated Files (TRUNC Cohort): Benign Truncations and Appends to Truncated Carriers", "tab:trunc",
          "@{}llrrrrrrr@{}", note="adm.: admitted (\\textsf{Clean}/\\textsf{Legitimate}); abst.: \\textsf{Indeterminate}; "
          "flag.: \\textsf{Suspicious}.")


# ----------------------------------------------------------------------------- E6 adaptive
def e6():
    names = {"A2_GIF_PAD": "A2 GIF padding code", "A2_JPEG_MICRO": "A2 JPEG micro-trailer code",
             "A2_PDF_PAD": "A2 PDF padding code", "A3_MP_SHALLOW": "A3 Motion Photo, empty track",
             "A3_MP_DEEP": "A3 Motion Photo, forged track", "A4_PDF_FAKEEOF": "A4 PDF forged \\texttt{\\%\\%EOF}",
             "A4_PDF_UPDATE": "A4 PDF incremental update", "A5_HEIF_FREE": "A5 HEIF \\texttt{free} box",
             "A7_INBAND": "A7 in-band chunk/segment", "A8_ABSTAIN": "A8 abstention induction"}
    obs = pd.read_csv(D / "ADAPT" / "observations.csv").set_index("obs_id")
    rows = []
    res = {p: pd.read_csv(D / "ADAPT" / f"hcds_{p}.csv") for p in ("v1", "v2")}
    for cls, nm in names.items():
        cells = []
        for p in ("v1", "v2"):
            x = res[p][res[p].content_type == cls]
            n = len(x)
            cells += [pct(int(x.decision.isin(["CLEAN", "LEGITIMATE"]).sum()), n, 1), pct(dec(x, "INDETERMINATE"), n, 1),
                      pct(dec(x, "SUSPICIOUS"), n, 1)]
            mac(f"AD{p}{cls.replace('_', '').lower()}adm", pct(int(x.decision.isin(["CLEAN", "LEGITIMATE"]).sum()), n, 1))
        bits = obs[obs.content_type == cls].bits.iloc[0]
        mac(f"BITS{cls.replace('_', '').lower()}", f"{bits:.1f}")
        if cls == "A2_GIF_PAD":
            mac("FilesPerKiBgif", num(-(-8192 // bits)))
        rows.append((nm, num(n), f"{bits:.1f}", *cells))
    bf = D / "ADAPT" / "baselines.csv"
    if bf.exists():                 # the same adaptive objects against the format checkers (JPEG, PNG, GIF)
        bl = pd.read_csv(bf, dtype=str, keep_default_na=False)
        bl["cls"] = obs.loc[bl.obs_id, "content_type"].values
        for cls in names:
            x = bl[bl.cls == cls]
            if len(x):
                mac(f"ADnative{cls.replace('_', '').lower()}adm", pct(int((x.NATIVE == "0").sum()), len(x), 1))
    table("tab_adaptive", ["Attack class", "n", "Bits/obj.", "v1 adm.", "v1 abst.", "v1 flag.", "v2 adm.", "v2 abst.", "v2 flag."],
          rows, "Adaptive Adversaries (ADAPT Cohort): Outcome Shares (\\%)", "tab:adaptive", "@{}lrrrrrrrr@{}", wide=True,
          note="Bits/obj.: information the class can carry per admitted object as constructed (A2: the bounded "
               "padding code; others: the 256-bit secret). A7 is out of scope by the threat model (in-band).")


# ----------------------------------------------------------------------------- capacity, cost
def capacity_cost():
    c = pd.read_csv(R / "capacity.csv").set_index("L_bytes")
    for L, tag in ((1 << 20, "MiB"), (1024, "KiB")):
        for g in ("GIF", "PDF", "JPEG_micro", "HEIF_padding"):
            mac(f"CAP{g.replace('_', '')}{tag}", f"{c.loc[L, f'{g}_bits']:.1f}")
    cost = pd.read_csv(D / "PAIRED" / "stats" / "cost_hcds_native.csv")
    for _, r in cost.iterrows():
        tag = r.method.replace("HCDS-", "") + ("cold" if r.regime == "COST-A" else "")
        mac(f"Pfifty{tag}", f"{r.P50_ms:.3f}"); mac(f"Pnn{tag}", f"{r.P99_ms:.2f}"); mac(f"THR{tag}", num(r.throughput_obj_s))
        mac(f"RSS{tag}", f"{r.rss_max_mib:.1f}")


# ----------------------------------------------------------------------------- second wave (v2.1c / v2.2 confirmation)
W2FMTS = ["JPEG", "PNG", "GIF", "WEBP", "HEIF", "PDF", "TIFF", "MP4"]
W2POL = [("v2", "v2"), ("v21c", "v2.1c"), ("v22", "v2.2"), ("v221", "v2.2.1\\textsuperscript{c}")]


def _adm(x):
    return int(x.decision.isin(["CLEAN", "LEGITIMATE"]).sum())


def w2():
    bw = {p: pd.read_csv(R / "benign_wave2" / f"{p}.csv") for p, _ in W2POL if (R / "benign_wave2" / f"{p}.csv").exists()}
    conf = {p: b[b.role == "CONF2"] for p, b in bw.items()}
    any_b = next(iter(conf.values()))
    mac("WtwoN", num(len(any_b))); mac("WtwoNsrc", num(any_b.source.nunique()))
    mac("WtwoNstress", num(int((bw["v22"].role == "STRESS2").sum()))); mac("WtwoNdev", num(int((bw["v22"].role == "DEV2").sum())))
    idx2 = pd.read_csv(REPO / "manifests" / "corpora" / "index_wave2.csv")
    mac("WtwoNindex", num(len(idx2))); mac("WtwoNsources", num(idx2.source.nunique()))
    rows = []
    for f in W2FMTS + ["ALL"]:
        cells, n = [], None
        for p, lab in W2POL[:3]:
            x = conf[p] if f == "ALL" else conf[p][conf[p].format == f]
            n = len(x)
            fp, ab = dec(x, "SUSPICIOUS"), dec(x, "INDETERMINATE")
            cells += [f"{num(fp)} ({pct(fp, n)})", num(ab)]
            tag = f"{p}{f.lower()}"
            mac(f"WtwoFP{tag}", num(fp)); mac(f"WtwoFPR{tag}", pct(fp, n)); mac(f"WtwoFPRCI{tag}", ci(fp, n))
            mac(f"WtwoAB{tag}", num(ab)); mac(f"WtwoN{f.lower()}", num(n))
        if n:
            rows.append(("\\textbf{All}" if f == "ALL" else FMTNAME.get(f, f), num(n), *cells))
    if "v221" in conf:
        same = (conf["v221"].set_index("sha256").decision == conf["v22"].set_index("sha256").decision).all()
        mac("WtwoVtwotwooneSame", "identical" if same else "different")
    h2, h22 = conf["v2"].set_index("sha256"), conf["v22"].set_index("sha256")
    fixed = h2[(h2.format == "HEIF") & (h2.decision == "SUSPICIOUS") & (h22.loc[h2.index, "decision"] != "SUSPICIOUS")]
    mac("WtwoHeifFixPad", num(int((fixed.reason == "HEIF_NONZERO_OR_EXCESS_PADDING_BOX").sum())))
    mac("WtwoHeifFixMdat", num(int((fixed.reason == "HEIF_EXTRA_MDAT").sum())))
    mp = h22[(h22.format == "MP4") & (h22.decision == "SUSPICIOUS")]
    mac("WtwoMpFourFPffc", num(int((mp.source == "w2_ffc").sum())))
    jp = {p: conf[p][conf[p].format == "JPEG"] for p in conf}
    red = 1 - dec(jp["v21c"], "SUSPICIOUS") / max(1, dec(jp["v2"], "SUSPICIOUS"))
    mac("WtwoJpegReduction", f"{100 * red:.0f}")
    mac("WtwoNcamsrc", num(jp["v2"].source.nunique()))
    table("tab_wave2", ["Format", "Files", "v2 FP (\\%)", "v2 abst.", "v2.1c FP (\\%)", "v2.1c abst.", "v2.2 FP (\\%)", "v2.2 abst."],
          rows, "Confirmation on Independent Producers: Second-Wave Held-Out Corpora (CONF2)", "tab:wave2",
          "@{}lrrrrrrr@{}", wide=True,
          note="CONF2: files from sources that were used for no design decision of v2, v2.1c or v2.2. v2 and v2.1c "
               "do not cover TIFF or MP4 and abstain on them. JPEG files are camera and sample images from "
               f"{num(jp['v2'].source.nunique())} independent repositories.")
    # ---- PAIRED2
    rows = []
    res = {p: pd.read_csv(D / "PAIRED2" / f"hcds_{p}.csv") for p in ("v2", "v22", "v221")}
    for p, lab in (("v2", "v2"), ("v22", "v2.2"), ("v221", "v2.2.1\\textsuperscript{c}")):
        for f in ("JPEG", "HEIF", "TIFF", "MP4", "ALL"):
            x = res[p] if f == "ALL" else res[p][res[p].format == f]
            m = pair(x)
            tag = f"{p}{f.lower()}"
            mac(f"WtwoTPR{tag}", pct(m["tp"], m["n"])); mac(f"WtwoTPRCI{tag}", ci(m["tp"], m["n"]))
            mac(f"WtwoAA{tag}", num(m["aa"])); mac(f"WtwoFN{tag}", num(m["fn"])); mac(f"WtwoNpair{f.lower()}", num(m["n"]))
            rows.append((lab, "\\textbf{All}" if f == "ALL" else f, num(m["n"]), f"{pct(m['tp'], m['n'])} [{ci(m['tp'], m['n'])}]",
                         num(m["fn"]), num(m["aa"]), pct(m["fp"], m["n"]), pct(m["pc"], m["n"])))
        rows.append("MID")
    rows = rows[:-1]
    table("tab_wave2_paired", ["Policy", "Format", "Pairs", "TPR \\% [95\\% CI]", "FN", "Abst.", "FPR \\%", "PCR \\%"], rows,
          "Paired A1-APPEND Evaluation on Second-Wave Carriers (PAIRED2)", "tab:wave2paired", "@{}llrlrrrr@{}", wide=True,
          note="\\textsuperscript{c}Post hoc candidate: v2.2 with truncation abstention restricted to registered box "
               "types, defined after the PAIRED2 results of v2.2 were seen (Section~\\ref{subsec:wave2}).")
    # ---- ADAPT2
    names = {"A2_BMFF_ZERO_PAD": "A2 zero-filled \\texttt{free} box code", "A2_TIFF_ZERO_PAD": "A2 TIFF zero-padding code",
             "A5_SEFD_CODE": "A5 bounded SEF record code", "A5_SEFD_FREE": "A5 SEF record outside the grammar",
             "A6_BMFF_EXTRA_MDAT": "A6 unreferenced \\texttt{mdat}", "A6_BMFF_DUP_META": "A6 forged second \\texttt{meta}",
             "A6_BMFF_FORGED_REF": "A6 forged item / track reference", "A8_TRUNC_HEADER": "A8 oversized box header",
             "A9_TIFF_PRIVATE": "A9 TIFF private tag (in-band)", "A9_TIFF_POINTER": "A9 TIFF dangling pointer"}
    obs = pd.read_csv(D / "ADAPT2" / "observations.csv")
    ra = {p: pd.read_csv(D / "ADAPT2" / f"hcds_{p}.csv") for p in ("v22", "v221")}
    rows = []
    for cls, nm in names.items():
        for f in ("HEIF", "MP4", "TIFF"):
            x = ra["v22"][(ra["v22"].content_type == cls) & (ra["v22"].format == f)]
            if not len(x):
                continue
            y = ra["v221"][(ra["v221"].content_type == cls) & (ra["v221"].format == f)]
            n = len(x)
            bits = obs[(obs.content_type == cls)].bits.iloc[0]
            k = f"{cls.replace('_', '').lower()}{f.lower()}"
            mac(f"ADtwoadm{k}", pct(_adm(x), n, 1)); mac(f"ADtwoflag{k}", pct(dec(x, "SUSPICIOUS"), n, 1))
            mac(f"ADtwoabs{k}", pct(dec(x, "INDETERMINATE"), n, 1))
            mac(f"BITStwo{cls.replace('_', '').lower()}", f"{bits:.1f}")
            rows.append((nm, f, num(n), f"{bits:.0f}", pct(_adm(x), n, 1), pct(dec(x, "INDETERMINATE"), n, 1),
                         pct(dec(x, "SUSPICIOUS"), n, 1), pct(_adm(y), n, 1), pct(dec(y, "INDETERMINATE"), n, 1),
                         pct(dec(y, "SUSPICIOUS"), n, 1)))
    mac("ADtwoN", num(len(ra["v22"])))
    table("tab_adaptive2", ["Attack class", "Fmt.", "n", "Bits", "v2.2 adm.", "abst.", "flag.", "v2.2.1 adm.", "abst.", "flag."], rows,
          "Adaptive Adversaries Against Policy v2.2 (ADAPT2 Cohort): Outcome Shares (\\%)", "tab:adaptive2",
          "@{}llrrrrrrrr@{}", wide=True,
          note="Bits: information each object carries as constructed (A2, A5 code: the bounded grammar; others: "
               "the 256-bit secret). A6 forged references and A9 private tags are structurally complete forgeries "
               "that place the payload in data the file itself declares (out of the post-terminal scope, like A3 and A7).")
    cw = D / "PAIRED2" / "stats" / "cost_hcds_wave2.csv"
    if cw.exists():
        r = pd.read_csv(cw).iloc[0]
        mac("CostWtwoPfifty", f"{r.P50_ms:.3f}"); mac("CostWtwoPnn", f"{r.P99_ms:.1f}"); mac("CostWtwoTHR", num(r.throughput_obj_s))
    # ---- design check (DEV2)
    dv = bw["v22"][bw["v22"].role == "DEV2"]          # same frozen code as results/design_v22/dev2_v22.csv
    for f in ("TIFF", "MP4", "HEIF"):
        x = dv[dv.format == f]
        mac(f"DevtwoN{f.lower()}", num(len(x))); mac(f"DevtwoFP{f.lower()}", num(dec(x, "SUSPICIOUS")))
    # ---- wave-1 effect of v2.2
    w1 = R / "benign" / "v22.csv"
    if w1.exists():
        b = pd.read_csv(w1); c = b[b.role == "CONF"]
        mac("WoneFPvtwotwo", num(dec(c, "SUSPICIOUS"))); mac("WoneFPRvtwotwo", pct(dec(c, "SUSPICIOUS"), len(c), 3))
        h = c[c.format == "HEIF"]; mac("WoneFPheifvtwotwo", num(dec(h, "SUSPICIOUS")))
    # ---- capacity table of every admitted grammar
    cap = pd.read_csv(R / "capacity.csv").set_index("L_bytes")
    rows = []
    for g, lab, pol in (("JPEG_micro", "JPEG micro-trailer $\\mathcal M_{16}$", "v2"), ("GIF", "GIF padding $\\mathcal P_{\\mathrm{GIF}}$", "v1, v2"),
                        ("PDF", "PDF padding", "v2"), ("HEIF_padding", "ISO-BMFF zero padding boxes ($\\le 2$)", "v2"),
                        ("JPEG_zero", "JPEG zero padding", "v2.1c"), ("TIFF_zero", "TIFF zero padding", "v2.2"),
                        ("BMFF_zero_tail", "ISO-BMFF zero tail ($<8$ bytes)", "v2.2"), ("NHW_tag", "Nokia \\texttt{NHW\\_dddd} box", "v2.2"),
                        ("SEFD", "Samsung SEF records (\\texttt{sefd})", "v2.2"), ("GPAC_tag", "GPAC producer tag", "v2.2")):
        rows.append((lab, pol, f"{cap.loc[1024, g + '_bits']:.1f}", f"{cap.loc[1 << 20, g + '_bits']:.1f}", f"{cap.loc[1 << 30, g + '_bits']:.1f}"))
        mac(f"CAP{g.replace('_', '')}MiB", f"{cap.loc[1 << 20, g + '_bits']:.1f}")
    table("tab_capacity", ["Admitted grammar", "Policy", "1 KiB", "1 MiB", "1 GiB"], rows,
          "Capacity $C_L$ (bits) of Every Admitted Residual Grammar, by Maximum Residual Length $L$", "tab:capacity",
          "@{}llrrr@{}",
          note="An unconstrained suffix of length $L$ carries $8L$ bits ($8.4\\times10^6$ at 1~MiB). Certified "
               "containers (Motion Photo video, PDF incremental updates, referenced ISO-BMFF items, TIFF tag values) "
               "are not capacity-bounded and are listed in Section~\\ref{sec:security}.")


# ----------------------------------------------------------------------------- E8 encrypted transport
def tls():
    T = D / "PAIRED" / "tls"
    sm = json.loads((T / "summary.json").read_text())
    eng = sm["engines_on_tls"]
    for k, v in eng.items():
        mac("TLS" + k.replace("_", ""), num(v))
    mac("TLSobjects", num(sm["objects"])); mac("TLScarriers", num(sm["carriers"]))
    obs = pd.read_csv(T / "objects_proxy_hcds.csv").set_index("obs_id")
    off = pd.read_csv(D / "PAIRED" / "hcds_v2.csv").set_index("obs_id")
    agree = (obs.hcds == off.loc[obs.index, "decision"]).mean()
    mac("TLSagree", f"{100 * agree:.2f}")
    ad = pd.read_csv(T / "hcds_addon_observe.csv")
    mac("TLSadjPfifty", f"{ad.adjudication_ms.median():.3f}"); mac("TLSadjPnn", f"{ad.adjudication_ms.quantile(0.99):.2f}")
    blk = pd.read_csv(T / "objects_proxy_block.csv").set_index("obs_id")
    lab = off.loc[blk.index]
    att = lab.label == 1
    mac("TLSblockedAtt", num(int((blk.status[att] == 403).sum()))); mac("TLSnAtt", num(int(att.sum())))
    mac("TLSblockedBen", num(int((blk.status[~att] == 403).sum()))); mac("TLSnBen", num(int((~att).sum())))
    rows = []
    names = {"direct": "Direct TLS (no proxy)", "proxy": "Decrypting proxy", "proxy_hcds": "Proxy + HCD-S (observe)",
             "proxy_block": "Proxy + HCD-S (block)"}
    for c, nm in names.items():
        s = sm[c]
        rows.append((nm, num(s["n"]), f"{s['p50_ms']:.2f}", f"{s['p95_ms']:.2f}", f"{s['p99_ms']:.2f}", num(s["intact"]), num(s["status_403"])))
        mac(f"TLS{c.replace('_', '')}Pfifty", f"{s['p50_ms']:.2f}"); mac(f"TLS{c.replace('_', '')}Pnn", f"{s['p99_ms']:.2f}")
    table("tab_tls", ["Condition", "Objects", "P50 ms", "P95 ms", "P99 ms", "Intact", "Blocked"], rows,
          "Encrypted Transport: HTTPS Downloads of a PAIRED Panel With and Without a Decrypting Proxy", "tab:tls",
          "@{}lrrrrrr@{}",
          note="Client-side time per object (request to last byte) over TLS~1.3 on the loopback interface, one "
               "persistent connection. Intact: body identical to the original (SHA-256). Blocked: responses replaced "
               "by 403 because HCD-S decided \\textsf{Suspicious}.")


def write_macros():
    lines = ["% Generated by experiments/50_report.py -- do not edit by hand."]
    for k, v in sorted(macros.items()):
        words = dict(zip("0123456789", ["Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"]))
        safe = "".join(words.get(ch, ch) for ch in k if ch.isalnum())
        lines.append(f"\\newcommand{{\\{safe}}}{{{v}}}")
    (OUT / "numbers.tex").write_text("\n".join(lines) + "\n")
    (R / "key_numbers.json").write_text(json.dumps(macros, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(REPO / "paper"))
    ap.add_argument("--parts", nargs="*", default=["e1", "e2", "e3", "e4", "e5", "e6", "e7", "cap", "w2", "tls"])
    a = ap.parse_args()
    OUT = Path(a.out)
    (OUT / "tables").mkdir(parents=True, exist_ok=True)
    parts = {"e1": e1, "e2": e2, "e3": e3, "e4": e4, "e5": e5, "e6": e6, "e7": e7, "cap": capacity_cost, "w2": w2, "tls": tls}
    need = {"e3": D / "PAIRED" / "composed.csv", "e7": D / "PAIRED" / "stats" / "cost_hcds_native.csv",
            "w2": D / "ADAPT2" / "hcds_v221.csv", "tls": D / "PAIRED" / "tls" / "summary.json"}
    for p in a.parts:
        if p in need and not need[p].exists():
            print(f"part {p} skipped: {need[p]} not found"); continue
        parts[p]()
    extra = R / "engine_numbers.json"
    if extra.exists():
        macros.update(json.loads(extra.read_text()))
    write_macros()
    print(f"{len(macros)} numbers, tables in {OUT / 'tables'}")
