#!/usr/bin/env python3
"""Standard validators as baselines for TIFF, MP4/HEIF and PDF (v2.3; review: "compare with JHOVE,
qpdf --check and MP4Box").

Objects: PAIRED2 (TIFF, MP4, HEIF carriers and appended derivatives), ADAPT2, the PDF pairs of
PAIRED, and the benign held-out files of these formats (wave-1 CONF PDFs, third-party CONF2 files).

A validator "flags" an object when:
  qpdf --check     exit status != 0 (2 = errors, 3 = warnings)
  JHOVE (PDF-hul / TIFF-hul)   status "Not well-formed" (column flagged); "not valid" is kept
                   separately (column strict: anything but "Well-Formed and valid")
  tiffinfo -D      exit status != 0 or a line with "Error"/"Warning" on stderr
  MP4Box -info     exit status != 0 or an "[iso file]" diagnostic on stderr (error, corrupt,
                   garbage, unknown box, truncated or incomplete box, invalid)
Output: results/validators/{decisions,summary}.csv.
"""
import argparse, csv, os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import pandas as pd

REPO = Path(__file__).resolve().parents[1]
OUT = REPO / "results" / "validators"
MP4_DIAG = re.compile(rb"\[iso file\][^\n]*(error|corrupt|garbage|unknown|truncat|incomplete|invalid)", re.I)
TOOLS = {"PDF": ["qpdf", "jhove"], "TIFF": ["tiffinfo", "jhove"], "MP4": ["mp4box"], "HEIF": ["mp4box"]}
JHOVE_MOD = {"PDF": "PDF-hul", "TIFF": "TIFF-hul"}


def run(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -9, b"", b"TIMEOUT"


def one(tool, path):
    if tool == "qpdf":
        rc, _, err = run(["qpdf", "--check", path])
        return int(rc != 0), f"rc={rc}"
    if tool == "tiffinfo":
        rc, _, err = run(["tiffinfo", "-D", path])
        return int(rc != 0 or b"Error" in err or b"Warning" in err), f"rc={rc}"
    if tool == "mp4box":
        rc, out, err = run(["MP4Box", "-info", path])
        return int(rc != 0 or bool(MP4_DIAG.search(err))), f"rc={rc}"
    raise ValueError(tool)


def jhove_batch(fmt, paths):
    """One JVM for many files; returns {path: (flag, status)}."""
    res = {}
    for i in range(0, len(paths), 200):
        part = paths[i:i + 200]
        rc, out, err = run(["jhove", "-m", JHOVE_MOD[fmt], "-h", "text"] + part, timeout=3600)
        cur = None
        for line in out.decode(errors="replace").splitlines():
            s = line.strip()
            if s.startswith("RepresentationInformation:"):
                cur = s.split(":", 1)[1].strip()
            elif s.startswith("Status:") and cur:
                st = s.split(":", 1)[1].strip()
                res[cur] = (int(not st.startswith("Well-Formed")), st)
        for p in part:
            res.setdefault(p, (None, "NO_OUTPUT"))
    return res


def objects(data):
    rows = []
    for coh in ("PAIRED2", "ADAPT2", "PAIRED"):
        o = pd.read_csv(Path(data) / coh / "observations.csv")
        o["path"] = o.path.str.replace("$HCDS_DATA", str(data), regex=False)
        o = o[o.format.isin(TOOLS)]
        if coh == "PAIRED":
            o = o[o.format == "PDF"]
        o["cohort"] = coh
        rows.append(o[["obs_id", "format", "label", "path", "cohort", "source"]])
    i1 = pd.read_csv(REPO / "manifests/corpora/index.csv"); i1 = i1[(i1.role == "CONF") & i1.format.isin(TOOLS)]
    i1["path"] = [str(Path(data) / "raw" / r) for r in i1.relpath]
    i2 = pd.read_csv(REPO / "manifests/corpora/index_wave2.csv")
    i2 = i2[(i2.role == "CONF2") & i2.format.isin(TOOLS) & ~i2.source.str.startswith("w2_gen")]
    i2["path"] = [str(Path(data) / "raw2" / r) for r in i2.relpath]
    for i, coh in ((i1, "BENIGN_CONF"), (i2, "BENIGN_CONF2")):
        rows.append(pd.DataFrame(dict(obs_id=i.sha256.str[:16], format=i.format, label=0, path=i.path, cohort=coh, source=i.source)))
    return pd.concat(rows, ignore_index=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.environ.get("HCDS_DATA") or "/data")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    O = objects(a.data)
    missing = [p for p in O.path if not Path(p).exists()]
    if missing:
        raise SystemExit(f"{len(missing)} object files not found, e.g. {missing[0]} (check --data / mounts)")
    out = []
    for fmt, tools in TOOLS.items():
        sub = O[O.format == fmt]
        for tool in tools:
            if tool == "jhove":
                r = jhove_batch(fmt, sub.path.tolist())
                flags = [r[p] for p in sub.path]
            else:
                with ThreadPoolExecutor(a.jobs) as ex:
                    flags = list(ex.map(lambda p: one(tool, p), sub.path))
            for (_, row), (f, detail) in zip(sub.iterrows(), flags):
                out.append(dict(obs_id=row.obs_id, cohort=row.cohort, format=fmt, label=row.label, source=row.source,
                                tool=tool, flagged=f, detail=detail))
            print(fmt, tool, len(sub), flush=True)
    D = pd.DataFrame(out); D.to_csv(OUT / "decisions.csv", index=False)
    D["strict"] = [int(f == 1 or (t == "jhove" and d != "Well-Formed and valid")) for f, t, d in zip(D.flagged, D.tool, D.detail)]
    D.to_csv(OUT / "decisions.csv", index=False)
    S = (D.groupby(["tool", "format", "cohort", "label"])
           .agg(n=("flagged", "size"), flagged=("flagged", lambda x: int((x == 1).sum())),
                strict=("strict", "sum"),
                no_output=("flagged", lambda x: int(x.isna().sum())))
           .reset_index())
    S["rate"] = 100 * S.flagged / S.n
    S.to_csv(OUT / "summary.csv", index=False)
    print(S.to_string(index=False))


if __name__ == "__main__":
    main()
