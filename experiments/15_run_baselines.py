#!/usr/bin/env python3
"""Structural-tool comparators on Panel B (manuscript Section VII-A4).

Arms and their pre-specified positive rules:
  EXIF_PRESENCE   ExifTool (-v3) reports a trailer of any kind after the image.
  EXIF_ADJ        ... and the trailer is not one ExifTool itself recognises
                  (e.g. Samsung trailer): 'Unknown trailer' / 'Trailer data after'.
  BINWALK_DEF     Binwalk 3 reports a validated signature at an offset > 0.
  BINWALK_EXH     same rule with --search-all.
  NATIVE          JPEG -> EXIF_ADJ, PNG -> pngcheck "additional data after IEND",
                  GIF -> gifsicle "trailing garbage". Generic warnings do not count.
A non-zero exit without a parseable decision is recorded as ERROR.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import hashlib
import os
from multiprocessing import Pool
import json
import re
import subprocess
import tempfile

from common import ROOT, SEED, read_csv, write_csv

UNKNOWN_RE = re.compile(r"Unknown trailer \(\d+ bytes|Trailer data after (PNG IEND|JPEG EOI|GIF)", re.I)
KNOWN_RE = re.compile(r"^\s*(?!Unknown)\w[\w ]* trailer \(\d+ bytes", re.I | re.M)


def run(cmd, timeout=120):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return -1, f"ERROR {e}"


def exiftool(path):
    """ExifTool names trailers only in verbose mode: '-v3' prints 'Unknown trailer (N bytes at
    offset X)' after a JPEG EOI, '<Name> trailer (...)' for trailers it recognises (e.g. Samsung),
    and '[minor] Trailer data after PNG IEND chunk' for PNG. It reports nothing after a GIF trailer."""
    rc, out = run(["exiftool", "-v3", "-validate", path])
    if rc < 0 or rc > 1:
        return "ERROR", "ERROR"
    unknown = bool(UNKNOWN_RE.search(out))
    known = bool(KNOWN_RE.search(out))
    return int(unknown or known), int(unknown)


def binwalk(path, exhaustive):
    """Binwalk 3 writes its JSON results only to a file (--log FILE); '-' is not stdout.
    Under CPU contention Binwalk 3.1.0 sometimes exits 0 with "Analyzed 0 files" and writes no
    log (none when the machine is otherwise idle). Binwalk therefore runs in its own serial pass
    after the other tools (see the end of this script), and such a run is retried."""
    res = None
    for _ in range(5):
        with tempfile.TemporaryDirectory() as td:
            log = os.path.join(td, "b.json")
            cmd = ["binwalk", "--quiet", "--log", log, path]
            if exhaustive:
                cmd.insert(1, "--search-all")
            rc, _ = run(cmd)
            if rc == 0 and os.path.exists(log):
                try:
                    res = json.load(open(log))
                    break
                except ValueError:
                    pass
    if res is None:
        return "ERROR"
    offsets = [m["offset"] for a in res for m in a.get("Analysis", {}).get("file_map", [])]
    return 1 if any(o > 0 for o in offsets) else 0


def pngcheck(path):
    rc, out = run(["pngcheck", path])
    if rc < 0:
        return "ERROR"
    if re.search(r"additional data after IEND", out, re.I):
        return 1
    return 0 if re.search(r"^OK:", out, re.M) else "ERROR"   # other failures = technical error


def gifsicle(path):
    rc, out = run(["gifsicle", "--info", path])
    if rc < 0:
        return "ERROR"
    if re.search(r"trailing garbage", out, re.I):
        return 1
    return "ERROR" if rc != 0 else 0


def decide(o):
    p = o["path"]
    pres, adj = exiftool(p)
    native = adj if o["format"] == "JPEG" else (pngcheck(p) if o["format"] == "PNG" else gifsicle(p))
    return {"obs_id": o["obs_id"], "carrier_id": o["carrier_id"], "label": o["label"],
            "format": o["format"], "EXIF_PRESENCE": pres, "EXIF_ADJ": adj,
            "BINWALK_DEF": None, "BINWALK_EXH": None, "NATIVE": native}


ap = argparse.ArgumentParser()
ap.add_argument("--cohort", default="PAIRED")
ap.add_argument("--corpus-source", default="",
                help="instead of a cohort: every JPEG/PNG/GIF file of one indexed source (benign), "
                     "written to results/baselines_<source>.csv")
ap.add_argument("--panel", type=int, default=0,
                help="carriers per format (JPEG, PNG, GIF), both pair members; 0 = all observations")
ap.add_argument("--jobs", type=int, default=os.cpu_count())
a = ap.parse_args()
if a.corpus_source:
    from pathlib import Path
    idx = Path(__file__).resolve().parents[1] / "manifests" / "corpora" / "index.csv"
    obs = [{"obs_id": r["sha256"], "carrier_id": r["sha256"], "label": "0", "format": r["format"],
            "path": str(ROOT / "raw" / r["relpath"])}
           for r in read_csv(idx) if r["source"] == a.corpus_source and r["format"] in ("JPEG", "PNG", "GIF")]
else:
    obs = [o for o in read_csv(ROOT / a.cohort / "observations.csv") if o["format"] in ("JPEG", "PNG", "GIF")]
if a.panel:
    key = lambda c: hashlib.sha256(f"{SEED}|panel|{c}".encode()).hexdigest()
    keep = set()
    for f in ("JPEG", "PNG", "GIF"):
        keep |= set(sorted({o["carrier_id"] for o in obs if o["format"] == f}, key=key)[: a.panel])
    obs = [o for o in obs if o["carrier_id"] in keep]
with Pool(a.jobs) as pool:
    rows = pool.map(decide, obs, chunksize=8)
for o, r in zip(obs, rows):                    # Binwalk alone, one file at a time (see binwalk())
    r["BINWALK_DEF"], r["BINWALK_EXH"] = binwalk(o["path"], False), binwalk(o["path"], True)
if a.corpus_source:
    from common import RESULTS
    write_csv(RESULTS / f"baselines_{a.corpus_source}.csv", rows)
else:
    write_csv(ROOT / a.cohort / "baselines.csv", rows)
print(f"baseline decisions for {len(rows)} observations")
