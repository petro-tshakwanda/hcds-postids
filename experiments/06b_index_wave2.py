#!/usr/bin/env python3
"""Index the second-wave corpora ($HCDS_DATA/raw2) into manifests/corpora/index_wave2.csv.

* identifies files by content (JPEG, PNG, GIF, WebP, HEIF/AVIF, PDF, TIFF and TIFF-based raw,
  MP4/MOV/3GP), not by extension;
* drops every file whose SHA-256 already appears in the wave-1 index (independence) and
  de-duplicates within wave 2;
* assigns roles fixed BEFORE any wave-2 adjudication (manuscript Section VI-A):
    DEV2    design of the TIFF and MP4 branches of policy v2.2 (w2_imagetiff, w2_mp4parse);
    STRESS2 fuzzing/proof-of-concept files, by path: fuzz|poc|crash|cve|issue|corrupt|oom|bug|invalid;
    CONF2   everything else: confirmation of v2.1c and v2.2 on independent producers.
"""
import csv
import hashlib
import os
import re
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
from hcds import mp4, tiff  # noqa: E402
from hcds.heif import identify as is_heif  # noqa: E402

DATA = Path(os.environ.get("HCDS_DATA", REPO / "data"))
RAW2 = DATA / "raw2"
DEV2 = {"w2_imagetiff", "w2_mp4parse"}
STRESS_RE = re.compile(r"(?i)fuzz|poc|crash|cve|issue|corrupt|oom|bug|invalid")
MIN_SIZE = 16


def fmt_of(data: bytes):
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data[:3] == b"\xff\xd8\xff":
        return "JPEG"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "GIF"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    if is_heif(data):
        return "HEIF"
    if data.startswith(b"%PDF-"):
        return "PDF"
    if tiff.identify(data):
        return "TIFF"
    if mp4.identify(data):
        return "MP4"
    return None


WAVE = int(os.environ.get("HCDS_WAVE", "2"))       # 3: third wave (raw3, index_wave3.csv; v2.3)
if WAVE == 3:
    RAW2, DEV2 = DATA / "raw3", set()


def role_of(src, rel):
    if STRESS_RE.search(rel):
        return f"STRESS{WAVE}"
    return f"DEV{WAVE}" if src in DEV2 else f"CONF{WAVE}"


def main():
    earlier = ["index.csv"] + (["index_wave2.csv"] if WAVE == 3 else [])
    wave1 = {r["sha256"] for f in earlier for r in csv.DictReader(open(REPO / "manifests" / "corpora" / f))}
    seen, rows, dropped = set(), [], 0
    for src in sorted(p.name for p in RAW2.iterdir() if p.is_dir() and not p.name.startswith("_")):
        for root, _, files in os.walk(RAW2 / src):
            for fn in sorted(files):
                p = Path(root) / fn
                if p.is_symlink() or not p.is_file() or p.stat().st_size < MIN_SIZE:
                    continue
                data = p.read_bytes()
                f = fmt_of(data)
                if f is None:
                    continue
                h = hashlib.sha256(data).hexdigest()
                if h in wave1:
                    dropped += 1
                    continue
                if h in seen:
                    continue
                seen.add(h)
                rel = str(p.relative_to(RAW2))
                rows.append({"sha256": h, "source": src, "role": role_of(src, rel), "format": f,
                             "size": len(data), "relpath": rel})
    out = REPO / "manifests" / "corpora" / f"index_wave{WAVE}.csv"
    with open(out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    s = Counter((r["source"], r["role"], r["format"]) for r in rows)
    with open(out.with_name(f"index_wave{WAVE}_summary.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["source", "role", "format", "files"])
        for (src, role, f), n in sorted(s.items()):
            w.writerow([src, role, f, n])
    print(f"{len(rows)} unique wave-{WAVE} files ({dropped} already in earlier waves, dropped)")
    for k, v in sorted(Counter((r["role"], r["format"]) for r in rows).items()):
        print(k, v)


if __name__ == "__main__":
    main()
