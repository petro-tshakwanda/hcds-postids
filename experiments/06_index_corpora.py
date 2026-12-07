#!/usr/bin/env python3
"""Index the raw corpora into frozen manifests (manuscript Section VI-A).

* identifies every file by content (magic bytes), not by extension;
* de-duplicates by SHA-256 across ALL sources (first source in SOURCE_ORDER wins);
* assigns each source a role fixed BEFORE any adjudication result was inspected:
    DEV     sources used to check the design of policy v2 (and nothing else);
    CONF    held-out sources used for every confirmatory estimate;
    STRESS  format test suites with deliberately malformed files (coverage/abstention only).
Writes manifests/corpora/index.csv (sha256, source, role, format, size, relpath) and a
per-source summary. Run after 05_fetch_public_corpora.sh (and 07_generate_encoded.py).
"""
import csv
import hashlib
import os
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from hcds.heif import identify as is_heif  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
DATA = Path(os.environ.get("HCDS_DATA", REPO / "data"))
RAW = DATA / "raw"

ROLE = {  # fixed a priori (see manuscript Section VI-A)
    "DEV": {"gif_album", "gif_scratch", "gif_nagios", "jpg_povray", "jpg_opencvdoc", "png_jsmath",
            "webp_blupimania", "pdf_texlive_science", "cam_exif_samples"},
    "STRESS": {"test_pillow", "test_libpng", "test_libjpegturbo", "test_libwebp", "test_libheif",
               "test_avif", "test_heifconf", "test_pdfjs"},
}
MIN_SIZE = 16


def fmt_of(head: bytes):
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if head[:3] == b"\xff\xd8\xff":
        return "JPEG"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "GIF"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "WEBP"
    if is_heif(head):
        return "HEIF"
    if head.startswith(b"%PDF-"):
        return "PDF"
    return None


def role_of(src):
    for r, s in ROLE.items():
        if src in s:
            return r
    return "CONF"


def main():
    sources = sorted(p.name for p in RAW.iterdir() if p.is_dir())
    # deterministic precedence: natural sources first, generated next, test suites last
    order = sorted(sources, key=lambda s: (s.startswith("test_"), s.startswith("gen_"), s))
    seen, rows = set(), []
    for src in order:
        for root, _, files in os.walk(RAW / src):
            for fn in sorted(files):
                p = Path(root) / fn
                if p.is_symlink() or not p.is_file():
                    continue
                size = p.stat().st_size
                if size < MIN_SIZE:
                    continue
                with open(p, "rb") as fh:
                    head = fh.read(64)
                f = fmt_of(head)
                if f is None:
                    continue
                h = hashlib.sha256(p.read_bytes()).hexdigest()
                if h in seen:
                    continue
                seen.add(h)
                rows.append({"sha256": h, "source": src, "role": role_of(src), "format": f, "size": size,
                             "relpath": str(p.relative_to(RAW))})
    out = REPO / "manifests" / "corpora" / "index.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    c = Counter((r["role"], r["format"]) for r in rows)
    s = Counter((r["source"], r["role"], r["format"]) for r in rows)
    with open(out.with_name("index_summary.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["source", "role", "format", "files"])
        for (src, role, f), n in sorted(s.items()):
            w.writerow([src, role, f, n])
    print(f"{len(rows)} unique files")
    for k in sorted(c):
        print(k, c[k])


if __name__ == "__main__":
    main()
