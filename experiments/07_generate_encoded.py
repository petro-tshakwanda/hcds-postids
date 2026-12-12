#!/usr/bin/env python3
"""Encoder-produced benign WebP, HEIC and AVIF files (sources gen_webp_cwebp, gen_heic_libheif,
gen_avif_libheif), encoded from a deterministic sample of held-out (CONF) JPEG sources.

Ubuntu 24.04 encoders (pinned in manifests/corpora/encoders.lock):
  cwebp (webp 1.3.2)  -q 80 -m 4 ;  heif-enc (libheif 1.17.6, x265)  -q 50 ;  heif-enc --avif (aom) -q 50
Run after 05_fetch_public_corpora.sh, then re-run 06_index_corpora.py.
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DATA = Path(os.environ.get("HCDS_DATA", REPO / "data"))
RAW = DATA / "raw"
N = int(os.environ.get("HCDS_GEN_N", "600"))
INPUT_SOURCES = ["jpg_blenderdoc", "jpg_endlesssky", "jpg_freedroid", "jpg_stk", "jpg_alienarena"]
ENCODERS = {
    "gen_webp_cwebp": (".webp", lambda i, o: ["cwebp", "-quiet", "-q", "80", "-m", "4", i, "-o", o]),
    "gen_heic_libheif": (".heic", lambda i, o: ["heif-enc", "-q", "50", "-o", o, i]),
    "gen_avif_libheif": (".avif", lambda i, o: ["heif-enc", "--avif", "-q", "50", "-o", o, i]),
}


def jpeg_inputs():
    files = []
    for s in INPUT_SOURCES:
        for p in sorted((RAW / s).rglob("*")):
            if p.is_file() and p.stat().st_size > 2048:
                with open(p, "rb") as fh:
                    if fh.read(3) == b"\xff\xd8\xff":
                        files.append(p)
    files.sort(key=lambda p: hashlib.sha256(str(p.relative_to(RAW)).encode()).hexdigest())
    return files[:N]


def main():
    inputs = jpeg_inputs()
    if not inputs:
        sys.exit("no JPEG inputs: run 05_fetch_public_corpora.sh first")
    # the encoders must be the locked versions (environment/install/85_encoders.sh), or the files differ
    lock = REPO / "manifests" / "corpora" / "encoders.lock"
    want = dict(line.split() for line in lock.read_text().splitlines() if line.strip())
    for pkg, ver in want.items():
        have = subprocess.run(["dpkg-query", "-W", "-f=${Version}", pkg], capture_output=True, text=True).stdout
        if have != ver:
            sys.exit(f"encoder package {pkg}: installed {have or 'none'}, locked {ver}; "
                     "run: bash environment/install/85_encoders.sh")
    failed = 0
    for src, (ext, cmd) in ENCODERS.items():
        out = RAW / src
        out.mkdir(parents=True, exist_ok=True)
        ok = 0
        for i, p in enumerate(inputs):
            dst = out / f"{i:05d}{ext}"
            if dst.exists():
                ok += 1
                continue
            r = subprocess.run(cmd(str(p), str(dst)), capture_output=True)
            ok += r.returncode == 0 and dst.exists()
        print(f"{src}: {ok}/{len(inputs)} encoded")
        failed += len(inputs) - ok
    if failed:
        sys.exit(f"{failed} encodings failed")


if __name__ == "__main__":
    main()
