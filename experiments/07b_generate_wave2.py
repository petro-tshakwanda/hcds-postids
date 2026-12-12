#!/usr/bin/env python3
"""Encoder-produced benign TIFF and MP4/MOV files for the second wave (sources w2_gen_tiff_pillow,
w2_gen_mp4_ffmpeg), written to $HCDS_DATA/raw2/. Run INSIDE the container (pinned encoders):
  Pillow 11.0.0 (libtiff)  : TIFF with no compression, LZW, Deflate, PackBits, JPEG (80 files each)
  ffmpeg 6.1.1 (libx264, -threads 3: x264 output depends on its thread count)   : 2-second H.264 clips from still images, muxed as MP4 (moov at end),
                             MP4 with faststart, fragmented MP4 and QuickTime MOV (75 files each)
Inputs: a deterministic sample of wave-1 CONF JPEGs, ranked by SHA-256(relpath + "|wave2"), i.e.
a different sample from 07_generate_encoded.py. Then run 06b_index_wave2.py.
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DATA = Path(os.environ.get("HCDS_DATA", REPO / "data"))
RAW, RAW2 = DATA / "raw", DATA / "raw2"
INPUT_SOURCES = ["jpg_blenderdoc", "jpg_endlesssky", "jpg_freedroid", "jpg_stk", "jpg_alienarena"]
TIFF_MODES = ["raw", "tiff_lzw", "tiff_adobe_deflate", "packbits", "jpeg"]
MP4_MODES = {
    "mp4": (".mp4", []),
    "mp4_faststart": (".mp4", ["-movflags", "+faststart"]),
    "fmp4": (".mp4", ["-movflags", "+frag_keyframe+empty_moov+default_base_moof"]),
    "mov": (".mov", []),
}


def inputs(n):
    files = []
    for s in INPUT_SOURCES:
        for p in sorted((RAW / s).rglob("*")):
            if p.is_file() and p.stat().st_size > 4096:
                with open(p, "rb") as fh:
                    if fh.read(3) == b"\xff\xd8\xff":
                        files.append(p)
    files.sort(key=lambda p: hashlib.sha256((str(p.relative_to(RAW)) + "|wave2").encode()).hexdigest())
    return files[:n]


def main():
    from PIL import Image
    ins = inputs(400 + 300)
    if len(ins) < 700:
        sys.exit("not enough JPEG inputs: run 05_fetch_public_corpora.sh first")
    out = RAW2 / "w2_gen_tiff_pillow"
    out.mkdir(parents=True, exist_ok=True)
    ok = 0
    for i, p in enumerate(ins[:400]):
        mode = TIFF_MODES[i % len(TIFF_MODES)]
        dst = out / f"{i:05d}_{mode}.tif"
        if not dst.exists():
            try:
                im = Image.open(p).convert("RGB")
                im.save(dst, format="TIFF", compression=None if mode == "raw" else mode)
            except Exception as exc:                     # noqa: BLE001
                print("skip", p, exc)
                continue
        ok += 1
    print(f"w2_gen_tiff_pillow: {ok}/400")
    out = RAW2 / "w2_gen_mp4_ffmpeg"
    out.mkdir(parents=True, exist_ok=True)
    ok = 0
    modes = list(MP4_MODES)
    for i, p in enumerate(ins[400:700]):
        mode = modes[i % len(modes)]
        ext, flags = MP4_MODES[mode]
        dst = out / f"{i:05d}_{mode}{ext}"
        if not dst.exists():
            cmd = ["ffmpeg", "-loglevel", "error", "-y", "-loop", "1", "-t", "2", "-framerate", "10", "-i", str(p),
                   "-vf", "scale=320:-2", "-c:v", "libx264", "-preset", "veryfast", "-threads", "3", "-pix_fmt", "yuv420p",
                   "-bitexact", "-map_metadata", "-1", *flags, str(dst)]
            r = subprocess.run(cmd, capture_output=True)
            if r.returncode != 0:
                print("skip", p, r.stderr[-200:])
                continue
        ok += 1
    print(f"w2_gen_mp4_ffmpeg: {ok}/300")
    lock = REPO / "manifests" / "corpora" / "encoders_wave2.lock"
    v = lambda pkg: subprocess.run(["dpkg-query", "-W", "-f=${Version}", pkg], capture_output=True, text=True).stdout
    import PIL
    lock.write_text(f"pillow {PIL.__version__}\nffmpeg {v('ffmpeg')}\nlibx264-164 {v('libx264-164')}\n")


if __name__ == "__main__":
    main()
