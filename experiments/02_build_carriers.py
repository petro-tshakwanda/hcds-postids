#!/usr/bin/env python3
"""Materialise carriers listed in a manifest into $HCDS_DATA/<cohort>/carriers/.

Files are copied byte-for-byte and their SHA-256 is re-verified, except for
BOSSBase (grayscale PGM), which is converted to JPEG (quality 95, 4:2:0),
PNG (lossless) and GIF (adaptive palette) with Pillow, as in the DEV corpus.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import shutil
from pathlib import Path

from PIL import Image

from common import EXT, ROOT, read_csv, sha256_file, write_csv

ap = argparse.ArgumentParser()
ap.add_argument("--manifest", required=True)
ap.add_argument("--root", required=True, type=Path, help="dataset root used for relpath")
ap.add_argument("--bossbase-convert", action="store_true")
a = ap.parse_args()

rows = read_csv(a.manifest)
cohort = rows[0]["cohort"]
outdir = ROOT / cohort / "carriers"
outdir.mkdir(parents=True, exist_ok=True)
built = []
for r in rows:
    src = a.root / r["relpath"]
    if a.bossbase_convert:
        im = Image.open(src).convert("L")
        for fmt in ("JPEG", "PNG", "GIF"):
            dst = outdir / f"{r['carrier_id']}-{fmt}{EXT[fmt]}"
            if fmt == "JPEG":
                im.save(dst, "JPEG", quality=95, subsampling=2)
            elif fmt == "PNG":
                im.save(dst, "PNG", optimize=False)
            else:
                im.convert("P", palette=Image.ADAPTIVE).save(dst, "GIF")
            built.append({**r, "carrier_id": f"{r['carrier_id']}-{fmt}", "format": fmt,
                          "path": str(dst), "sha256": sha256_file(dst)})
    else:
        dst = outdir / f"{r['carrier_id']}{EXT[r['format']]}"
        shutil.copyfile(src, dst)
        h = sha256_file(dst)
        if h != r["sha256"]:
            raise SystemExit(f"SHA-256 mismatch for {src}: dataset differs from manifest")
        built.append({**r, "path": str(dst)})
write_csv(ROOT / cohort / "carriers.csv", built)
print(f"{len(built)} carriers -> {outdir}")
