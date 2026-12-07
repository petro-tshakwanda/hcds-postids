#!/usr/bin/env python3
"""Generate a small synthetic carrier cohort (no dataset download needed).

Used only by the smoke test (`make smoke`) to exercise the whole pipeline.
Synthetic results are NOT comparable with the manuscript's numbers.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse

from PIL import Image

from common import EXT, ROOT, rng_for, sha256_file, write_csv

ap = argparse.ArgumentParser()
ap.add_argument("--cohort", default="SMOKE")
ap.add_argument("--per-format", type=int, default=16)
a = ap.parse_args()

out = ROOT / a.cohort / "carriers"
out.mkdir(parents=True, exist_ok=True)
rows = []
for fmt in ("JPEG", "PNG", "GIF"):
    for i in range(a.per_format):
        cid = f"{a.cohort}-{fmt}-{i:05d}"
        r = rng_for("synthetic", cid)
        w, h = r.randint(48, 160), r.randint(48, 160)
        im = Image.new("RGB", (w, h))
        px = im.load()
        a0, a1, a2 = r.randint(1, 9), r.randint(1, 9), r.randint(0, 255)
        for y in range(h):
            for x in range(w):
                px[x, y] = ((a0 * x + a2) % 256, (a1 * y) % 256, (x * y + a2) % 256)
        p = out / f"{cid}{EXT[fmt]}"
        if fmt == "GIF":
            im.convert("P", palette=Image.ADAPTIVE).save(p, "GIF")
        elif fmt == "JPEG":
            im.save(p, "JPEG", quality=90)
        else:
            im.save(p, "PNG")
        rows.append({"carrier_id": cid, "cohort": a.cohort, "source": "SYNTHETIC",
                     "format": fmt, "relpath": p.name, "sha256": sha256_file(p), "path": str(p)})
write_csv(ROOT / a.cohort / "carriers.csv", rows)
print(f"{len(rows)} synthetic carriers -> {out}")
