"""Shared constants and helpers for the experiment pipeline."""
from __future__ import annotations

import csv
import hashlib
import os
import random
from pathlib import Path

ROOT = Path(os.environ.get("HCDS_DATA", Path(__file__).resolve().parents[1] / "data"))
SEED = int(os.environ.get("HCDS_SEED", "20260513"))

FORMATS = ["JPEG", "PNG", "GIF", "WEBP", "HEIF", "PDF", "TIFF", "MP4"]   # TIFF, MP4: policy v2.2 (wave 2)
EXT = {"JPEG": ".jpg", "PNG": ".png", "GIF": ".gif", "WEBP": ".webp", "HEIF": ".heif", "PDF": ".pdf",
       "TIFF": ".tif", "MP4": ".mp4"}
RAW = ROOT / "raw"
RESULTS = Path(os.environ.get("HCDS_RESULTS", Path(__file__).resolve().parents[1] / "results"))
INDEX = Path(__file__).resolve().parents[1] / "manifests" / "corpora" / "index.csv"
CONTENT_TYPES = ["TEXT", "RANDOM", "FILE_FRAGMENT", "ENCODED"]
SIZES = [32, 512, 8192, 131072]


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rng_for(*keys) -> random.Random:
    """Deterministic per-object PRNG derived from the global seed and keys."""
    h = hashlib.sha256(("|".join(map(str, (SEED,) + keys))).encode()).digest()
    return random.Random(int.from_bytes(h[:8], "big"))


def read_csv(p):
    with open(p, newline="") as fh:
        return list(csv.DictReader(fh))


def write_csv(p, rows, fields=None):
    p = Path(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    fields = fields or list(rows[0].keys())
    with open(p, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
