#!/usr/bin/env python3
"""Truncation cohort (experiment E5): incomplete files, with and without appended data.

For each carrier x of cohort <C> (built by 08_sample_cohort.py), a cut point k is drawn
deterministically in [0.30, 0.95]*|x| (download interrupted mid-stream); files above
--cap bytes are cut at --cap instead (size-capped acquisition, as in the NapierOne 1-MiB GIFs).
Benign object: x[:k]. Attack object: x[:k] || p with the A1-APPEND payload of 03_make_derivatives.
Writes $HCDS_DATA/<C>/observations.csv in the same schema as 03_make_derivatives.py.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import importlib.util
from pathlib import Path

from common import CONTENT_TYPES, EXT, ROOT, SIZES, read_csv, rng_for, sha256_file, write_csv

spec = importlib.util.spec_from_file_location("deriv", Path(__file__).with_name("03_make_derivatives.py"))
ap = argparse.ArgumentParser()
ap.add_argument("--cohort", required=True)
ap.add_argument("--cap", type=int, default=64 << 10)
a = ap.parse_args()

# reuse the A1 payload generator without running 03_make_derivatives' main code
src = Path(__file__).with_name("03_make_derivatives.py").read_text()
ns: dict = {"__file__": str(Path(__file__).with_name("03_make_derivatives.py"))}
exec(src.split("ap = argparse.ArgumentParser()")[0], ns)  # defines WORDS, _fragment_pool, payload
payload, pool = ns["payload"], ns["_fragment_pool"](None)

D = ROOT / a.cohort
out = D / "truncated"
out.mkdir(parents=True, exist_ok=True)
strata = [(c, s) for c in CONTENT_TYPES for s in SIZES]
obs = []
for i, c in enumerate(read_csv(D / "carriers.csv")):
    x = Path(c["path"]).read_bytes()
    r = rng_for("trunc", c["carrier_id"])
    k = a.cap if len(x) > a.cap else int(len(x) * r.uniform(0.30, 0.95))
    kind, size = strata[i % len(strata)]
    ben = out / f"{c['carrier_id']}-T{EXT[c['format']]}"
    att = out / f"{c['carrier_id']}-T+A1{EXT[c['format']]}"
    ben.write_bytes(x[:k])
    att.write_bytes(x[:k] + payload(kind, size, rng_for("payload", c["carrier_id"]), pool))
    base = {"carrier_id": c["carrier_id"], "source": c["source"], "format": c["format"], "cut": k,
            "capped": int(len(x) > a.cap)}
    obs.append({**base, "obs_id": c["carrier_id"] + "-T", "label": 0, "role": "benign", "content_type": "",
                "payload_size": 0, "path": str(ben), "sha256": sha256_file(ben)})
    obs.append({**base, "obs_id": c["carrier_id"] + "-T+A1", "label": 1, "role": "attack", "content_type": kind,
                "payload_size": size, "path": str(att), "sha256": sha256_file(att)})
write_csv(D / "observations.csv", obs)
print(f"{a.cohort}: {len(obs)} truncation observations")
