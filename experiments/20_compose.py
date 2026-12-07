#!/usr/bin/env python3
"""Compose decisions: policies P1-P5 (Snort) and D_Post^(m) for every engine.

P1 = S ; P2 = H_S ; P3 = P5 = S=1 ? 1 : H_S ; P4 = S=0 ? 0 : H_S.
NATIVE_any / POST_any: the union of all engines that ran (ClamAV excluded when NA).
D_Post^(m) = 1 if Y_m = P else H_S (abstention/technical error kept as is).
MIN-PT = 1 iff a canonical boundary was resolved and the residual is > 0.
If engines.csv is absent (smoke test without IDS), --mock-engine N sets every
engine to N, which is only meant to exercise the code path.
Output: $HCDS_DATA/<cohort>/composed.csv with values in {1, 0, ABS, ERR}.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse

from common import ROOT, read_csv, write_csv

ap = argparse.ArgumentParser()
ap.add_argument("--cohort", required=True)
ap.add_argument("--mock-engine", action="store_true")
ap.add_argument("--control", action="store_true", help="compose the positive-control engine run (engines_control.csv)")
a = ap.parse_args()
D = ROOT / a.cohort
H = {r["obs_id"]: r for r in read_csv(D / "hcds.csv")}
if a.mock_engine:
    ENG = {k: {"snort": "N", "suricata": "N", "zeek": "N", "clamav": "N"} for k in H}
else:
    ENG = {r["obs_id"]: r for r in read_csv(D / ("engines_control.csv" if a.control else "engines.csv"))}


def hs(h):
    if h["status"] != "OK":
        return "ERR"
    return "ABS" if h["h_s"] == "" else int(h["h_s"])


def min_pt(h):
    """Minimal post-terminal policy: positive iff residual > 0 beyond a resolved boundary."""
    if h["status"] != "OK":
        return "ERR"
    if h["parse_state"] == "C":
        return 1 if int(h["residual"]) > 0 else 0
    return 0 if h["parse_state"] == "A" else "ABS"


def native(y):
    return {"P": 1, "N": 0, "I": "ABS", "E": "ERR", "NA": "NA"}[y]


rows = []
for oid, h in H.items():
    e, x = ENG[oid], hs(h)
    s = native(e["snort"])
    r = {k: h[k] for k in ("obs_id", "carrier_id", "label", "format", "source", "content_type", "payload_size")}
    r.update({"HCDS": x, "MIN_PT": min_pt(h),
              "P1": s, "P2": x,
              "P3": 1 if s == 1 else x,          # Eq. (2): H_S whenever S is not positive
              "P4": (x if s == 1 else 0) if s in (0, 1) else s})
    r["P5"] = r["P3"]
    for m in ("snort", "suricata", "zeek", "clamav"):
        y = e[m]
        r[f"NATIVE_{m}"] = native(y)
        r[f"POST_{m}"] = "NA" if y == "NA" else (1 if y == "P" else x)
    act = [e[m] for m in ("snort", "suricata", "zeek", "clamav") if e[m] != "NA"]
    r["NATIVE_any"] = 1 if "P" in act else (0 if all(v == "N" for v in act) else "ERR")
    r["POST_any"] = 1 if "P" in act else x
    rows.append(r)
write_csv(D / ("composed_control.csv" if a.control else "composed.csv"), rows)
print(f"composed {len(rows)} observations")
