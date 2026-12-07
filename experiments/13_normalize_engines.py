#!/usr/bin/env python3
"""Normalise native engine outputs to Y_m(x) in {P, N, I, E} (manuscript Eq. (multi_native_space)).

Alert-to-object mapping: an alert is attributed to an object when its
(client IP, client port) matches the object's flow in object_map.csv, in either
direction. P = at least one alert/notice/signature mapped to the object;
N = engine ran successfully on the shard and nothing mapped; E = the engine
failed on the shard (listed in errors.txt) or no output exists; I is reserved
for engines that emit an explicit undecided state (none observed).
ClamAV: P = "FOUND", N = "OK", E = "ERROR"/missing line.
Rules are fixed BEFORE comparison with ground truth.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

from common import ROOT, read_csv, write_csv

ap = argparse.ArgumentParser()
ap.add_argument("--cohort", required=True)
ap.add_argument("--control", action="store_true", help="read engines_control/ and write engines_control.csv")
a = ap.parse_args()
D = ROOT / a.cohort
E = D / ("engines_control" if a.control else "engines")
omap = read_csv(D / "object_map.csv")
key2obj = {(m["client_ip"], int(m["client_port"])): m["obs_id"] for m in omap}
shard_of = {m["obs_id"]: m["pcap"].removesuffix(".pcap") for m in omap}
failed = defaultdict(set)
if (E / "errors.txt").exists():
    for ln in (E / "errors.txt").read_text().splitlines():
        m = re.match(r"(\w+) failed on (\S+)", ln)
        if m:
            failed[m.group(1)].add(m.group(2))


def hit(src, sport, dst, dport):
    return key2obj.get((src, int(sport))) or key2obj.get((dst, int(dport)))


pos = {e: set() for e in ("snort", "suricata", "zeek")}
for f in (E / "snort").glob("*/alert_json.txt"):
    for ln in f.read_text().splitlines():
        j = json.loads(ln)
        o = hit(j["src_addr"], j["src_port"], j["dst_addr"], j["dst_port"])
        if o:
            pos["snort"].add(o)
for f in (E / "suricata").glob("*/eve.json"):
    for ln in f.read_text().splitlines():
        j = json.loads(ln)
        if j.get("event_type") == "alert":
            o = hit(j["src_ip"], j["src_port"], j["dest_ip"], j["dest_port"])
            if o:
                pos["suricata"].add(o)
for f in list((E / "zeek").glob("*/notice.log")) + list((E / "zeek").glob("*/signatures.log")):
    hdr = None
    for ln in f.read_text().splitlines():
        if ln.startswith("#fields"):
            hdr = ln.split("\t")[1:]
        elif not ln.startswith("#") and hdr:
            r = dict(zip(hdr, ln.split("\t")))
            o = hit(r.get("id.orig_h", "-"), r.get("id.orig_p", "0") if r.get("id.orig_p", "-") != "-" else 0,
                    r.get("id.resp_h", "-"), r.get("id.resp_p", "0") if r.get("id.resp_p", "-") != "-" else 0)
            if o:
                pos["zeek"].add(o)
clam = {}
cf = E / "clamav" / "clamscan.txt"
if cf.exists():
    for ln in cf.read_text().splitlines():
        m = re.match(r"(.+): (.+) (FOUND|OK|ERROR)$", ln) or re.match(r"(.+): (OK)$", ln)
        if m:
            clam[m.group(1)] = {"FOUND": "P", "OK": "N"}.get(m.groups()[-1], "E")

rows = []
for o in read_csv(D / "observations.csv"):
    oid, sh = o["obs_id"], shard_of[o["obs_id"]]
    r = {"obs_id": oid, "carrier_id": o["carrier_id"], "label": o["label"], "format": o["format"]}
    for e in ("snort", "suricata", "zeek"):
        ran = (E / e / sh).exists() and sh not in failed[e]
        r[e] = "P" if oid in pos[e] else ("N" if ran else "E")
    r["clamav"] = "NA" if (E / "clamav" / "DISABLED").exists() else clam.get(o["path"], "E")
    rows.append(r)
write_csv(D / ("engines_control.csv" if a.control else "engines.csv"), rows)
print({e: sum(r[e] == "P" for r in rows) for e in ("snort", "suricata", "zeek", "clamav")})
