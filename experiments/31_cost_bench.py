#!/usr/bin/env python3
"""Computational cost campaign (manuscript Section VII-A6).

COST-A: one process-cold invocation per object (python -m hcds.cli scan FILE).
COST-B: native operational mode after warm-up; for HCD-S a persistent
        `hcds serve` process fed one path per line. For the external tools
        their own CLI is invoked per object (COST-A); ExifTool is also measured
        in its own persistent -stay_open mode (EXIFTOOL_STAY, COST-B).
Files are read once beforehand so that they sit in the page cache; runs are
sequential (parallelism = 1); the first --warmup objects are discarded.
Reports P50/P95/P99 latency (ms), throughput (objects/s), CPU % and peak RSS
(MiB, via /proc for the persistent server; ru_maxrss of children otherwise),
plus the per-object service times used by 32_mg1.py.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import json
import os
import resource
import subprocess
import sys
import time

import numpy as np

from common import ROOT, read_csv, write_csv

TOOLS = {
    "EXIFTOOL": lambda p: ["exiftool", "-v3", "-validate", p],      # the command used by 15_run_baselines.py
    "BINWALK_DEF": lambda p: ["binwalk", "--quiet", "--log", "/tmp/hcds_binwalk_bench.json", p],
    "BINWALK_EXH": lambda p: ["binwalk", "--search-all", "--quiet", "--log", "/tmp/hcds_binwalk_bench.json", p],
}


def summarize(name, lat, wall, cpu, rss):
    lat = np.asarray(lat) * 1e3
    return {"method": name, "n": len(lat), "P50_ms": np.percentile(lat, 50), "P95_ms": np.percentile(lat, 95),
            "P99_ms": np.percentile(lat, 99), "mean_ms": lat.mean(), "throughput_obj_s": len(lat) / wall,
            "cpu_pct": 100 * cpu / wall, "rss_max_mib": rss, "cs2": lat.var() / lat.mean() ** 2}


def bench_cmd(name, paths, mk):
    lat = []
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.perf_counter()
    for p in paths:
        t = time.perf_counter()
        subprocess.run(mk(p), capture_output=True)
        lat.append(time.perf_counter() - t)
    wall = time.perf_counter() - t0
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)
    return summarize(name, lat, wall, cpu, r1.ru_maxrss / 1024), lat


def bench_hcds_persistent(paths, warmup, policy="v2"):
    proc = subprocess.Popen([sys.executable, "-m", "hcds.cli", "--policy", policy, "serve"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True, bufsize=1)
    for p in paths[:warmup]:
        proc.stdin.write(p + "\n"); proc.stdout.readline()
    lat, peak = [], 0
    pid = proc.pid
    def cpu_s():
        with open(f"/proc/{pid}/stat") as fh:
            f = fh.read().split()
        return (int(f[13]) + int(f[14])) / os.sysconf("SC_CLK_TCK")
    c0, t0 = cpu_s(), time.perf_counter()
    for p in paths[warmup:]:
        t = time.perf_counter()
        proc.stdin.write(p + "\n"); json.loads(proc.stdout.readline())
        lat.append(time.perf_counter() - t)
        if len(lat) % 200 == 0:
            with open(f"/proc/{pid}/status") as fh:
                peak = max(peak, int([l for l in fh if l.startswith("VmHWM")][0].split()[1]) / 1024)
    wall, cpu = time.perf_counter() - t0, cpu_s() - c0
    with open(f"/proc/{pid}/status") as fh:
        peak = max(peak, int([l for l in fh if l.startswith("VmHWM")][0].split()[1]) / 1024)
    proc.stdin.close(); proc.wait()
    return summarize(f"HCDS-{policy}", lat, wall, cpu, peak), lat


def bench_exiftool_stay_open(paths, warmup):
    """ExifTool's own persistent mode (-stay_open), the fairest operational setting for ExifTool."""
    proc = subprocess.Popen(["exiftool", "-stay_open", "True", "-@", "-"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
    def one(p):
        proc.stdin.write(f"-v3\n-validate\n{p}\n-execute\n")
        while not proc.stdout.readline().startswith("{ready}"):
            pass
    for p in paths[:warmup]:
        one(p)
    pid, lat = proc.pid, []
    def cpu_s():
        with open(f"/proc/{pid}/stat") as fh:
            f = fh.read().split()
        return (int(f[13]) + int(f[14])) / os.sysconf("SC_CLK_TCK")
    c0, t0 = cpu_s(), time.perf_counter()
    for p in paths[warmup:]:
        t = time.perf_counter(); one(p); lat.append(time.perf_counter() - t)
    wall, cpu = time.perf_counter() - t0, cpu_s() - c0
    with open(f"/proc/{pid}/status") as fh:
        peak = int([l for l in fh if l.startswith("VmHWM")][0].split()[1]) / 1024
    proc.stdin.write("-stay_open\nFalse\n"); proc.stdin.close(); proc.wait()
    return summarize("EXIFTOOL_STAY", lat, wall, cpu, peak), lat


ap = argparse.ArgumentParser()
ap.add_argument("--cohort", required=True)
ap.add_argument("--warmup", type=int, default=50)
ap.add_argument("--tools", nargs="*", default=["HCDS"], help="HCDS EXIFTOOL EXIFTOOL_STAY BINWALK_DEF BINWALK_EXH")
ap.add_argument("--cold", action="store_true", help="also run COST-A for HCD-S")
ap.add_argument("--policies", nargs="+", default=["v2"])
ap.add_argument("--max-objects", type=int, default=0, help="0 = all observations")
ap.add_argument("--tag", default="")
a = ap.parse_args()
D = ROOT / a.cohort
paths = [o["path"] for o in read_csv(D / "observations.csv")]
if a.max_objects:
    paths = paths[: a.max_objects]
for p in paths:  # preload into page cache
    with open(p, "rb") as fh:
        fh.read()
res, svc = [], {}
if "HCDS" in a.tools:
    for pol in a.policies:
        s, lat = bench_hcds_persistent(paths, a.warmup, pol)
        res.append({**s, "regime": "COST-B"}); svc[f"HCDS-{pol}"] = lat
        if a.cold:
            cold = paths[a.warmup: a.warmup + 1000]
            s, _ = bench_cmd(f"HCDS-{pol}", cold, lambda p, pol=pol: [sys.executable, "-m", "hcds.cli", "--policy", pol, "scan", p])
            res.append({**s, "regime": "COST-A"})
for t in a.tools:
    if t in TOOLS:
        for p in paths[:a.warmup]:
            subprocess.run(TOOLS[t](p), capture_output=True)
        s, lat = bench_cmd(t, paths[a.warmup:], TOOLS[t])
        res.append({**s, "regime": "COST-A"}); svc[t] = lat       # one process per object
    elif t == "EXIFTOOL_STAY":
        s, lat = bench_exiftool_stay_open(paths, a.warmup)
        res.append({**s, "regime": "COST-B"}); svc[t] = lat
write_csv(D / "stats" / f"cost{a.tag}.csv", res)
with open(D / "stats" / f"service_times{a.tag}.json", "w") as fh:
    json.dump(svc, fh)
for r in res:
    print({k: (round(v, 3) if isinstance(v, float) else v) for k, v in r.items()})
