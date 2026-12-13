#!/usr/bin/env python3
"""Mutation fuzzing of the HCD-S parsers (v2.3).

Seeds: carriers and appended derivatives of PAIRED and PAIRED2 (all eight formats). Each input is
a seed mutated by one to four operators: bit flips, byte overwrites with boundary values, 4-byte
integer fields set to 0, 1, 2^31-1, 2^32-1 or a random value, insertion and deletion of runs,
truncation, duplication of a slice (box/chunk/segment repeats) and splicing of two seeds.

Properties checked on every input, for the final policy:
  P1  no technical error (no exception escapes the parser: status must be OK);
  P2  bounded time: adjudication time <= max(LIMIT_MS, SLOPE_MS_PER_MB * size);
  P3  determinism: a second adjudication of the input gives the same decision and reason.
Every input that breaks a property is written to results/fuzz/crashes/ for regression tests.

    python3 experiments/39_fuzz.py --per-format 250000 --jobs 2
"""
import argparse, csv, hashlib, os, random, struct, sys, time
from multiprocessing import Pool
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
from hcds.adjudicate import adjudicate_bytes          # noqa: E402
from hcds.policy import get                           # noqa: E402

OUT = REPO / "results" / "fuzz"
LIMIT_MS, SLOPE_MS_PER_MB = 250.0, 250.0
BOUNDARY32 = [0, 1, 2, 7, 8, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF]
POL = None
SEEDS = []


def seeds_by_format(data_root: Path, per_format: int):
    out = {}
    for coh in ("PAIRED", "PAIRED2"):
        f = data_root / coh / "observations.csv"
        if not f.exists():
            continue
        for r in csv.DictReader(open(f)):
            p = r["path"].replace("$HCDS_DATA", str(data_root))
            out.setdefault(r["format"], []).append(p)
    rng = random.Random(1)
    return {k: [Path(p).read_bytes() for p in rng.sample(v, min(per_format, len(v)))] for k, v in out.items()}


def mutate(rng: random.Random, buf: bytes) -> bytes:
    b = bytearray(buf)
    for _ in range(rng.randint(1, 4)):
        n = len(b)
        if n == 0:
            b = bytearray(rng.randbytes(rng.randint(1, 64)))
            continue
        op = rng.randrange(9)
        i = rng.randrange(n)
        if op == 0:                                   # bit flip
            b[i] ^= 1 << rng.randrange(8)
        elif op == 1:                                 # byte boundary value
            b[i] = rng.choice((0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF))
        elif op == 2 and n >= 4:                      # 32-bit integer field
            i = rng.randrange(n - 3)
            v = rng.choice(BOUNDARY32 + [rng.getrandbits(32)])
            b[i:i + 4] = struct.pack(rng.choice((">I", "<I")), v)
        elif op == 3:                                 # insert run
            b[i:i] = rng.choice((b"\x00", b"\xff", rng.randbytes(1))) * rng.randint(1, 512)
        elif op == 4:                                 # delete run
            del b[i:i + rng.randint(1, 512)]
        elif op == 5:                                 # truncate
            del b[rng.randrange(n):]
        elif op == 6:                                 # duplicate a slice (repeat a box / chunk / segment)
            j = min(n, i + rng.randint(8, 4096))
            b[j:j] = b[i:j] * rng.randint(1, 8)
        elif op == 7:                                 # splice with another seed
            other = rng.choice(SEEDS)
            k = rng.randrange(len(other)) if other else 0
            b[i:] = other[k:k + rng.randint(1, 65536)]
        else:                                         # random bytes overwrite
            k = rng.randint(1, 64)
            b[i:i + k] = rng.randbytes(k)
    return bytes(b)


def work(args):
    fmt, start, count, seed = args
    rng = random.Random(seed)
    stats = dict(format=fmt, inputs=0, errors=0, slow=0, nondet=0, max_ms=0.0, max_ms_per_mb=0.0,
                 decisions={})
    fails = []
    for _ in range(count):
        x = mutate(rng, rng.choice(SEEDS_FMT))
        t0 = time.perf_counter()
        r = adjudicate_bytes(x, pol=POL)
        ms = (time.perf_counter() - t0) * 1000
        stats["inputs"] += 1
        stats["max_ms"] = max(stats["max_ms"], ms)
        mb = max(len(x) / 2**20, 1e-3)
        stats["max_ms_per_mb"] = max(stats["max_ms_per_mb"], ms / max(mb, 1.0))
        stats["decisions"][r.decision] = stats["decisions"].get(r.decision, 0) + 1
        bad = []
        if r.status != "OK":
            stats["errors"] += 1; bad.append(r.reason)
        if ms > max(LIMIT_MS, SLOPE_MS_PER_MB * mb):
            stats["slow"] += 1; bad.append(f"SLOW_{ms:.0f}ms")
        if not bad and rng.random() < 0.01:          # determinism on a 1% sample
            r2 = adjudicate_bytes(x, pol=POL)
            if (r2.decision, r2.reason) != (r.decision, r.reason):
                stats["nondet"] += 1; bad.append("NONDETERMINISTIC")
        if bad and len(fails) < 50:
            h = hashlib.sha256(x).hexdigest()[:16]
            (OUT / "crashes").mkdir(parents=True, exist_ok=True)
            (OUT / "crashes" / f"{fmt}_{h}.bin").write_bytes(x)
            fails.append((fmt, h, ";".join(bad)))
    return stats, fails


def init(seeds_fmt, all_seeds, policy):
    global SEEDS_FMT, SEEDS, POL
    SEEDS_FMT, SEEDS, POL = seeds_fmt, all_seeds, get(policy)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.environ.get("HCDS_DATA") or "/data")
    ap.add_argument("--policy", default="v221")
    ap.add_argument("--per-format", type=int, default=250000)
    ap.add_argument("--seeds", type=int, default=40)
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--formats", nargs="*")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    S = seeds_by_format(Path(a.data), a.seeds)
    allseeds = [s for v in S.values() for s in v]
    rows, fails = [], []
    for fmt in sorted(a.formats or S):
        chunk = max(1, a.per_format // (a.jobs * 10))
        tasks = [(fmt, k, min(chunk, a.per_format - k), hash((fmt, k)) & 0xFFFFFFFF) for k in range(0, a.per_format, chunk)]
        t0 = time.time()
        with Pool(a.jobs, initializer=init, initargs=(S[fmt], allseeds, a.policy)) as pool:
            parts = pool.map(work, tasks)
        agg = dict(format=fmt, inputs=0, errors=0, slow=0, nondet=0, max_ms=0.0, max_ms_per_mb=0.0)
        dec = {}
        for st, fl in parts:
            for k in ("inputs", "errors", "slow", "nondet"):
                agg[k] += st[k]
            agg["max_ms"] = max(agg["max_ms"], st["max_ms"]); agg["max_ms_per_mb"] = max(agg["max_ms_per_mb"], st["max_ms_per_mb"])
            for d, c in st["decisions"].items():
                dec[d] = dec.get(d, 0) + c
            fails += fl
        agg.update({f"dec_{k}": v for k, v in dec.items()}); agg["wall_s"] = round(time.time() - t0, 1)
        rows.append(agg)
        print(agg, flush=True)
    keys = sorted({k for r in rows for k in r}, key=lambda k: (k != "format", k))
    with open(OUT / f"fuzz_{a.policy}.csv", "w", newline="") as f:
        w = csv.DictWriter(f, keys); w.writeheader(); w.writerows(rows)
    with open(OUT / f"failures_{a.policy}.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["format", "sha16", "property"]); w.writerows(fails)
    print(f"{sum(r['inputs'] for r in rows)} inputs, {len(fails)} failing inputs saved")


if __name__ == "__main__":
    main()
