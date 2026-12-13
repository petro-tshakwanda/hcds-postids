#!/usr/bin/env python3
"""Behaviour of HCD-S at its limits (v2.3).

  scaling      adjudication time and peak memory against object size, 4 KiB .. 1 GiB, for files
               whose body grows (long JPEG scan, many PNG IDAT chunks, large GIF frame, large PDF
               stream, multi-page TIFF, MP4 with many samples) and for a growing appended residue;
               log-log slope of time against size (1 = linear).
  sensitivity  every hand-set constant of the final policy varied around its value, with benign
               FPR (CONF + third-party CONF2) and attack outcomes (PAIRED, PAIRED2, ADAPT, ADAPT2).
  queue        discrete-event simulation of the Post-IDS worker pool with the measured service
               times: P99 delay and the share of objects that leave unchecked (fail-open) or are
               blocked (fail-closed) when the queue bound or the deadline is exceeded.
  p5           work saved by the conditional cascade P5 against the native alert rate.

    python3 experiments/38_limits.py scaling sensitivity queue p5
"""
import argparse, io, json, os, struct, sys, time, tracemalloc, zlib, resource
from pathlib import Path
import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
from hcds import heif                                   # noqa: E402
from hcds.adjudicate import adjudicate_bytes            # noqa: E402
from hcds.policy import get                             # noqa: E402
from dataclasses import replace                         # noqa: E402

OUT = REPO / "results" / "limits"
RNG = np.random.default_rng(7)
POL = get("v221")


# ------------------------------------------------------------------ synthetic objects of size ~n
def _rand(n):
    return RNG.integers(0, 256, n, dtype=np.uint8).tobytes()


def jpeg_of(n):
    from PIL import Image
    b = io.BytesIO(); Image.new("RGB", (8, 8), (90, 120, 200)).save(b, "JPEG"); s = b.getvalue()
    sos = s.index(b"\xff\xda"); L = struct.unpack(">H", s[sos + 2:sos + 4])[0]
    head = s[:sos + 2 + L]
    body = _rand(n).replace(b"\xff", b"\xff\x00")          # byte-stuffed entropy data
    return head + body + b"\xff\xd9"


def _chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)


def png_of(n):
    ihdr = struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0)
    parts, k = [], 0
    while k < n:
        m = min(1 << 16, n - k); parts.append(_chunk(b"IDAT", _rand(m))); k += m
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + b"".join(parts) + _chunk(b"IEND", b"")


def gif_of(n):
    from PIL import Image
    side = max(8, int((n * 1.2) ** 0.5))
    im = Image.fromarray(RNG.integers(0, 256, (side, side), dtype=np.uint8), "L").convert("P")
    b = io.BytesIO(); im.save(b, "GIF"); return b.getvalue()


def pdf_of(n):
    s = _rand(n)
    objs = [b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n",
            b"2 0 obj<</Type/Pages/Kids[]/Count 0>>endobj\n",
            b"3 0 obj<</Length %d>>stream\n" % n + s + b"\nendstream endobj\n"]
    out, offs = bytearray(b"%PDF-1.7\n"), []
    for o in objs:
        offs.append(len(out)); out += o
    x = len(out)
    out += b"xref\n0 4\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % o for o in offs)
    out += b"trailer<</Size 4/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % x
    return bytes(out)


def tiff_of(n, pages=None):
    from PIL import Image
    if pages:                                           # multi-page: many small IFDs
        ims = [Image.new("L", (16, 16), i % 256) for i in range(pages)]
        b = io.BytesIO(); ims[0].save(b, "TIFF", save_all=True, append_images=ims[1:]); return b.getvalue()
    side = max(8, int(n ** 0.5))
    b = io.BytesIO(); Image.fromarray(RNG.integers(0, 256, (side, side), dtype=np.uint8), "L").save(b, "TIFF"); return b.getvalue()


def _box(t, payload):
    return struct.pack(">I", 8 + len(payload)) + t + payload


def mp4_of(n, sample=4096):
    k = max(1, n // sample)
    mdat_payload = _rand(k * sample)
    ftyp = _box(b"ftyp", b"isom" + b"\x00\x00\x02\x00" + b"isomiso2mp41")

    def moov(mdat_off):
        hdlr = _box(b"hdlr", b"\x00" * 8 + b"vide" + b"\x00" * 12 + b"v\x00")
        stsd = _box(b"stsd", b"\x00" * 4 + struct.pack(">I", 0))
        stts = _box(b"stts", b"\x00" * 4 + struct.pack(">III", 1, k, 1))
        stsc = _box(b"stsc", b"\x00" * 4 + struct.pack(">IIII", 1, 1, k, 1))
        stsz = _box(b"stsz", b"\x00" * 4 + struct.pack(">II", 0, k) + struct.pack(f">{k}I", *([sample] * k)))
        stco = _box(b"stco", b"\x00" * 4 + struct.pack(">II", 1, mdat_off))
        stbl = _box(b"stbl", stsd + stts + stsc + stsz + stco)
        minf = _box(b"minf", _box(b"vmhd", b"\x00" * 12) + stbl)
        mdia = _box(b"mdia", _box(b"mdhd", b"\x00" * 24) + hdlr + minf)
        trak = _box(b"trak", _box(b"tkhd", b"\x00" * 84) + mdia)
        return _box(b"moov", _box(b"mvhd", b"\x00" * 100) + trak)
    m0 = moov(0)
    off = len(ftyp) + len(m0) + 8
    return ftyp + moov(off) + _box(b"mdat", mdat_payload)


BODY = {"JPEG": jpeg_of, "PNG": png_of, "GIF": gif_of, "PDF": pdf_of, "TIFF": tiff_of, "MP4": mp4_of}
CAP = {"GIF": 1 << 26, "TIFF": 1 << 28}                 # encoder time/memory caps for the generators


def measure(x, reps=3):
    best, dec = 1e18, None
    for _ in range(reps):
        t0 = time.perf_counter(); r = adjudicate_bytes(x, pol=POL); best = min(best, time.perf_counter() - t0); dec = r
    tracemalloc.start(); adjudicate_bytes(x, pol=POL); _, peak = tracemalloc.get_traced_memory(); tracemalloc.stop()
    return best * 1000, peak / 2**20, dec


def scaling(max_exp):
    rows = []
    for fmt, gen in BODY.items():
        for e in range(12, max_exp + 1, 2):
            n = 1 << e
            if n > CAP.get(fmt, 1 << 62):
                continue
            x = gen(n)
            ms, mib, r = measure(x, 3 if n < 1 << 26 else 1)
            rows.append(dict(format=fmt, mode="body", size=len(x), ms=ms, peak_mib=mib, decision=r.decision, reason=r.reason))
            y = gen(1 << 12) + _rand(n)                 # growing appended residue on a small carrier
            ms2, mib2, r2 = measure(y, 3 if n < 1 << 26 else 1)
            rows.append(dict(format=fmt, mode="residue", size=len(y), ms=ms2, peak_mib=mib2, decision=r2.decision, reason=r2.reason))
            print(rows[-2], rows[-1], flush=True)
            del x, y
    for pages in (1, 16, 256, 1024, 4096, 4097, 8192):   # IFD count up to and beyond MAX_IFDS
        x = tiff_of(0, pages=pages); ms, mib, r = measure(x)
        rows.append(dict(format="TIFF", mode=f"pages={pages}", size=len(x), ms=ms, peak_mib=mib, decision=r.decision, reason=r.reason))
    D = pd.DataFrame(rows); D.to_csv(OUT / "scaling.csv", index=False)
    sl = []
    for (fmt, mode), g in D[D["mode"].isin(["body", "residue"])].groupby(["format", "mode"]):
        g = g[g["size"] >= 1 << 16]
        if len(g) >= 3:
            b = np.polyfit(np.log(g["size"]), np.log(g["ms"]), 1)[0]
            sl.append(dict(format=fmt, mode=mode, slope=b, max_size=int(g["size"].max()), ms_at_max=float(g.ms.iloc[-1]),
                           mb_per_s=float(g["size"].iloc[-1] / 2**20 / (g.ms.iloc[-1] / 1000)),
                           peak_mib_at_max=float(g.peak_mib.iloc[-1])))
    S = pd.DataFrame(sl); S.to_csv(OUT / "scaling_slopes.csv", index=False); print(S.to_string(index=False))


# ------------------------------------------------------------------ sensitivity of hand-set constants
def _files(data):
    """Benign held-out files (CONF + third-party CONF2) and attack objects, with their paths."""
    idx1 = pd.read_csv(REPO / "manifests/corpora/index.csv"); idx1 = idx1[idx1.role == "CONF"]
    idx1["path"] = [str(Path(data) / "raw" / r) for r in idx1.relpath]
    idx2 = pd.read_csv(REPO / "manifests/corpora/index_wave2.csv")
    idx2 = idx2[(idx2.role == "CONF2") & ~idx2.source.str.startswith("w2_gen")]
    idx2["path"] = [str(Path(data) / "raw2" / r) for r in idx2.relpath]
    ben = pd.concat([idx1, idx2])[["source", "format", "path"]].assign(label=0, cohort="BENIGN")
    att = []
    for coh in ("PAIRED", "PAIRED2", "ADAPT", "ADAPT2"):
        o = pd.read_csv(Path(data) / coh / "observations.csv")
        o["path"] = o.path.str.replace("$HCDS_DATA", str(data), regex=False)
        o["cohort"] = coh
        att.append(o[o.label == 1][["source", "format", "path", "label", "cohort"]])
    return ben, pd.concat(att)


def _run(df, pol):
    out = []
    for p in df.path:
        try:
            out.append(adjudicate_bytes(Path(p).read_bytes(), pol=pol).decision)
        except OSError:
            out.append("MISSING")
    return np.array(out)


def sensitivity(data):
    ben, att = _files(data)
    grid = [("tau_small_inconsistency", [0, 16, 32, 64, 128, 256, 1024, 1 << 20], {"HEIF", "MP4"}),
            ("max_padding_boxes", [0, 1, 2, 4, 8], {"HEIF", "MP4"}),
            ("jpeg_micro_max", [0, 4, 8, 16, 32, 64, 256], {"JPEG"})]
    rows = []
    for name, values, fmts in grid:
        b, a = ben[ben.format.isin(fmts)], att[att.format.isin(fmts)]
        for v in values:
            pol = POL
            heif.SMALL_INCONSISTENCY, heif.MAX_PADDING_BOXES = 64, 2
            if name == "tau_small_inconsistency":
                heif.SMALL_INCONSISTENCY = v
            elif name == "max_padding_boxes":
                heif.MAX_PADDING_BOXES = v
            else:
                pol = replace(POL, jpeg_micro_max=v, jpeg_micro_trailer=v > 0)
            db, da = _run(b, pol), _run(a, pol)
            for coh in ["ALL"] + sorted(a.cohort.unique()):
                m = np.ones(len(a), bool) if coh == "ALL" else (a.cohort == coh).to_numpy()
                rows.append(dict(constant=name, value=v, formats="+".join(sorted(fmts)), cohort=coh,
                                 benign_n=len(b), benign_fp=int((db == "SUSPICIOUS").sum()), benign_abst=int((db == "INDETERMINATE").sum()),
                                 attack_n=int(m.sum()), detected=int((da[m] == "SUSPICIOUS").sum()),
                                 abstained=int((da[m] == "INDETERMINATE").sum()),
                                 admitted=int(np.isin(da[m], ["CLEAN", "LEGITIMATE"]).sum())))
            print(rows[-1], flush=True)
    heif.SMALL_INCONSISTENCY, heif.MAX_PADDING_BOXES = 64, 2
    pd.DataFrame(rows).to_csv(OUT / "sensitivity.csv", index=False)


# ------------------------------------------------------------------ overload policy (queue model)
def queue(data):
    st = json.load(open(Path(data) / "PAIRED" / "stats" / "service_times_hcds_native.json"))["HCDS-v2"]
    svc = np.array(st)                                  # seconds, measured on the reference machine
    rows = []
    for c in (1, 2, 4, 8):
        mu = c / svc.mean()
        for rho in (0.5, 0.8, 0.9, 0.95, 1.0, 1.2, 2.0):
            lam = rho * mu
            for K, deadline in ((64, 0.050), (1024, 1.0), (10**9, 1e9)):
                import heapq
                from collections import deque
                n = 100_000
                arr = np.cumsum(RNG.exponential(1 / lam, n)); s = RNG.choice(svc, n)
                free = [0.0] * c                          # FCFS G/G/c: heap of the c servers' next free times
                waiting = deque()                         # start times of admitted jobs not yet started
                delays, overflow = np.full(n, np.nan), 0
                for i in range(n):
                    t = arr[i]
                    while waiting and waiting[0] <= t:
                        waiting.popleft()
                    start = max(t, free[0])
                    if start > t and (len(waiting) >= K or start - t > deadline):
                        overflow += 1; continue           # bound or deadline exceeded: overload policy applies
                    heapq.heapreplace(free, start + s[i]); delays[i] = start + s[i] - t
                    if start > t:
                        waiting.append(start)
                d = delays[~np.isnan(delays)]
                rows.append(dict(workers=c, rho=rho, queue_bound=K if K < 10**9 else "none",
                                 deadline_ms=deadline * 1000 if deadline < 1e9 else "none",
                                 objects_per_s=lam, overflow_share=100 * overflow / n,
                                 p50_ms=1000 * np.percentile(d, 50), p99_ms=1000 * np.percentile(d, 99)))
            print(rows[-1], flush=True)
    pd.DataFrame(rows).to_csv(OUT / "queue.csv", index=False)


# ------------------------------------------------------------------ value of P5
def p5(data):
    st = json.load(open(Path(data) / "PAIRED" / "stats" / "service_times_hcds_native.json"))["HCDS-v2"]
    mean = float(np.mean(st))
    rows = [dict(native_alert_rate=a, hcds_calls_share=100 * (1 - a), cpu_saved_share=100 * a,
                 mean_cpu_ms_per_object=1000 * mean * (1 - a)) for a in (0.001, 0.01, 0.05, 0.10, 0.267, 0.50)]
    pd.DataFrame(rows).to_csv(OUT / "p5_value.csv", index=False); print(pd.DataFrame(rows).to_string(index=False))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("parts", nargs="*", default=["scaling", "sensitivity", "queue", "p5"])
    ap.add_argument("--data", default=os.environ.get("HCDS_DATA") or "/data")
    ap.add_argument("--max-exp", type=int, default=30)
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    for p in a.parts:
        {"scaling": lambda: scaling(a.max_exp), "sensitivity": lambda: sensitivity(a.data),
         "queue": lambda: queue(a.data), "p5": lambda: p5(a.data)}[p]()


if __name__ == "__main__":
    main()
