#!/usr/bin/env python3
"""Static analysis of REAL malicious carriers that use post-terminal appends (v2.3; review: "no real
malicious sample is evaluated").

Nothing is executed or extracted to disk: each file is read, adjudicated by HCD-S (final policy),
and its residue (bytes after the logical end) is described by size, entropy and the file
signatures found in it. Only SHA-256 hashes and these measurements are written; the samples
themselves never enter the repository.

Where the samples come from is the operator's responsibility (e.g. MalwareBazaar with your own API
key, a partner SOC, or VirusShare); a MalwareBazaar download is a ZIP with the password "infected",
which this script can read directly (--zip-password infected).

Run OFFLINE inside the container, with the samples mounted read-only:
  docker run --rm --network none -v /path/to/samples:/samples:ro -v $PWD:/work -w /work \
      hcds-postids:2.3 python3 experiments/43_real_samples.py /samples --zip-password infected
Output: results/real_samples/{decisions,summary}.csv
"""
import argparse, csv, hashlib, math, sys, zipfile
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
from hcds.adjudicate import adjudicate_bytes   # noqa: E402
from hcds.policy import get                    # noqa: E402

MAGIC = {b"MZ": "PE/DOS", b"\x7fELF": "ELF", b"PK\x03\x04": "ZIP", b"Rar!": "RAR", b"7z\xbc\xaf": "7Z",
         b"%PDF": "PDF", b"<script": "SCRIPT", b"powershell": "POWERSHELL", b"#!/": "SHEBANG",
         b"\x1f\x8b": "GZIP", b"MSCF": "CAB", b"TVqQ": "PE_BASE64", b"<?php": "PHP"}


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = Counter(b); n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def samples(root: Path, password: str | None):
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if zipfile.is_zipfile(p) and password:
            with zipfile.ZipFile(p) as z:
                for n in z.namelist():
                    if not n.endswith("/"):
                        yield f"{p.name}:{n}", z.read(n, pwd=password.encode())
        else:
            yield p.name, p.read_bytes()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--zip-password")
    ap.add_argument("--policy", default="v221")
    a = ap.parse_args()
    pol = get(a.policy)
    out = REPO / "results" / "real_samples"; out.mkdir(parents=True, exist_ok=True)
    rows = []
    for name, data in samples(Path(a.folder), a.zip_password):
        r = adjudicate_bytes(data, pol=pol)
        tail = data[r.end:] if r.end is not None else b""
        sig = sorted({v for k, v in MAGIC.items() if k in tail[:1 << 20]})
        rows.append(dict(sha256=hashlib.sha256(data).hexdigest(), format=r.fmt, size=len(data),
                         decision=r.decision, reason=r.reason, logical_end=r.end, residue=len(tail),
                         residue_entropy=round(entropy(tail[:1 << 20]), 3), residue_signatures="+".join(sig)))
    if not rows:
        sys.exit("no samples found")
    with open(out / "decisions.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, list(rows[0])); w.writeheader(); w.writerows(rows)
    in_scope = [r for r in rows if r["format"]]
    summ = Counter((r["format"], r["decision"]) for r in in_scope)
    with open(out / "summary.csv", "w", newline="") as fh:
        w = csv.writer(fh); w.writerow(["format", "decision", "samples"])
        for (f, d), n in sorted(summ.items()):
            w.writerow([f, d, n])
    det = sum(r["decision"] == "SUSPICIOUS" for r in in_scope)
    print(f"{len(rows)} samples, {len(in_scope)} in a supported format; SUSPICIOUS {det}, "
          f"INDETERMINATE {sum(r['decision'] == 'INDETERMINATE' for r in in_scope)}, "
          f"admitted {sum(r['decision'] in ('CLEAN', 'LEGITIMATE') for r in in_scope)}")


if __name__ == "__main__":
    main()
