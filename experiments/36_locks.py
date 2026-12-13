"""Write the integrity locks that let a third party check a re-run byte for byte.

    python3 experiments/36_locks.py            # write locks from $HCDS_DATA
    python3 experiments/36_locks.py --verify   # re-hash every object and compare with the locks

Outputs (in manifests/):
  derivatives/<COHORT>.sha256   one line per evaluated object: "<sha256>  <obs_id>"
  OVERLAP_AUDIT.txt             pairwise SHA-256 overlap of carriers between cohorts and roles
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))
import argparse
import itertools
from pathlib import Path

from common import ROOT, read_csv, sha256_file

REPO = Path(__file__).resolve().parents[1]
MAN = REPO / "manifests"
COHORTS = ["PAIRED", "BG", "TRUNC", "ADAPT", "PAIRED2", "ADAPT2"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--check-frozen", metavar="POLICY",
                    help="exit 1 unless src/hcds hashes to the frozen final-policy source in FROZEN.lock")
    a = ap.parse_args()
    if a.check_frozen:
        import hashlib, re
        src = REPO / "src" / "hcds"
        digest = hashlib.sha256(b"".join(p.read_bytes() for p in sorted(src.glob("*.py")))).hexdigest()
        m = re.search(r"^source_sha256_final:\s*(\w+)", (MAN / "FROZEN.lock").read_text(), re.M)
        if not m or m.group(1) != digest:
            raise SystemExit(f"policy source {digest[:16]} differs from the frozen final source "
                             f"{m.group(1)[:16] if m else 'NONE'}: wave-3 confirmation refused")
        print(f"frozen final policy {a.check_frozen}: source {digest[:16]} OK"); return
    (MAN / "derivatives").mkdir(parents=True, exist_ok=True)
    bad = 0
    for c in COHORTS:
        obs = ROOT / c / "observations.csv"
        if not obs.exists():
            print(f"{c}: no observations.csv, skipped"); continue
        rows = read_csv(obs)
        lock = MAN / "derivatives" / f"{c}.sha256"
        if a.verify:
            want = dict(l.split()[::-1] for l in lock.read_text().splitlines() if l.strip())
            for r in rows:
                got = sha256_file(Path(r["path"]))
                if want.get(r["obs_id"]) != got:
                    bad += 1; print("MISMATCH", c, r["obs_id"])
            print(f"{c}: {len(rows)} objects verified")
        else:
            lock.write_text("".join(f"{r['sha256']}  {r['obs_id']}\n" for r in sorted(rows, key=lambda r: r["obs_id"])))
            print(f"{c}: {len(rows)} objects -> {lock.relative_to(REPO)}")
    if a.verify:
        _sys.exit(1 if bad else 0)

    # overlap audit: carriers of every cohort, plus corpus roles
    sets = {c: {r["sha256"] for r in read_csv(MAN / "cohorts" / f"{c}.csv")} for c in COHORTS}
    idx = read_csv(MAN / "corpora" / "index.csv")
    for role in ("DEV", "CONF", "STRESS"):
        sets["role:" + role] = {r["sha256"] for r in idx if r.get("role") == role}
    idx2 = read_csv(MAN / "corpora" / "index_wave2.csv")
    for role in ("DEV2", "CONF2", "STRESS2"):
        sets["role:" + role] = {r["sha256"] for r in idx2 if r.get("role") == role}
    lines = ["# SHA-256 overlap between carrier sets (0 = disjoint).",
             "# Cohorts are disjoint by construction (08_sample_cohort.py --exclude-cohorts);",
             "# wave-1 cohorts lie inside role:CONF, wave-2 cohorts (PAIRED2, ADAPT2) inside role:CONF2;",
             "# ADAPT2 reuses PAIRED2 carriers by design (adaptive objects are new files).", ""]
    for x, y in itertools.combinations(sets, 2):
        lines.append(f"{x:>12} & {y:<12} {len(sets[x] & sets[y]):>7}")
    lines.append("")
    for c in COHORTS:
        home = "role:CONF2" if c.endswith("2") else "role:CONF"
        lines.append(f"{c:>12} size {len(sets[c]):>6}; outside {home[5:]}: {len(sets[c] - sets[home])}")
    (MAN / "OVERLAP_AUDIT.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
