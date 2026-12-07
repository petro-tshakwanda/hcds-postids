#!/usr/bin/env bash
# End-to-end run for one cohort whose carriers.csv already exists
# (built by 01_make_manifest.py + 02_build_carriers.py, or 00_synthetic_carriers.py).
#   bash experiments/run_cohort.sh <COHORT> [--no-engines] [--baselines] [--fragment-pool DIR]
# Run from the repository root, inside the container.
set -euo pipefail
COHORT="$1"; shift
ENG=1; BASE=0; POOL=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-engines) ENG=0 ;;
    --baselines) BASE=1 ;;
    --fragment-pool) POOL="--fragment-pool $2"; shift ;;
  esac; shift
done
cd "$(dirname "$0")"
python3 03_make_derivatives.py --cohort "$COHORT" $POOL
python3 14_run_hcds.py --cohort "$COHORT"
if [[ $ENG -eq 1 ]]; then
  python3 04_make_pcaps.py --cohort "$COHORT"
  (cd .. && bash experiments/12_run_engines.sh "$COHORT")
  python3 13_normalize_engines.py --cohort "$COHORT"
  python3 20_compose.py --cohort "$COHORT"
else
  python3 20_compose.py --cohort "$COHORT" --mock-engine
fi
python3 30_stats.py --cohort "$COHORT" --reference HCDS \
        --methods HCDS MIN_PT P1 P4 P5 POST_snort POST_suricata POST_zeek POST_clamav
if [[ $BASE -eq 1 ]]; then
  python3 15_run_baselines.py --cohort "$COHORT"
  python3 - "$COHORT" <<'PY'
import sys, csv
sys.path.insert(0, ".")
from common import ROOT, read_csv, write_csv
c = sys.argv[1]
h = {r["obs_id"]: r for r in read_csv(ROOT / c / "composed.csv")}
rows = []
for b in read_csv(ROOT / c / "baselines.csv"):
    r = dict(h[b["obs_id"]]); r.update({k: b[k] for k in ("EXIF_PRESENCE", "EXIF_ADJ", "BINWALK_DEF", "BINWALK_EXH", "NATIVE")})
    rows.append(r)
write_csv(ROOT / c / "panel.csv", rows)
PY
  python3 30_stats.py --cohort "$COHORT" --table panel.csv --reference HCDS \
          --methods HCDS EXIF_PRESENCE EXIF_ADJ BINWALK_DEF BINWALK_EXH NATIVE
fi
echo "done: results in ${HCDS_DATA:-../data}/$COHORT/stats/"
