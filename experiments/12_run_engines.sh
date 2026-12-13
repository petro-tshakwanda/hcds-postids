#!/usr/bin/env bash
# Run the four upstream engines on a cohort. Run INSIDE the Docker image
# (see environment/Dockerfile), from the repository root:
#     bash experiments/12_run_engines.sh VALF
# Outputs go to $HCDS_DATA/<cohort>/engines/<engine>/
set -euo pipefail
ENGINES="${ENGINES:-snort suricata zeek clamav}"   # subset, e.g. ENGINES="suricata clamav"
has() { [[ " $ENGINES " == *" $1 "* ]]; }
COHORT="$1"
DATA="${HCDS_DATA:-$(pwd)/data}/$COHORT"
CFG="$(pwd)/configs"
# CONTROL=1: positive-control run with one extra rule per engine that alerts on every GIF
# response (configs/*/control.*); outputs go to engines_control/ and are used only to check the
# alert-to-object mapping (13_normalize_engines.py --control).
CONTROL="${CONTROL:-0}"
OUT="$DATA/engines"; [[ "$CONTROL" == 1 ]] && OUT="$DATA/engines_control"
mkdir -p "$OUT"/{snort,suricata,zeek,clamav}

echo "== versions ==" | tee "$OUT/versions.txt"
{ for e in $ENGINES; do case $e in snort) snort -V 2>&1 | head -5;; suricata) suricata -V;; zeek) zeek --version;; clamav) clamscan --version;; esac; done; } >> "$OUT/versions.txt" 2>&1 || true

# Frozen Suricata rule bundle (built into the image, fingerprinted in $HCDS_RULES/RULES.lock)
RULES="${HCDS_RULES:-/opt/hcds/rules}"
cat "$RULES/suricata/suricata.rules" "$CFG"/suricata/rules/local.rules > "$OUT/suricata/all.rules"
SNORT_EXTRA=(); ZEEK_EXTRA=()
if [[ "$CONTROL" == 1 ]]; then
  cat "$CFG/suricata/rules/control.rules" >> "$OUT/suricata/all.rules"
  SNORT_EXTRA=(-R "$CFG/snort/control.rules"); ZEEK_EXTRA=(-s "$CFG/zeek/control.sig")
fi
cp "$RULES/RULES.lock" "$OUT/RULES.lock" 2>/dev/null || true
rm -f "$OUT/clamav/DISABLED"          # a marker left by an earlier run without a ClamAV database

for P in "$DATA"/pcap/*.pcap; do
  S=$(basename "$P" .pcap)
  # Snort 3 (+ LibDAQ pcap module), frozen community rules, JSON alerts
  if has snort; then mkdir -p "$OUT/snort/$S"
  snort -c "$CFG/snort/snort.lua" "${SNORT_EXTRA[@]}" --daq pcap -r "$P" -A alert_json -l "$OUT/snort/$S" -q -k none \
        > "$OUT/snort/$S/stdout.txt" 2>&1 || echo "snort failed on $S" >> "$OUT/errors.txt"; fi
  # Suricata 8, EVE JSON
  if has suricata; then mkdir -p "$OUT/suricata/$S"
  suricata -c "${SURICATA_YAML:-/etc/suricata/suricata.yaml}" --include "$CFG/suricata/hcds-overrides.yaml" \
        -S "$OUT/suricata/all.rules" -r "$P" -l "$OUT/suricata/$S" -k none \
        > "$OUT/suricata/$S/stdout.txt" 2>&1 || echo "suricata failed on $S" >> "$OUT/errors.txt"; fi
  # Zeek 8 with the frozen local policy (notice.log / signatures.log)
  if has zeek; then mkdir -p "$OUT/zeek/$S"
  ( cd "$OUT/zeek/$S" && zeek -C -r "$P" "${ZEEK_EXTRA[@]}" "$CFG/zeek/local.zeek" > stdout.txt 2>&1 ) \
        || echo "zeek failed on $S" >> "$OUT/errors.txt"; fi
done

# ClamAV inspects the files directly (file-level modality)
if has clamav && ! ls "${CLAMAV_DB:-/var/lib/clamav}"/*.c?d >/dev/null 2>&1; then
  echo "no ClamAV signature database: ClamAV excluded (see RULES.lock)" | tee "$OUT/clamav/DISABLED"
elif has clamav; then
python3 - "$DATA" > "$OUT/clamav/paths.txt" <<'PY'
import csv,sys
for r in csv.DictReader(open(sys.argv[1]+"/observations.csv")): print(r["path"])
PY
clamscan --database="${CLAMAV_DB:-/var/lib/clamav}" --no-summary \
         --file-list="$OUT/clamav/paths.txt" > "$OUT/clamav/clamscan.txt" 2>&1 || true
fi
echo "engines done -> $OUT"
