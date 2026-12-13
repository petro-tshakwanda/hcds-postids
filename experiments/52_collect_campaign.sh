#!/usr/bin/env bash
# Copy the per-object outputs of a campaign from $HCDS_DATA into the repository (no corpus file and no
# derivative object is copied: only CSV/JSON results, locks and logs), so that the report can be
# regenerated from the repository alone (HCDS_DATA=results/<name> bash experiments/reproduce_all.sh report).
#
#   bash experiments/52_collect_campaign.sh campaign_v23      # -> results/campaign_v23/
set -euo pipefail
cd "$(dirname "$0")/.."
NAME="${1:?usage: 52_collect_campaign.sh NAME}"
SRC="${HCDS_DATA:-/data}"; DST="results/$NAME"
mkdir -p "$DST"
for C in PAIRED BG TRUNC ADAPT PAIRED2 ADAPT2 PDET PAIRED3; do
  [[ -d "$SRC/$C" ]] || continue
  mkdir -p "$DST/$C"
  find "$SRC/$C" -maxdepth 1 -type f \( -name '*.csv' -o -name '*.txt' -o -name '*.lock' -o -name '*.json' \) \
       -exec cp {} "$DST/$C/" \;
  # stats, live and tls: result files only. Never the Suricata filestore (reconstructed objects), the full
  # eve.json, rule copies, PCAPs, or the TLS proxy's certificates and keys (certs/, mitmconf/).
  for D in stats live tls; do
    [[ -d "$SRC/$C/$D" ]] || continue
    (cd "$SRC/$C" && find "$D" \( -name filestore -o -name certs -o -name mitmconf \) -prune -o -type f \
        \( -name '*.csv' -o -name 'summary.json' -o -name 'engines.json' -o -name '*.txt' -o -name '*.lock' \
           -o -name 'suricata.log' -o -name '*.out' -o -name '*.log' \) -size -50M -print0) |
      while IFS= read -r -d '' F; do mkdir -p "$DST/$C/$(dirname "$F")"; cp "$SRC/$C/$F" "$DST/$C/$F"; done
  done
  for D in engines engines_control; do
    [[ -d "$SRC/$C/$D" ]] && { mkdir -p "$DST/$C/$D"; cp "$SRC/$C/$D"/{versions.txt,RULES.lock,errors.txt} "$DST/$C/$D/" 2>/dev/null || true; }
  done
  # observation paths point into $HCDS_DATA: make them portable
  # (only a path that STARTS a field: "/data" also occurs inside names such as ".../datatool/...")
  [[ -f "$DST/$C/observations.csv" ]] && sed -i -E "s#(^|,)$SRC/#\1\$HCDS_DATA/#g" "$DST/$C/observations.csv"
done
cp /opt/hcds/rules/RULES.lock "$DST/RULES.lock" 2>/dev/null || true
cp environment/VERSIONS.local.txt "$DST/" 2>/dev/null || true
du -sh "$DST"; echo "collected -> $DST"
