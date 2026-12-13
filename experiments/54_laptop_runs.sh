#!/usr/bin/env bash
# All v2.3 runs that need the network, in order, inside the container (make shell).
#
#   bash experiments/54_laptop_runs.sh            # every step
#   bash experiments/54_laptop_runs.sh wave3      # one step (or several, in the order given)
#
# Steps: check  engines  pdet  live  wave3  samples  summary  collect
# Each finished step leaves results/laptop_logs/<step>.done; a re-run skips it (delete the file to redo).
# Each step logs to results/laptop_logs/<step>.log. Stop with Ctrl-C at any time and re-run: the wave-3
# download resumes where it stopped.
set -uo pipefail
cd "$(dirname "$0")/.."
export HCDS_DATA="${HCDS_DATA:-/data}" HCDS_RESULTS="${HCDS_RESULTS:-$PWD/results}"
E=experiments; L=results/laptop_logs; mkdir -p "$L"
STEPS=("$@"); [[ ${#STEPS[@]} -eq 0 ]] && STEPS=(check engines pdet live wave3 samples summary collect)

run() {   # run STEP "command..." : log, time, mark done, stop on failure
  local s=$1; shift
  if [[ -f "$L/$s.done" ]]; then echo "== $s: already done (rm $L/$s.done to redo)"; return 0; fi
  echo "== $s: started $(date -u +%H:%M:%S) UTC, log $L/$s.log"
  local t0=$SECONDS
  if ( set -e; eval "$*" ) > >(tee "$L/$s.log") 2>&1; then
    date -u +%FT%TZ > "$L/$s.done"; echo "== $s: OK in $(( (SECONDS - t0) / 60 )) min"
  else
    echo "== $s: FAILED after $(( (SECONDS - t0) / 60 )) min; see $L/$s.log, fix, and re-run this script"; exit 1
  fi
}

for S in "${STEPS[@]}"; do case "$S" in
check)
  run check '
    head -3 /opt/hcds/rules/RULES.lock
    grep -q "ruleset_mode: full" /opt/hcds/rules/RULES.lock || { echo "image has NO full rule sets: rebuild with make image"; exit 1; }
    test -s /var/lib/clamav/daily.cvd -o -s /var/lib/clamav/daily.cld || { echo "no ClamAV database in the image"; exit 1; }
    cat /opt/hcds/VALIDATORS.lock 2>/dev/null || true
    python3 '$E'/36_locks.py --check-frozen v221
    python3 -m pytest -q tests
    for C in PAIRED BG TRUNC; do test -s "$HCDS_DATA/$C/observations.csv" || { echo "missing $HCDS_DATA/$C: data/ of the v2.2 campaign not mounted"; exit 1; }; done
    df -h "$HCDS_DATA" | tail -1' ;;
engines)                       # engines WITH full rules on PAIRED, BG, TRUNC (+ positive control)
  run engines '
    if ! ls "$HCDS_DATA"/PAIRED/pcap/*.pcap >/dev/null 2>&1; then bash '$E'/reproduce_all.sh pcaps; fi
    bash '$E'/reproduce_all.sh engines' ;;
pdet)                          # EICAR, PE header, campaign replicas; HCD-S and engines
  run pdet 'bash '$E'/reproduce_all.sh pdet' ;;
live)                          # live cascade, 11 repetitions at 500 Mbps
  run live 'LIVE_REPS=${LIVE_REPS:-11} bash '$E'/reproduce_all.sh live' ;;
wave3)                         # third wave: plan (once), resumable download, index, scan, PAIRED3
  run wave3 '
    python3 '$E'/36_locks.py --check-frozen v221
    [[ -s manifests/corpora/wave3_plan.csv ]] || python3 '$E'/05c_fetch_wave3.py plan
    echo "plan: $(($(wc -l < manifests/corpora/wave3_plan.csv) - 1)) items"
    bash '$E'/reproduce_all.sh wave3' ;;
samples)                       # optional: only if /samples is mounted (see LAPTOP_RUNS.md, step 6)
  if [[ -d /samples ]] && ls /samples/* >/dev/null 2>&1; then
    run samples 'python3 '$E'/43_real_samples.py /samples --zip-password "${ZIP_PASSWORD:-infected}"'
  else echo "== samples: /samples not mounted, skipped (optional)"; fi ;;
summary)
  rm -f "$L/summary.done"      # cheap: always redo
  run summary 'bash '$E'/reproduce_all.sh summary
    echo; cat results/engines_full/engines_full.csv
    test -f results/benign_wave3/summary.json && cat results/benign_wave3/summary.json' ;;
collect)
  rm -f "$L/collect.done"
  run collect '
    cp /opt/hcds/VALIDATORS.lock results/engines_full/ 2>/dev/null || true
    bash '$E'/52_collect_campaign.sh campaign_v23_fullrules' ;;
*) echo "unknown step $S (check engines pdet live wave3 samples summary collect)"; exit 2 ;;
esac; done
echo "== all requested steps finished. Next, on the HOST: see docs/LAPTOP_RUNS.md, step 7 (make the .tgz)."
