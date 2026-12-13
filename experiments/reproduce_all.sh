#!/usr/bin/env bash
# Reproduce every result of the article, in order, INSIDE the container (see README, step 3).
#
#   bash experiments/reproduce_all.sh [STAGE ...]
#
# Stages (default: all, in this order). Each stage only needs the outputs of earlier stages.
#   corpora    fetch the pinned public corpora (Ubuntu packages + Git commits)        ~40 min, 14 GB
#   index      encoder-produced WebP/HEIC/AVIF, then content identification + dedup    ~15 min
#   e1         benign adjudication of the whole corpus, policies v1, v2, v2.1c         ~20 min
#   cohorts    sample PAIRED, TRUNC, ADAPT, BG and build all derivatives               ~10 min
#   hcds       adjudicate every cohort object with v1, v2 (and v2.1c on PAIRED)       ~10 min
#   e4         single-rule ablations (results/ablation.csv)                            ~60 min
#   cap        capacity bounds, verified by enumeration (results/capacity.csv)         <1 min
#   cost       per-object cost of HCD-S, ExifTool and Binwalk                          ~30 min
#   pcaps      one HTTP/1.1 transfer per object, sharded PCAPs                         ~10 min
#   engines    Snort 3, Suricata, Zeek, ClamAV on PAIRED, BG, TRUNC (+ positive control) ~10 min-4 h
#   baselines  ExifTool / Binwalk / pngcheck / Gifsicle comparators on a PAIRED panel ~30 min
#   live       live conditional cascade over a veth pair (needs NET_ADMIN, NET_RAW)   ~40 min
#   wave2      second-wave corpora, freeze check, v2/v2.1c/v2.2/v2.2.1 confirmation,     ~30 min
#              PAIRED2 and ADAPT2 cohorts and the v2.2 cost benchmark (E1b, E2b, E6b)
#   tls        HTTPS transfers, Suricata/Zeek on TLS, decrypting proxy with HCD-S (E8)   ~10 min
#   --- added in v2.3 (review) ---
#   robust     per-source FPR, source bootstrap, LOSO, McNemar/Holm, latency CIs (results/robust) ~1 min
#   limits     cost vs size up to 1 GiB, threshold sensitivity, overload queue, value of P5     ~40 min
#   fuzz       mutation fuzzing of every parser, 10^6 inputs per format (results/fuzz)          ~1-2 h
#   validators JHOVE, qpdf --check, MP4Box -info, tiffinfo on the TIFF/MP4/HEIF/PDF objects     ~30 min
#   pdet       detectable appends (EICAR, PE stub): HCD-S + engines, recovery vs engine baseline ~20 min
#   wave3      third wave from real producers (Govdocs1, Wikimedia Commons, Internet Archive)   ~1-2 h
#              adjudicated with the FROZEN final policy v2.2.1; PAIRED3 appended pairs
#   summary    engines-with-rules recovery per engine; third-wave summary (results/engines_full, benign_wave3)
#   report     every table, figure and number of the article (manuscript/)            <1 min
#   locks      write (or with VERIFY=1 check) the SHA-256 locks of every object       ~5 min
set -euo pipefail
cd "$(dirname "$0")/.."
export HCDS_DATA="${HCDS_DATA:-/data}" HCDS_RESULTS="${HCDS_RESULTS:-$PWD/results}"
E=experiments
STAGES=("$@"); [[ ${#STAGES[@]} -eq 0 ]] && STAGES=(corpora index e1 cohorts hcds e4 cap cost pcaps engines baselines live wave2 tls report locks)
log() { printf '\n==== [%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

for S in "${STAGES[@]}"; do case "$S" in
corpora)  log corpora;  bash $E/05_fetch_public_corpora.sh ;;
index)    log index;    python3 $E/07_generate_encoded.py
          python3 $E/06_index_corpora.py ;;
e1)       log "E1 benign corpus"
          python3 $E/10_benign_scan.py --policies v1 v2 --roles CONF DEV STRESS
          python3 $E/10_benign_scan.py --policies v21c --roles CONF DEV STRESS
          mv "$HCDS_RESULTS/benign/v21c.csv" "$HCDS_RESULTS/benign/v21c_posthoc.csv" ;;
cohorts)  log cohorts   # order matters: each cohort excludes the ones sampled before it
          python3 $E/08_sample_cohort.py --cohort PAIRED --per-format JPEG=1600 PNG=1600 GIF=1600 WEBP=400 HEIF=400 PDF=400
          python3 $E/08_sample_cohort.py --cohort TRUNC  --per-format GIF=1600 JPEG=400 PNG=400 --exclude-cohorts PAIRED
          python3 $E/08_sample_cohort.py --cohort ADAPT  --per-format JPEG=400 GIF=400 PNG=200 PDF=200 HEIF=200 --exclude-cohorts PAIRED TRUNC
          python3 $E/08_sample_cohort.py --cohort BG     --per-format JPEG=4000 PNG=8000 GIF=8000 WEBP=600 HEIF=600 PDF=1000 --exclude-cohorts PAIRED TRUNC ADAPT
          python3 $E/03_make_derivatives.py --cohort PAIRED
          python3 $E/09_make_truncation.py  --cohort TRUNC
          python3 $E/11_make_adaptive.py    --cohort ADAPT
          python3 $E/03_make_derivatives.py --cohort BG --benign-only ;;
hcds)     log "HCD-S on cohorts"
          python3 $E/14_run_hcds.py --cohort PAIRED --policies v2 v1 v21c
          for C in TRUNC ADAPT BG; do python3 $E/14_run_hcds.py --cohort $C --policies v2 v1; done ;;
e4)       log "E4 ablations"; python3 $E/35_ablation.py ;;
cap)      log "capacity";   python3 $E/34_capacity_bound.py ;;
cost)     log "cost"
          python3 $E/31_cost_bench.py --cohort PAIRED --policies v1 v2 --cold --tag _hcds_native
          python3 $E/31_cost_bench.py --cohort PAIRED --tools EXIFTOOL EXIFTOOL_STAY BINWALK_DEF BINWALK_EXH --max-objects 1200 --tag _tools ;;
pcaps)    log pcaps;  for C in PAIRED BG TRUNC; do python3 $E/04_make_pcaps.py --cohort $C; done ;;
engines)  log "engines (rules: $(head -1 ${HCDS_RULES:-/opt/hcds/rules}/RULES.lock 2>/dev/null || echo unknown))"
          for C in PAIRED BG TRUNC; do
            bash $E/12_run_engines.sh $C
            python3 $E/13_normalize_engines.py --cohort $C
            python3 $E/20_compose.py --cohort $C
          done
          for C in PAIRED BG; do          # positive control: one rule that alerts on every GIF response
            CONTROL=1 bash $E/12_run_engines.sh $C
            python3 $E/13_normalize_engines.py --cohort $C --control
            python3 $E/20_compose.py --cohort $C --control
          done
          python3 $E/30_stats.py --cohort PAIRED --reference HCDS \
                  --methods HCDS MIN_PT P1 P4 P5 POST_snort POST_suricata POST_zeek POST_any
          ;;
baselines) log baselines; python3 $E/15_run_baselines.py --cohort PAIRED --panel 400
          python3 $E/15_run_baselines.py --cohort ADAPT                    # adaptive objects vs format checkers
          python3 $E/15_run_baselines.py --corpus-source cam_metadata_extractor ;;   # camera corpus (Tab. Tools)
live)     log "E7 live cascade"
          for MB in 50 200 500; do for P in P3 P5; do
            python3 $E/40_live_cascade.py --cohort PAIRED --policy $P --mbps $MB --workers 2 --alert-rule gif
          done; done
          for R in $(seq 2 "${LIVE_REPS:-11}"); do for P in P3 P5; do    # repetitions at the highest rate (LIVE_REPS, default 11)
            python3 $E/40_live_cascade.py --cohort PAIRED --policy $P --mbps 500 --workers 2 --alert-rule gif --rep $R
          done; done
          python3 $E/40_live_cascade.py --cohort PAIRED --policy P5 --mbps 200 --workers 2 --alert-rule none ;;
wave2)    log "second wave (v2.2)"
          bash $E/05b_fetch_wave2.sh
          python3 $E/07b_generate_wave2.py
          python3 $E/06b_index_wave2.py
          python3 $E/10_benign_scan.py --policies v22 v221 --roles CONF DEV STRESS        # wave-1 effect
          python3 $E/10_benign_scan.py --wave 2 --roles CONF2 STRESS2 DEV2 --policies v2 v21c v22 v221
          python3 $E/08b_wave2_cohorts.py
          python3 $E/03_make_derivatives.py --cohort PAIRED2
          python3 $E/17_make_adaptive2.py --cohort ADAPT2
          python3 $E/14_run_hcds.py --cohort PAIRED2 --policies v22 v2 v21c v221
          python3 $E/14_run_hcds.py --cohort ADAPT2 --policies v22 v2 v221
          for C in PAIRED ADAPT TRUNC; do python3 $E/14_run_hcds.py --cohort $C --policies v2 v1 v21c v22 v221; done
          python3 $E/31_cost_bench.py --cohort PAIRED2 --policies v22 --tag _hcds_wave2 ;;
tls)      log "E8 encrypted transport"; python3 $E/42_tls_proxy.py --panel 1000 ;;
robust)   log "robust statistics"; python3 $E/37_robust_stats.py ;;
limits)   log "limits"; python3 $E/38_limits.py scaling sensitivity queue p5 ;;
fuzz)     log "fuzzing"; python3 $E/39_fuzz.py --per-format "${FUZZ_N:-1000000}" ;;
validators) log "standard validators"; python3 $E/15b_validators.py ;;
summary)  log "summaries of the network runs (engines with full rules, wave 3)"
          python3 $E/53_summarize_laptop.py engines --data "$HCDS_DATA"
          [[ -s results/benign_wave3/v221.csv ]] && python3 $E/53_summarize_laptop.py wave3 --data "$HCDS_DATA" || true ;;
pdet)     log "detectable appends (PDET)"
          python3 $E/18_make_detectable.py --cohort PDET
          python3 $E/14_run_hcds.py --cohort PDET --policies v221
          python3 $E/04_make_pcaps.py --cohort PDET
          bash $E/12_run_engines.sh PDET
          python3 $E/13_normalize_engines.py --cohort PDET
          python3 $E/20_compose.py --cohort PDET ;;
wave3)    log "third wave (frozen v2.2.1)"
          python3 $E/36_locks.py --check-frozen v221               # refuses to run if the policy source changed
          [[ -s manifests/corpora/wave3_plan.csv ]] || python3 $E/05c_fetch_wave3.py plan
          python3 $E/05c_fetch_wave3.py fetch
          HCDS_WAVE=3 python3 $E/06b_index_wave2.py
          python3 $E/10_benign_scan.py --wave 3 --policies v221 v2
          HCDS_WAVE=3 python3 $E/08b_wave2_cohorts.py
          python3 $E/03_make_derivatives.py --cohort PAIRED3
          python3 $E/14_run_hcds.py --cohort PAIRED3 --policies v221 v2 ;;
report)   log report; python3 $E/50_report.py --out "${MANUSCRIPT:-$PWD/paper}"
          python3 $E/50b_report_v23.py --out "${MANUSCRIPT:-$PWD/paper}"
          python3 $E/51_figures.py --out "${MANUSCRIPT:-$PWD/paper}/figs" ;;
locks)    log locks;  if [[ "${VERIFY:-0}" == 1 ]]; then python3 $E/36_locks.py --verify; else python3 $E/36_locks.py; fi ;;
*) echo "unknown stage $S"; exit 2 ;;
esac; done
log done
