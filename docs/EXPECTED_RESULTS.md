# Expected results

Values produced by the campaign reported in the article. With the same locks (`manifests/`), seed
(`HCDS_SEED=20260513`) and code, every **count** must match exactly; `make verify` checks the inputs byte
for byte. Timings depend on the hardware. Engine counts depend on the rule snapshot (`manifests/RULES.lock`).
The full list of numbers is in `results/key_numbers.json` (written by `50_report.py`).

| Stage | Quantity | Expected |
|---|---|---|
| index | unique files / sources (CONF, DEV, STRESS) | 165,833 / 45 (136,452, 26,872, 2,509) |
| e1 | v2 false positives / abstentions on CONF | 125 (0.092 %) / 262 |
| e1 | v1 false positives / abstentions on CONF | 123 / 7,280 |
| e1 | camera-corpus JPEG FP; Sauerbraten JPEG FP; other JPEG FP | 70 of 391; 42; 3 of 8,210 |
| e1 | v2.1c (post hoc) CONF false positives | 71 |
| hcds | PAIRED v2 detections / attack abstentions / explicit misses | 5,925 of 6,000 (98.75 %) / 75 / 0 |
| hcds | PAIRED v2 pair-correct rate | 98.43 % |
| hcds | PAIRED v1 detection rate | 78.88 % |
| hcds | TRUNC: benign truncated GIFs resolved by v2; attacks moved to admission | 1,480 of 1,600; 45 |
| hcds | ADAPT: attack objects admitted by v2 (all classes) | 2,562 |
| cap | admitted capacity at 1 MiB: GIF, PDF, JPEG micro, HEIF padding (bits) | 21.3, 22.2, 6.5, ≤38.0 |
| e4 | benign FP when every abstention is forced to SUSPICIOUS | 387 |
| engines | native alerts of Snort 3, Suricata, Zeek on PAIRED + BG (offline rules) | 0 on 34,200 transfers |
| engines | Post-IDS recovery of native false negatives; added benign alerts | 98.75 %; 45 of 28,200 |
| engines | positive control (GIF rule): objects flagged = GIF objects | 3,200 (PAIRED), 8,000 (BG), identical in the three engines |
| engines | controlled detector: TPR native → composed | 26.67 % → 98.95 % |
| baselines | per-format checkers vs HCD-S on 1,200 PAIRED pairs (TPR) | 98.50 % vs 98.50 % |
| baselines | camera corpus files flagged: ExifTool unknown trailer / HCD-S | 60 / 71 of 850 |
| cost | HCD-S v2 persistent P50 / P99 / throughput (hardware-dependent) | 0.067 ms / 2.56 ms / 5,090 obj/s |
| live | files reconstructed; kernel drops; live = offline decisions | every one of 12,000 in 11 runs; 0; 100 % |
| live | P5 HCD-S runs with the GIF rule | 8,800 of 12,000 |

## Second wave (stage `wave2`) and encrypted transport (stage `tls`)

| Stage | Quantity | Expected |
|---|---|---|
| wave2 | files indexed (DEV2 / STRESS2 / CONF2) | 1,824 (282 / 327 / 1,215) from 13 sources; 54 wave-1 duplicates dropped |
| wave2 | wave-1 decisions of v2 and v2.1c with the v2.2 code | 0 differences |
| wave2 | frozen v2.2 design outputs vs pre-freeze run (wave 1 + DEV2) | 0 differences on 165,833 + 282 files |
| wave2 | CONF2 JPEG false positives v2 → v2.1c | 24 / 210 (11.43 %) → 6 (2.86 %): −75 % |
| wave2 | CONF2 HEIF false positives v2 → v2.2 | 19 / 44 → 1 (16 GPAC-tag padding and 2 second-`mdat` files fixed) |
| wave2 | CONF2 TIFF / MP4 false positives, v2.2 | 1 / 443 (0.23 %); 14 / 471 (2.97 %; 11 from the MPEG conformance suite) |
| wave2 | all CONF2, v2.2: false positives; abstentions | 22 / 1,215 (1.81 %); 42 (v2: 928) |
| wave2 | wave-1 CONF false positives, v2.2 | 70 (0.051 %) |
| wave2 | PAIRED2 detection v2.2 / v2.2.1 (post hoc) | 68.07 % / 95.89 % (MP4 35.88 → 98.73 %, HEIF 34.09 → 100 %); 0 explicit misses |
| wave2 | ADAPT2: SEF outside grammar flagged; unreferenced `mdat` flagged; second `meta` flagged | 100 %; 97.7 / 98.0 %; 97.7 / 98.0 % (HEIF / MP4) |
| wave2 | ADAPT2: forged references admitted (HEIF / MP4); TIFF private tag admitted | 89.3 / 93.2 %; 97.3 % (declared content: out of scope) |
| wave2 | ADAPT2: oversized box header, TIFF dangling pointer | 100 % abstain |
| wave2 | v2.2 cost on PAIRED2, P50 / throughput (hardware-dependent) | 0.188 ms / 894 objects/s |
| cap | capacity at 1 MiB (bits): HEIF padding, JPEG/TIFF zero, BMFF zero tail, NHW, SEFD, GPAC tag | 38, 20, 2.8, 13.3, 59.0, 144.8 |
| tls | Suricata on the TLS capture: fileinfo, http events, TLS sessions | 0, 0, 1 |
| tls | Zeek on the TLS capture: files | 0 |
| tls | add-on vs offline decisions | 100 % agreement |
| tls | block mode: appended / benign files blocked | 990 / 1,000; 2 / 1,000 |
| tls | adjudication P50 / P99; client P50 direct, proxy, proxy + HCD-S (hardware-dependent) | 0.044 / 1.43 ms; 0.28, 1.98, 2.02 ms |

## Release 2.3.0 (review response)

| Stage | Quantity | Expected |
|---|---|---|
| regression | `44_regression.py`, every policy and cohort | TOTAL DIFFERENCES: 0 |
| robust | wave-1 CONF, v2.2.1: FP / FPR / file CI / source CI | 70 / 0.051 % / 0.040–0.065 % / 0.003–0.183 % (bootstrap, seed 1) |
| robust | worst source wave 1, v2.2.1 | cam_metadata_extractor 61 / 892 (6.84 %) |
| robust | CONF2 third-party vs generated, v2.2.1 | 22 / 515 (4.27 %) vs 0 / 700 |
| robust | all attacks (PAIRED + PAIRED2), v2.2.1: TPR / abstentions / explicit misses | 98.27 % / 124 / 0 |
| robust | same with abstention as alert: TPR / FPR | 100 % / 0.29 % |
| pdet | EICAR + PE + replicas (8,000), v2.2.1: flagged / abstained / admitted | 7,899 / 101 / 0 |
| validators | MP4Box on appended MP4 / third-party benign MP4 | 99.6 % / 19.30 % |
| validators | qpdf --check on appended PDF / benign PDF | 51.0 % / 5.02 % |
| fuzz | 10^6 inputs per format, final code | 0 errors, 0 slow, 0 non-deterministic |
| tests | `pytest -q tests` | 83 passed |
| laptop: engines, full rules | PDET, any engine TPR / R_FN / composed FPR | 22.25 % / 98.73 % / 0.252 % |
| laptop: engines, full rules | appended EICAR flagged by ClamAV | 0 / 2,400 (EICAR alone: 50 / 50) |
| laptop: wave 3 | appended derivatives TPR / explicit misses | 99.04 % (1,565) / 0 |
| laptop: wave 3 | benign FPR overall / Govdocs1 / Commons cameras / Archive MP4 | 2.97 % / 0.51 % / 16.93 % / 7.56 % |
| laptop: live, full ET rules | 11 reps at 500 Mbps: dropped packets / P99 range | 0 / 83.1–93.6 ms |

Rule snapshots differ by date: engine numbers obtained with other rule sets will differ; HCD-S numbers must match exactly.
