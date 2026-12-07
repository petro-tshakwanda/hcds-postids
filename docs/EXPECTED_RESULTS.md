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
