# HCD-S Post-IDS: reproducibility package

Code, container recipe, manifests, campaign outputs and step-by-step instructions that regenerate
**every corpus, result, table, figure and number** of

> F. M. Mukinayi, P. M. Tshakwanda, S. K. Kasereka, H. Kumar, and N. K. Mulenda, "Capacity-Bounded Structural
> Adjudication of Post-Terminal Appends for Recovering Intrusion Detection False Negatives,"
> *IEEE Access*, submitted, 2026.

Repository: <https://github.com/petro-tshakwanda/hcds-postids> · Paper page: <https://petro-tshakwanda.github.io/hcds-postids/>
· Contact: Petro M. Tshakwanda (pmushidi@unm.edu) · Licence: MIT

HCD-S (*Hidden-Content Detection–Structural*) is a deterministic adjudicator of content placed after
the logical end of JPEG, PNG, GIF, WebP, HEIF/AVIF, PDF, TIFF (and TIFF-based raw) and MP4/MOV/3GP
files. It returns `CLEAN`, `LEGITIMATE`, `SUSPICIOUS` or `INDETERMINATE` with a reason code. In the
Post-IDS composition it re-inspects only the files on which an upstream engine (Snort 3, Suricata,
Zeek, ClamAV) raised no alert, and it never revokes a native alert. Behind a TLS-decrypting proxy it
runs as a mitmproxy add-on (`experiments/hcds_mitm_addon.py`).

| Document | Content |
|---|---|
| [`docs/REPRODUCE.md`](docs/REPRODUCE.md) | **Full step-by-step reproduction**: every command, where to run it, expected output and time, troubleshooting |
| [`docs/GITHUB_PUBLISHING.md`](docs/GITHUB_PUBLISHING.md) | How to create this repository, push it, tag a release and publish the paper page (GitHub Pages) |
| [`docs/EXPECTED_RESULTS.md`](docs/EXPECTED_RESULTS.md) | Counts a re-run must match exactly |
| [`docs/DATASETS.md`](docs/DATASETS.md) | Every corpus source, its pinned version and its role |
| [`docs/AUTHOR_CHECKLIST.md`](docs/AUTHOR_CHECKLIST.md) | IEEE Access submission checklist for the authors |

## Quick start

```bash
# [host] code and image (2-3 h, once)
git clone https://github.com/petro-tshakwanda/hcds-postids.git && cd hcds-postids && mkdir -p data
docker build -t hcds-postids:2.2 -f environment/Dockerfile .          # offline: --build-arg RULESET=bundled
make shell                                                            # opens the container

# [container] check, then reproduce everything (6-8 h) or one stage at a time
python3 -m pytest -q tests && make smoke
bash experiments/reproduce_all.sh
cd paper && pdflatex main && pdflatex main                            # the article, from regenerated numbers
```

Without re-running any experiment, the shipped outputs regenerate every table, figure and number:

```bash
HCDS_DATA=$PWD/results/campaign bash experiments/reproduce_all.sh report
```

## What reproduces what

| Article item | Experiment | Stage of `reproduce_all.sh` |
|---|---|---|
| Tab. "Benign behavior", Fig. 2 (specificity by source) | E1 | `e1` |
| Tab. "Paired A1-APPEND" | E2 | `cohorts`, `hcds` |
| Tab. "Engines" (Snort 3, Suricata, Zeek, P1–P5, Prop. 2) | E3 | `pcaps`, `engines` |
| Tab. "Ablation" | E4 | `e4` |
| Tab. "Truncation", Fig. 3 | E5 | `cohorts`, `hcds` |
| Tab. "Adaptive", Fig. 4 (ten classes) | E6 | `cohorts`, `hcds` |
| Tab. "Cost", "Tools", "Live cascade" | E7 | `cost`, `baselines`, `live` |
| Tab. "Capacity" (Prop. 1) | — | `cap` |
| Tabs. "Second wave", "PAIRED2", "Adaptive v2.2" | E1b, E2b, E6b | `wave2` |
| Tab. "Encrypted transport" | E8 | `tls` |
| Every number in the text (`paper/numbers.tex`) | — | `report` |

No number in the article is typed by hand: `experiments/50_report.py` writes each one as a LaTeX
macro or a table and the manuscript only `\input`s them.

## Repository layout

```
src/hcds/            HCD-S: policies v1, v2 (frozen), v2.1c (post hoc), v2.2 (frozen), v2.2.1 (FINAL, frozen)
  policy.py          every rule is a switch; presets V1, V2, V21C, V22, V221
  jpeg png gif webp heif pdf tiff mp4 isobmff sef .py    format parsers and validators
  adjudicate.py      decision rule (Eq. 4, Algorithm 1); cli.py: `hcds --policy v22 scan FILE`
tests/               74 unit tests (pytest)
environment/         Dockerfile + one install script per tool; versions in install/versions.env
configs/             Snort 3, Suricata (offline, live), Zeek configurations, positive-control rules
experiments/         numbered pipeline scripts, reproduce_all.sh, mitmproxy add-on
manifests/           corpus locks (packages, commits, encoders), indexes of both waves, cohorts,
                     SHA-256 of every evaluated object, FROZEN.lock, frozen v2.2 source, overlap audit
results/             outputs of the campaign reported in the article (results/campaign/ per cohort)
paper/               LaTeX sources of the article (IEEE Access template)
docs/                guides; docs/index.md is the paper page published with GitHub Pages
```

## Policies

| Policy | Status | Formats | Notes |
|---|---|---|---|
| `v1` | frozen (original design) | JPEG, PNG, GIF | |
| `v2` | frozen 2026-12-07 | + WebP, HEIF/AVIF, PDF | all first-wave confirmatory results |
| `v21c` | post hoc (first wave) | as v2 | MPF, zero padding, 0xD9; **confirmed** on the second wave |
| `v22` | frozen 2026-12-11 | + TIFF, MP4 | reference coverage, bounded SEF/GPAC/NHW grammars; source in `manifests/frozen_src_v22.tar.gz` |
| `v221` | **final**, frozen 2026-12-12 (release 2.3.0) | as v2.2 | truncation abstention only for registered box types; defined post hoc after wave 2, pre-registered before wave 3; source in `manifests/frozen_src_v221.tar.gz` |

`hcds --policy v221 scan FILE...` prints one JSON line per file; `from hcds.adjudicate import adjudicate`.

## Requirements

Linux with Docker ≥ 24 (Docker Desktop on macOS/Windows works except for the live cascade), 2 cores,
8 GiB RAM, 60 GB disk; outbound HTTPS to github.com, archive.ubuntu.com, pypi.org, crates.io,
media.githubusercontent.com (and, for full rule sets, snort.org, rules.emergingthreats.net,
database.clamav.net). The live cascade and TLS experiment need `--cap-add NET_ADMIN --cap-add NET_RAW`.

## Ethics and data

All payloads are inert. No dataset is redistributed: manifests contain package versions, Git commits,
relative paths and hashes only; each upstream corpus keeps its own licence. No figure or corpus file
of the article is the "Lena" test image.

## Citation

See `CITATION.cff`.

## Release 2.3.0: answer to the co-author review

`docs/RESPONSE_MATRIX.md` answers each comment. New stages of `experiments/reproduce_all.sh`:

| Stage | Script | Output | Answers |
|---|---|---|---|
| `robust` | `37_robust_stats.py` | `results/robust/` | per-source FPR, source bootstrap, LOSO, worst source, policy × format, McNemar/Holm, latency CIs |
| `limits` | `38_limits.py` | `results/limits/` | cost vs size to 1 GiB, threshold sensitivity, overload queue, value of P5 |
| `fuzz` | `39_fuzz.py` | `results/fuzz/` | 10^6 mutated inputs per format (crash, time, determinism) |
| `validators` | `15b_validators.py` | `results/validators/` | JHOVE, qpdf, MP4Box, tiffinfo on the same files |
| `pdet` | `18_make_detectable.py` … | `$HCDS_DATA/PDET/` | EICAR, PE header, campaign replicas; engines with rules |
| `wave3` | `05c_fetch_wave3.py` … | `results/benign_wave3/` | third wave from real producers, frozen v2.2.1 only |
| `summary` | `53_summarize_laptop.py` | `results/engines_full/`, `results/benign_wave3/summary.json` | recovery against each engine's own misses |
| `report` | `50_report.py`, `50b_report_v23.py` | `paper/` | every table and number |

The runs that need the rule servers and the wave-3 sources are in `docs/LAPTOP_RUNS.md` (one command: `bash experiments/54_laptop_runs.sh` in the container, after `bash environment/preflight_v23.sh` on the host).
`python3 experiments/44_regression.py` re-adjudicates every stored object and must print `TOTAL DIFFERENCES: 0`.
