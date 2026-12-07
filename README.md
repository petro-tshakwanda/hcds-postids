# HCD-S Post-IDS: reproducibility package

Code, container recipe, manifests and step-by-step instructions that regenerate **every corpus,
result, table, figure and number** of

> F. Mpiana, P. M. Tshakwanda, S. Kasereka, and N. Kasoro, "Capacity-Bounded Structural
> Adjudication of Post-Terminal Appends for Recovering Intrusion Detection False Negatives,"
> *IEEE Access*, submitted, 2026.

Repository: <https://github.com/petro-tshakwanda/hcds-postids> · Contact: Petro M. Tshakwanda (pmushidi@unm.edu) · Licence: MIT

HCD-S (*Hidden-Content Detection–Structural*) is a deterministic adjudicator of content placed
after the logical end of JPEG, PNG, GIF, WebP, HEIF/AVIF and PDF files. It returns `CLEAN`,
`LEGITIMATE`, `SUSPICIOUS` or `INDETERMINATE` with a reason code. In the Post-IDS composition it
re-inspects only the files on which an upstream engine (Snort 3, Suricata, Zeek, ClamAV) raised no
alert, and it never revokes a native alert.

---

## 0. What reproduces what

| Article item | Experiment | Stage of `reproduce_all.sh` | Output |
|---|---|---|---|
| Table "benign", Fig. "sources" (benign specificity by source) | E1 | `e1` | `results/benign/{v1,v2,v21c_posthoc}.csv` |
| Table "paired" (A1-APPEND detection, PCR) | E2 | `cohorts`, `hcds` | `$HCDS_DATA/PAIRED/hcds_v*.csv` |
| Table "engines" (Snort/Suricata/Zeek/ClamAV, P1–P5, Proposition 2) | E3 | `pcaps`, `engines` | `tables/tab_engines.tex`, `results/key_numbers.json` |
| Table "ablation" (single-rule ablations, forced decisions) | E4 | `e4` | `results/ablation.csv` |
| Table "trunc", Fig. "truncation" (LZW resolution) | E5 | `cohorts`, `hcds` | `$HCDS_DATA/TRUNC/hcds_v*.csv` |
| Table "adaptive", Fig. "adaptive" (ten attack classes) | E6 | `cohorts`, `hcds` | `$HCDS_DATA/ADAPT/hcds_v*.csv` |
| Table "cost" and "live" (per-object cost, live conditional cascade) | E7 | `cost`, `baselines`, `live` | `$HCDS_DATA/PAIRED/live/`, `$HCDS_DATA/PAIRED/stats/` |
| Proposition 1 (capacity of admitted grammars) | — | `cap` | `results/capacity.csv` |
| Every number quoted in the text | — | `report` | `manuscript/numbers.tex`, `manuscript/tables/*.tex`, `results/key_numbers.json` |

No number in the article is typed by hand: `experiments/50_report.py` writes each one as a LaTeX
macro (`\FPvTwoall`, `\TPRvTwoall`, …) or a table, and the manuscript only `\input`s them.

## 1. Repository layout

```
src/hcds/            HCD-S implementation (policies v1, v2 = frozen HCDS-2.0.0, v2.1c post hoc candidate)
  policy.py          every rule is a switch (used by the ablations); presets V1, V2, V21C
  jpeg.py png.py gif.py webp.py heif.py pdf.py isobmff.py   format parsers and validators
  adjudicate.py      decision rule (manuscript Eq. 4, Algorithm 1); cli.py: `hcds FILE --policy v2`
tests/               67 unit tests (pytest)
environment/         Dockerfile + one install script per tool, all versions in install/versions.env
configs/             Snort 3, Suricata (offline + live), Zeek, ClamAV configurations
experiments/         numbered pipeline scripts (Section 5) and reproduce_all.sh
manifests/           corpus locks (Ubuntu package versions, Git commits, encoders), corpus index,
                     cohort manifests, SHA-256 locks of every evaluated object, FROZEN.lock, overlap audit
results/             outputs of the campaign reported in the article (CSV/JSON, figures)
docs/                DATASETS.md, EXPECTED_RESULTS.md, AUTHOR_CHECKLIST.md
```

## 2. Requirements

| | Minimum | Used for the article |
|---|---|---|
| Host OS | any Linux with Docker ≥ 24 (or Docker Desktop on macOS/Windows for steps 1–4 and 6) | Ubuntu 24.04, Docker 28 |
| CPU / RAM | 2 cores, 8 GiB | 2 vCPU Intel Xeon 2.1–2.3 GHz, 7.8 GiB |
| Disk | 60 GB (image 6 GB, corpora 14 GB, cohorts and PCAPs 25 GB) | same |
| Network | outbound HTTPS to github.com, archive.ubuntu.com, pypi.org, crates.io; for `RULESET=full` also snort.org, rules.emergingthreats.net, database.clamav.net | see §7 |
| Privileges | `--cap-add NET_ADMIN --cap-add NET_RAW` for the live cascade (E7) only | |

Time on the reference machine: image build ≈ 2.5 h (once), full campaign ≈ 6–8 h.

## 3. Step by step

Commands marked **[host]** run in a terminal on your machine; **[container]** run inside the
evaluation container opened in step 3.3. All paths are relative to the repository root.

### 3.1 Get the code [host]

```bash
git clone https://github.com/petro-tshakwanda/hcds-postids.git
cd hcds-postids
mkdir -p data            # corpora, cohorts and PCAPs go here (~40 GB); mounted at /data
```

### 3.2 Build the evaluation image [host]

Every engine and tool is compiled from its official, pinned GitHub tag:
Snort 3.12.2.0 + LibDAQ 3.0.27, Suricata 8.0.7, Zeek 8.0.10, ClamAV 1.5.4,
ExifTool 13.55, Binwalk 3.1.0, pngcheck 4.0.1, Gifsicle 1.96 (Rust 1.84 from Ubuntu for Suricata, 1.89 for ClamAV and Binwalk).

```bash
# full rules: Snort 3 Community Rules, Emerging Threats Open for Suricata 8, ClamAV signatures (freshclam)
docker build -t hcds-postids:2.0 -f environment/Dockerfile .

# offline / restricted network: rules bundled with the engines' own sources, no ClamAV database
docker build --build-arg RULESET=bundled -t hcds-postids:2.0 -f environment/Dockerfile .
```

The rule set actually installed is fingerprinted in `/opt/hcds/rules/RULES.lock` inside the image
(SHA-256 of every rule file, download time, source URLs). Copy it out to archive it:
`docker run --rm hcds-postids:2.0 cat /opt/hcds/rules/RULES.lock > manifests/RULES.lock`.
Every tool version is printed by `docker run --rm hcds-postids:2.0 bash environment/print_versions.sh`.

### 3.3 Open the container [host]

```bash
docker run --rm -it --network host \
    --cap-add NET_ADMIN --cap-add NET_RAW \
    -v "$PWD":/work -v "$PWD/data":/data -w /work \
    hcds-postids:2.0 bash
```

`HCDS_DATA=/data` and `HCDS_RULES=/opt/hcds/rules` are preset. Everything below runs in this shell.

### 3.4 Check the installation [container]

```bash
python3 -m pytest -q tests                              # 67 passed
snort -c configs/snort/snort.lua -T                     # "Snort successfully validated the configuration"
suricata -V && zeek --version && clamscan --version && binwalk --version && exiftool -ver
hcds --policy v2 scan README.md                        # one JSON line: INDETERMINATE (unknown format)
make smoke                                              # pipeline on 48 synthetic JPEG/PNG/GIF carriers, ~1 min
```

### 3.5 Run the whole campaign [container]

```bash
bash experiments/reproduce_all.sh                      # all stages, ~6–8 h
```

or stage by stage (each stage only needs the earlier ones; see the header of the script):

```bash
bash experiments/reproduce_all.sh corpora index        # 14 GB of public files, pinned
bash experiments/reproduce_all.sh e1                   # E1  benign corpus, policies v1, v2, v2.1c
bash experiments/reproduce_all.sh cohorts hcds         # E2, E5, E6  PAIRED, TRUNC, ADAPT, BG
bash experiments/reproduce_all.sh e4 cap cost          # E4 ablations, Proposition 1, cost
bash experiments/reproduce_all.sh pcaps engines        # E3  Snort 3, Suricata, Zeek, ClamAV, P1–P5
bash experiments/reproduce_all.sh baselines live       # E7  structural tools, live cascade
bash experiments/reproduce_all.sh report locks         # tables, figures, numbers.tex; SHA-256 locks
```

To verify a re-run byte for byte against the published locks:
`VERIFY=1 bash experiments/reproduce_all.sh locks` (exit status 0 = every object identical).

### 3.6 Build the article [host or container]

```bash
MANUSCRIPT=/path/to/manuscript bash experiments/reproduce_all.sh report
cd /path/to/manuscript && pdflatex main && pdflatex main
```

The `report` stage writes `numbers.tex`, `tables/*.tex` and `figs/*.png` next to `main.tex`.
Without re-running anything, the shipped outputs of the campaign (`results/campaign/`) regenerate every
number, table and figure of the article identically:
`HCDS_DATA=$PWD/results/campaign MANUSCRIPT=/path/to/manuscript bash experiments/reproduce_all.sh report`.

## 4. The frozen adjudicator

* Policy v2 (`HCDS-2.0.0`) was frozen after the DEV-only design check and before any CONF file was
  adjudicated; the digest of the frozen source is in `manifests/FROZEN.lock`. The released `src/hcds`
  adds three post hoc switches that are off under v1 and v2 (on only under `v21c`); its digest and
  the regression check (0 decision differences under v2 on all 165,833 corpus files) are recorded
  in the same file. `14_run_hcds.py` records the digest of the code it runs in
  `$HCDS_DATA/<COHORT>/hcds_provenance.txt`.
* `--policy v1` reproduces the original design (JPEG, PNG, GIF only), `--policy v2` the frozen
  policy, `--policy v21c` the post hoc candidate. Ablations: `--policy v2-no:<rule>`,
  `--policy v2-force:SUSPICIOUS|CLEAN`. List the rules with
  `python3 -c "from hcds.policy import Policy; print(Policy.rule_names())"`.
* Command line: `hcds [--policy v2] scan FILE...` (one JSON line per file), or `hcds serve`
  (reads paths on stdin; the persistent mode used by the cost and live experiments).
  Library: `from hcds.adjudicate import adjudicate`.

## 5. Pipeline scripts

| Script | Role |
|---|---|
| `05_fetch_public_corpora.sh` | Ubuntu 24.04 packages (exact versions) and Git repositories (exact commits); writes/reads the locks |
| `07_generate_encoded.py` | 600 WebP (cwebp) and 600 HEIC/AVIF (heif-enc) files from held-out JPEGs |
| `06_index_corpora.py` | content identification, SHA-256 dedup across sources, role per source (DEV/CONF/STRESS) |
| `10_benign_scan.py` | E1: adjudicate the whole corpus under any policies |
| `08_sample_cohort.py` | deterministic source-stratified cohorts, disjoint by SHA-256 |
| `03_make_derivatives.py` | A1-APPEND: 4 content types × 4 sizes (32 B–128 KiB), balanced per format |
| `09_make_truncation.py` | E5: carriers cut at U[0.30, 0.95] of their length (or 64 KiB), plus appended copies |
| `11_make_adaptive.py` | E6: ten adaptive attack classes A2–A8 |
| `14_run_hcds.py` | adjudicate a cohort under one or more policies |
| `35_ablation.py` | E4: every single-rule ablation and both forced-decision ablations |
| `34_capacity_bound.py` | Proposition 1, closed forms checked by exhaustive enumeration |
| `31_cost_bench.py` | per-object cost (persistent and cold) of HCD-S, ExifTool, Binwalk |
| `04_make_pcaps.py` | one HTTP/1.1 download per object with its own TCP five-tuple, sharded PCAPs |
| `12_run_engines.sh` | Snort 3, Suricata, Zeek, ClamAV over the PCAPs (`ENGINES="snort suricata"` for a subset) |
| `13_normalize_engines.py`, `20_compose.py`, `30_stats.py` | alert→object mapping, P1–P5 and Post-IDS compositions, exact CIs, bootstrap, McNemar–Holm |
| `50_report.py --parts e3 e7` | E3 engine and E7 cost/live tables (also part of the default report) |
| `15_run_baselines.py` | E7: ExifTool, Binwalk, pngcheck, Gifsicle comparators |
| `40_live_cascade.py` | E7: tcpreplay → veth → Suricata (AF_PACKET, file-store) → orchestrator → HCD-S worker pool |
| `32_mg1.py`, `33_prevalence.py` | analytical queueing and prevalence projections |
| `36_locks.py` | SHA-256 locks of every object; `--verify` |
| `50_report.py` | every table and LaTeX number macro |
| `51_figures.py` | Figures 2–4 (benign rates by source, truncated GIFs, adaptive attacks) |
| `00_synthetic_carriers.py`, `run_cohort.sh` | smoke test without datasets |
| `01_make_manifest.py`, `02_build_carriers.py` | optional: cohorts from licensed datasets of the original draft (BOSSBase, Open Images, …), see `docs/DATASETS.md` |

## 6. Expected results

`docs/EXPECTED_RESULTS.md` lists the values to expect at each stage. Counts are deterministic and
must match exactly (same seed `HCDS_SEED=20260513`, same locks). Timings depend on hardware;
engine counts depend on the rule snapshot (§7).

## 7. Rule sets and network restrictions

The article's engine results were produced with `RULESET=bundled` because the build machine could
not reach snort.org, Emerging Threats or the ClamAV mirrors; ClamAV was therefore built but not
used (no signature database) and is reported as not applicable. With network access, build with
the default `RULESET=full` and archive `RULES.lock`. Engine detection counts will differ with
other rule snapshots; HCD-S results do not depend on any rule set.

If Docker Hub is unreachable, create the `ubuntu:24.04` base image locally first
(`debootstrap noble rootfs http://archive.ubuntu.com/ubuntu && tar -C rootfs -c . | docker import - ubuntu:24.04`)
and build with `--network host`.

## 8. Ethics and data

All payloads are inert (text, random bytes, fragments of benign file types, Base64). No dataset is
redistributed: manifests contain package versions, Git commits, relative paths and hashes only.
Each upstream corpus keeps its own licence (`manifests/corpora/*.lock`).

## 9. Citation

See `CITATION.cff`. Please cite the article and this repository.
