# Reproducing every result of the article, from scratch

This guide reproduces, byte for byte where the experiment is deterministic, every corpus, cohort,
table, figure and number of the article. Each step says **where** to run it:

- **[host]**: a terminal on your own Linux machine (or a cloud VM), in the repository folder;
- **[container]**: the shell opened by `make shell` (step 3), where the repository is mounted at
  `/work` and your `./data` folder at `/data`.

Times are those of the reference machine (2 vCPU, 7.8 GiB, see `environment/VERSIONS.paper.txt`).

---

## 0. Requirements

| Item | Minimum | Notes |
|---|---|---|
| OS | Linux x86-64 with Docker Engine ≥ 24 | Docker Desktop on macOS/Windows works for every stage except `live` and `tls` (they need host networking and raw sockets) |
| CPU / RAM | 2 cores, 8 GiB | |
| Disk | 60 GB free | image 8.2 GB, `data/` ~40 GB at the end |
| Network | outbound HTTPS | github.com, media.githubusercontent.com, archive.ubuntu.com, pypi.org, crates.io; for full rule sets also snort.org, rules.emergingthreats.net, database.clamav.net |
| Tools on the host | `git`, `docker`, `make` | nothing else; every analysis tool lives in the image |

Check the host:

```bash
# [host]
docker version --format '{{.Server.Version}}'   # 24.x or later
df -h .                                          # >= 60 GB free
nproc; free -g                                   # >= 2 cores, >= 8 GiB
```

## 1. Get the code  [host, 1 min]

```bash
git clone https://github.com/petro-tshakwanda/hcds-postids.git
cd hcds-postids
git checkout v2.3.0          # the tag of the revised article (v2.2.0: first submission)
mkdir -p data                # all corpora and derived objects go here (never committed)
```

## 2. Build the image  [host, 2–3 h, once]

The image `hcds-postids:2.2` compiles every tool at a pinned version (`environment/install/versions.env`):
Snort 3.12.2.0 with LibDAQ 3.0.27, Suricata 8.0.7, Zeek 8.0.10, ClamAV 1.5.4, ExifTool 13.55,
Binwalk 3.1.0, pngcheck 4.0.1, Gifsicle 1.96, and (`80_extras.sh`) FFmpeg 6.1.1, libtiff 4.5.1,
mitmproxy 12.3.1, OpenSSL 3.0.13, tcpdump 4.99.4, curl 8.5.0.

```bash
# [host] full rule sets (Snort community, Emerging Threats Open, ClamAV signatures)
make image                    # = docker build -t hcds-postids:2.2 -f environment/Dockerfile .

# [host] or, as in the article's campaign, the rule sets bundled with the engines' sources
make image-offline            # = docker build --build-arg RULESET=bundled ...
```

Behind an HTTPS proxy, add `--build-arg https_proxy=$https_proxy` (pass only the HTTPS proxy:
an HTTP proxy build argument makes `apt` fail with 405).

Expected end of the build: `Successfully tagged hcds-postids:2.2` and a file
`/opt/hcds/BUILD_VERSIONS.txt` inside the image. Check:

```bash
# [host]
docker run --rm hcds-postids:2.2 cat /opt/hcds/BUILD_VERSIONS.txt
```

## 3. Open the container  [host]

```bash
# [host]
make shell
# = docker run --rm -it --network host --cap-add NET_ADMIN --cap-add NET_RAW \
#       -v $PWD:/work -v $PWD/data:/data -w /work hcds-postids:2.2 bash
```

Every following command runs **[container]** at `/work`. `exit` leaves the container; files in
`/work` and `/data` stay on the host.

## 4. Check the installation  [container, 2 min]

```bash
make versions                 # writes environment/VERSIONS.local.txt; compare with VERSIONS.paper.txt
python3 -m pytest -q tests    # expected: 74 passed
make smoke                    # whole pipeline on 48 synthetic carriers, no corpora, no engines
```

`make smoke` ends with a per-object cost line; any Python traceback means the image is incomplete.

## 5. Reproduce the experiments, stage by stage  [container]

Run everything at once (6–8 h):

```bash
bash experiments/reproduce_all.sh 2>&1 | tee data/reproduce.log
```

or one stage at a time, in this order (each stage only needs the outputs of earlier ones):

| # | Command [container] | Scripts it runs | Main outputs | Article items | Time |
|---|---|---|---|---|---|
| 5.1 | `bash experiments/reproduce_all.sh corpora` | `05_fetch_public_corpora.sh` | `/data/raw/` (Ubuntu packages, Git commits pinned in `manifests/corpora/*.lock`) | §VI-A | 40 min, 14 GB |
| 5.2 | `bash experiments/reproduce_all.sh index` | `07_generate_encoded.py`, `06_index_corpora.py` | `/data/index.csv` (165,833 files, content-identified, SHA-256 dedup); must equal `manifests/corpora/index.csv` | §VI-A | 15 min |
| 5.3 | `bash experiments/reproduce_all.sh e1` | `10_benign_scan.py` | `results/benign/{v1,v2,v21c_posthoc}.csv` | E1: Tab. "Benign", Fig. 2 | 20 min |
| 5.4 | `bash experiments/reproduce_all.sh cohorts` | `08_sample_cohort.py`, `03_make_derivatives.py`, `09_make_truncation.py`, `11_make_adaptive.py` | `/data/{PAIRED,TRUNC,ADAPT,BG}/` | §VI-C | 10 min |
| 5.5 | `bash experiments/reproduce_all.sh hcds` | `14_run_hcds.py` | `/data/<COHORT>/hcds_v*.csv` | E2, E5, E6: Tabs. "Paired", "Truncation", "Adaptive"; Figs. 3–4 | 10 min |
| 5.6 | `bash experiments/reproduce_all.sh e4` | `35_ablation.py` | `results/ablation.csv` | E4: Tab. "Ablation" | 60 min |
| 5.7 | `bash experiments/reproduce_all.sh cap` | `34_capacity_bound.py` | `results/capacity.csv` | Prop. 1, Tab. "Capacity" | <1 min |
| 5.8 | `bash experiments/reproduce_all.sh cost` | `31_cost_bench.py` | `/data/PAIRED/stats/cost_*.csv` | E7: Tab. "Cost" | 30 min |
| 5.9 | `bash experiments/reproduce_all.sh pcaps` | `04_make_pcaps.py` | `/data/<COHORT>/pcap/*.pcap` (one HTTP/1.1 transfer per object) | §VI-F | 10 min |
| 5.10 | `bash experiments/reproduce_all.sh engines` | `12_run_engines.sh`, `13_normalize_engines.py`, `20_compose.py`, `30_stats.py` | `/data/<COHORT>/engines/`, `results/key_numbers.json` | E3: Tab. "Engines", Prop. 2 | 15 min–4 h |
| 5.11 | `bash experiments/reproduce_all.sh baselines` | `15_run_baselines.py` | `/data/PAIRED/baselines/` | E7: Tab. "Tools" | 30 min |
| 5.12 | `bash experiments/reproduce_all.sh live` | `40_live_cascade.py` (veth pair, Suricata AF_PACKET, HCD-S workers) | `/data/PAIRED/live/` | E7: Tab. "Live cascade" | 40 min |
| 5.13 | `bash experiments/reproduce_all.sh wave2` | `05b_fetch_wave2.sh`, `07b_generate_wave2.py`, `06b_index_wave2.py`, `10_benign_scan.py --wave 2`, `08b_wave2_cohorts.py`, `17_make_adaptive2.py`, `14_run_hcds.py`, `31_cost_bench.py` | `results/benign_wave2/`, `/data/{PAIRED2,ADAPT2}/` | E1b, E2b, E6b: Tabs. "Second wave", "PAIRED2", "Adaptive v2.2" | 30–40 min |
| 5.14 | `bash experiments/reproduce_all.sh tls` | `42_tls_proxy.py`, `hcds_mitm_addon.py` | `/data/PAIRED/tls/` | E8: Tab. "Encrypted transport" | 10 min |
| 5.15 | `bash experiments/reproduce_all.sh report` | `50_report.py`, `51_figures.py` | `paper/numbers.tex`, `paper/tables/*.tex`, `paper/figs/*.png`, `results/key_numbers.json` | every number | 1 min |
| 5.16 | `VERIFY=1 bash experiments/reproduce_all.sh locks` | `36_locks.py --verify` | `OK` per cohort | integrity | 5 min |

### What each stage does, in brief

- **corpora / index.** Downloads the exact Ubuntu 24.04 package versions and Git commits listed in
  `manifests/corpora/`, generates the encoder-produced WebP/HEIC/AVIF files (`encoders.lock`),
  identifies each file by content (not extension), removes duplicates by SHA-256, and assigns each
  source a role: DEV (design), CONF (held-out confirmation), STRESS (fuzzing and malformed files).
- **e1.** Adjudicates every file with policies v1, v2 (frozen) and v2.1c (post hoc).
- **cohorts.** Samples, with a fixed seed derived from the cohort name, the PAIRED (carrier and
  appended derivative), TRUNC (truncated files), ADAPT (ten adaptive attack classes) and BG
  (benign IDS background) cohorts, each excluding the ones sampled before it.
- **pcaps / engines.** Serialises each object as one HTTP/1.1 response, runs Snort 3, Suricata, Zeek
  and ClamAV offline on the captures, normalises their alerts and file events, and composes them
  with HCD-S (P1–P5). A positive-control rule that alerts on every GIF response proves that the
  engines saw and reconstructed every object.
- **live.** Replays PAIRED over a virtual Ethernet pair at 50, 200 and 500 Mbit/s into Suricata,
  which extracts files; HCD-S adjudicates the extracted files only when the engine raised no alert.
- **wave2.** Fetches 11 further pinned repositories (`manifests/corpora/git_sources_wave2.lock`;
  Git LFS objects are resolved and SHA-256-checked), generates 400 Pillow TIFFs and 300 FFmpeg
  MP4/MOV files (`encoders_wave2.lock`), indexes 1,824 new files (DEV2 282, STRESS2 327,
  CONF2 1,215), checks that wave-1 decisions of v2 and v2.1c are unchanged, confirms v2.1c and the
  frozen v2.2 on CONF2, builds PAIRED2 (1,168 carriers) and ADAPT2 (344 carriers, ten classes).
- **tls.** Starts a local HTTPS origin (TLS 1.3) on 127.0.0.1, downloads 1,000 carriers and 1,000
  appended files directly, through mitmproxy, and through mitmproxy with the HCD-S add-on (observe,
  then block mode), captures the direct transfers with tcpdump and runs Suricata and Zeek on them.
- **report.** Writes every number of the article as a LaTeX macro (`paper/numbers.tex`), every
  table (`paper/tables/`), and every figure (`paper/figs/`).

### Shortcut: regenerate the article from the shipped outputs  [container, 1 min]

`results/campaign/` holds the per-object outputs of the campaign reported in the article. Without
re-running any experiment:

```bash
HCDS_DATA=$PWD/results/campaign bash experiments/reproduce_all.sh report
cd paper && pdflatex main && pdflatex main      # or on the host, with TeX Live installed
```

`git diff paper/numbers.tex` must be empty.

## 6. Compare with the article  [container]

```bash
git diff --stat paper/numbers.tex paper/tables     # deterministic numbers: no change
python3 - <<'EOF'
import json; d = json.load(open("results/key_numbers.json")); print(len(d), "key numbers")
EOF
```

`docs/EXPECTED_RESULTS.md` lists the counts a re-run must match exactly. Timing numbers (cost,
live cascade, TLS latency) depend on the hardware and change; decisions and counts do not.
Engine numbers depend on the installed rule sets (`/opt/hcds/rules/RULES.lock`): the article used
`RULESET=bundled`.

## 7. Compile the article  [host or container]

```bash
cd paper
pdflatex main && pdflatex main     # after adding the IEEE Access template files (paper/README.md); 18 pages
```

## 8. Use HCD-S on your own files  [container]

```bash
hcds --policy v22 scan path/to/file.jpg path/to/video.mp4     # one JSON line per file
python3 -c "from hcds.adjudicate import adjudicate; from hcds.policy import get; print(adjudicate('x.heic', get('v22')))"

# behind a decrypting proxy: observe mode adds the header X-HCDS-Decision;
# HCDS_ADDON_MODE=block replaces a SUSPICIOUS response by 403; HCDS_ADDON_OUT=log.csv logs decisions.
# Only image/*, video/mp4 and application/pdf bodies are adjudicated.
PYTHONPATH=src HCDS_ADDON_POLICY=v22 HCDS_ADDON_MODE=block \
  /opt/venv-proxy/bin/mitmdump -s experiments/hcds_mitm_addon.py
```

## 9. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `apt` fails with HTTP 405 during the build | an HTTP proxy build argument was passed; pass only `https_proxy` |
| `05b_fetch_wave2.sh` stops after a Git LFS file | media.githubusercontent.com is blocked; allow it, or copy the files listed in `git_sources_wave2.lock` by hand |
| `index.csv` differs from `manifests/corpora/index.csv` | a mirror no longer serves an exact package version of `manifests/corpora/ubuntu_packages.lock`; fetch that version from snapshot.ubuntu.com into `/data/raw/` and re-run `index` |
| `07_generate_encoded.py` stops with "encoder package … locked …" | the image predates `85_encoders.sh`: rebuild (`make image-offline`, a few minutes thanks to the layer cache) or run `bash environment/install/85_encoders.sh` once in the container |
| `live` or `tls` fails with `Operation not permitted` | the container was started without `--network host --cap-add NET_ADMIN --cap-add NET_RAW`; use `make shell` |
| TLS proxy returns 502 | the origin name does not resolve inside the container; the script uses 127.0.0.1, do not change it |
| Suricata or Snort raises no event at all on PCAPs | check the positive control (`CONTROL=1`): it must flag every GIF object; if not, the PCAP shards are truncated (disk full) |
| Running Python from `src/hcds` fails with an import error on `types` | run scripts from the repository root, never from inside `src/hcds` |
| Timings differ from the article | expected; report your hardware (`make versions`) |

## 10. Integrity

`manifests/derivatives/<COHORT>.sha256` holds the SHA-256 of every evaluated object, and
`manifests/FROZEN.lock` the SHA-256 of the frozen policy sources (v2: before any CONF file was
adjudicated; v2.2: before any CONF2 file was adjudicated; the frozen v2.2 source tree is kept as
`manifests/frozen_src_v22.tar.gz`). `make verify` re-hashes every object of a re-run.
