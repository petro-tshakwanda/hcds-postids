# v2.3 runs that need the Internet (your laptop)

These runs answer the review points that cannot be answered from the shipped campaign data:

| Run | Answers | Time (8-core laptop) | Disk |
|---|---|---|---|
| Engines with **full** rule sets (Snort Community, ET Open, ClamAV) on PAIRED, BG, TRUNC | comment 1 | 1–2 h | ~1 GB |
| PDET: EICAR, PE header and campaign replicas through HCD-S **and** the engines | comments 1, 7 | 20–40 min | ~1 GB |
| Live cascade, 11 repetitions at 500 Mbps | comment 9 | ~2 h | small |
| Third wave (Govdocs1, Wikimedia Commons camera originals, Internet Archive MP4/TIFF), frozen v2.2.1 | comments 2, 4, 5 | 1–3 h (bandwidth) | ~20 GB |
| Real malicious samples, static and offline (optional) | comment 7 | 5 min | small |

Everything else (robust statistics, fuzzing, limits, validators) is already in `results/`.

Where to run each command:
* **[host]** = a terminal on your laptop, in `~/work/hcds-postids`;
* **[container]** = the shell opened by `make shell` (prompt `root@…:/work#`; repository at `/work`, data at `/data`).

You need: Docker, ~40 GB free disk, and the `data/` folder of your v2.2 campaign.

---

## 0. Put v2.3 into your existing clone, keeping `data/` and `.git`  [host, 2 min]

```bash
cd ~/work/hcds-postids
git status --short | head                     # should print nothing (commit or stash local changes first)
rm -rf /tmp/v23 && unzip -q ~/Downloads/hcds-postids-v2.3.0.zip -d /tmp/v23
git rm -r -q .                                # removes tracked files only; data/ (untracked) stays
cp -a /tmp/v23/hcds-postids/. .
chmod +x experiments/*.sh environment/*.sh environment/install/*.sh
grep __version__ src/hcds/__init__.py         # __version__ = "2.3.0"
ls data/PAIRED/observations.csv data/BG/observations.csv    # your v2.2 campaign data is still here
```

Do **not** commit yet: you will commit v2.3.0 and the laptop results together (GitHub step).

## 1. Preflight  [host, 1 min]

```bash
bash environment/preflight_v23.sh
```

Every line must say `OK` or `reachable`. If a rule or corpus server is unreachable, the run that needs
it will fail; you can still run the others (step 4 lets you choose steps).

## 2. Build the image with the FULL rule sets  [host, 15–40 min]

```bash
make image 2>&1 | tee ~/hcds_v23_build.log        # image hcds-postids:2.3, RULESET=full (default)
docker run --rm hcds-postids:2.3 cat /opt/hcds/rules/RULES.lock
docker run --rm hcds-postids:2.3 cat /opt/hcds/VALIDATORS.lock
```

Expected: `ruleset_mode: full`, a `clamav_db:` line with a version and build time, and
`snort3-community.rules: enabled_rules=` and `suricata.rules: enabled_rules=` with thousands of rules.

* `freshclam` error (403, 429, "cool-down"): ClamAV limits downloads per address. Wait 1–2 h, then
  `make image` again; earlier layers are cached.
* `suricata-update` error: check that `rules.emergingthreats.net` is reachable (step 1).

## 3. Open the container  [host]

```bash
make shell
```

All of step 4 happens in this shell. To keep it alive while you are away, start `tmux` or `screen`
on the host **before** `make shell` (e.g. `tmux new -s hcds`, then `make shell`; detach with
Ctrl-b d, re-attach with `tmux attach -t hcds`).

## 4. Run everything  [container, 5–8 h, mostly unattended]

```bash
bash experiments/54_laptop_runs.sh
```

It runs, in order, and logs each step to `results/laptop_logs/<step>.log`:

| Step | What it does | Must end with |
|---|---|---|
| `check` | full rules present, ClamAV DB present, `--check-frozen v221` OK, 83 tests pass, data mounted | `== check: OK` |
| `engines` | Snort 3, Suricata, Zeek, ClamAV with full rules on PAIRED, BG, TRUNC, then the positive control | `== engines: OK` |
| `pdet` | builds PDET (EICAR, PE header, 7 replicas, 100 controls), HCD-S v2.2.1, PCAPs, engines, composition | `== pdet: OK` |
| `live` | live Suricata cascade at 50/200/500 Mbps, 11 repetitions at 500 Mbps | `== live: OK` |
| `wave3` | `--check-frozen`, plan (Commons + Internet Archive listings), download (resumable), index, scan with v2.2.1 and v2, PAIRED3 | `== wave3: OK` |
| `samples` | only if `/samples` is mounted (step 5); otherwise skipped | — |
| `summary` | recovery per engine against its own misses; wave-3 summary | prints both |
| `collect` | copies every CSV/JSON/lock/log of the campaign to `results/campaign_v23_fullrules/` | `collected ->` |

If a step fails: read the last lines of its log, fix the cause (usually network), and run the same
command again — finished steps are skipped (`results/laptop_logs/<step>.done`) and the wave-3
download resumes. To run only some steps: `bash experiments/54_laptop_runs.sh wave3 summary collect`.
To redo a step: `rm results/laptop_logs/<step>.done`.

What to look at when it finishes (paste these lines to me if anything looks odd):

```bash
grep -h "OK in\|FAILED" results/laptop_logs/*.log
cat results/engines_full/engines_full.csv          # per cohort and engine: tpr0, rfn, fpr_post
python3 -c "import json;d=json.load(open('results/benign_wave3/summary.json'));print({k:d[k] for k in ('WthreeN','WthreeFPR','WthreeBoot','WthreeTPR','WthreeMiss')})"
grep -c "" manifests/corpora/wave3_files.lock      # files received (expect several thousand)
exit                                               # leave the container
```

Notes on the third wave:
* The plan step queries Wikimedia Commons (16 camera categories, 40 originals each) and the Internet
  Archive (250 MP4 and 150 TIFF original uploads ≤ 60 MB, up to ~2,000 metadata look-ups, 20–40 min).
  A camera or search that fails is printed and skipped; the rest of the plan is kept.
* Govdocs1 threads are ~0.5 GB zip files; they are extracted and the zips deleted.
* Lines `FAILED <url>` in the download are retried on the next run; a few permanent failures
  (deleted uploads) are normal.

## 5. Optional: real malicious samples  [host, then container]

Only if you or a partner already hold 20–50 samples that use post-terminal appends (for example
MalwareBazaar ZIPs downloaded with your own account). Keep them **outside** the repository, e.g.
`~/samples/`. They are analysed statically: nothing is executed, the container has no network
(`--network none`), the folder is read-only, and only hashes and measurements are written.

```bash
# [host]
docker run --rm --network none -v ~/samples:/samples:ro -v "$PWD":/work -w /work \
    -e ZIP_PASSWORD=infected hcds-postids:2.3 bash experiments/54_laptop_runs.sh samples
ls results/real_samples/
```

Never commit or upload the samples themselves; `results/real_samples/` holds only hashes and results.

## 6. Check what will be sent  [host]

```bash
sudo chown -R "$USER:$USER" results manifests        # files written by the container belong to root
du -sh results/campaign_v23_fullrules results/engines_full results/benign_wave3 results/laptop_logs
ls results/campaign_v23_fullrules                    # PAIRED BG TRUNC PDET PAIRED3 ... RULES.lock
find results/campaign_v23_fullrules -type f ! -name '*.csv' ! -name '*.json' ! -name '*.lock' \
     ! -name '*.txt' ! -name '*.log' | head    # expect nothing (only tables, locks and logs)
```

The archive contains only CSV, JSON, lock and log files: no corpus file, no derivative object, no
PCAP and no sample.

## 7. Create `hcds_v23_results.tgz`  [host]

```bash
cd ~/work/hcds-postids
tar czf ~/hcds_v23_results.tgz \
    results/campaign_v23_fullrules results/engines_full results/benign_wave3 results/laptop_logs \
    manifests/corpora/wave3_plan.csv manifests/corpora/wave3_files.lock \
    manifests/corpora/index_wave3.csv manifests/corpora/index_wave3_summary.csv \
    manifests/cohorts/PAIRED3.csv \
    $( [ -d results/real_samples ] && echo results/real_samples )
ls -lh ~/hcds_v23_results.tgz                        # typically 50–200 MB
tar tzf ~/hcds_v23_results.tgz | head -20
```

Upload `hcds_v23_results.tgz` in the chat. The article is then regenerated from it: the switches
`\fullrules` and `\wavethree` turn on by themselves when `results/engines_full/` and
`results/benign_wave3/summary.json` exist, and the paragraphs that now say "not available at
submission" show the numbers instead.

To regenerate it yourself instead: in the container,
`HCDS_DATA=/data MANUSCRIPT=/work/paper bash experiments/reproduce_all.sh report`, then on the host
`cd paper && pdflatex main && pdflatex main && pdflatex supp && pdflatex supp`.
