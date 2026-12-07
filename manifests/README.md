# Manifests and locks

Everything needed to check that a re-run used exactly the same inputs. No file content is stored here.

| File | Content | Written by |
|---|---|---|
| `corpora/ubuntu_packages.lock` | source id, Ubuntu 24.04 package, exact version (32 packages) | `05_fetch_public_corpora.sh` |
| `corpora/ubuntu_debs.sha256` | SHA-256 of every downloaded `.deb` | `05_fetch_public_corpora.sh` |
| `corpora/git_sources.lock` | source id, GitHub repository, exact commit | `05_fetch_public_corpora.sh` |
| `corpora/encoders.lock` | versions of cwebp / heif-enc used for the encoded WebP, HEIC, AVIF files | `07_generate_encoded.py` |
| `corpora/index.csv` | every unique file: `sha256, source, role, format, size, relpath` (165,833 rows) | `06_index_corpora.py` |
| `corpora/index_summary.csv` | files per source, role and format | `06_index_corpora.py` |
| `cohorts/<COHORT>.csv` | carriers of PAIRED, TRUNC, ADAPT, BG: `carrier_id, cohort, source, format, relpath, sha256` | `08_sample_cohort.py` |
| `derivatives/<COHORT>.sha256` | SHA-256 of every evaluated object (carriers, A1-APPEND derivatives, truncated and adaptive objects) | `36_locks.py` |
| `OVERLAP_AUDIT.txt` | pairwise SHA-256 overlap between cohorts and roles (all cohorts disjoint, all inside CONF) | `36_locks.py` |
| `FROZEN.lock` | freeze time and source digest of policy v2, the released-code digest and the regression check | freeze step |
| `RULES.lock` | rule-set mode and SHA-256 of the rule files installed in the container used for the article | `environment/install/70_rules.sh` |

Check a re-run byte for byte: `make verify` (re-hashes every object listed in `derivatives/`).
