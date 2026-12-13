---
layout: default
title: "Capacity-Bounded Structural Adjudication of Post-Terminal Appends for Recovering Intrusion Detection False Negatives"
---

**Fernand M. Mukinayi**¹, **Petro M. Tshakwanda**², **Selain K. Kasereka**³, **Harsh Kumar**⁴, **Nathanaël K. Mulenda**³

¹ Department of Networks and Systems Administration, Faculty of Computer Science, Don Bosco University of Lubumbashi, DR Congo ·
² Department of Electrical and Computer Engineering, University of New Mexico, Albuquerque, NM, USA ·
³ Mathematics, Statistics and Computer Science Department, University of Kinshasa, DR Congo ·
⁴ R. B. Annis School of Engineering, University of Indianapolis, Indianapolis, IN, USA

Corresponding author: Petro M. Tshakwanda (pmushidi@unm.edu) · *IEEE Access*, submitted, 2026

[**Article (PDF)**](assets/hcds-postids-article.pdf) ·
[**Code**](https://github.com/petro-tshakwanda/hcds-postids) ·
[**Reproduction guide**](https://github.com/petro-tshakwanda/hcds-postids/blob/main/docs/REPRODUCE.md) ·
[**Expected results**](https://github.com/petro-tshakwanda/hcds-postids/blob/main/docs/EXPECTED_RESULTS.md) ·
[**Datasets**](https://github.com/petro-tshakwanda/hcds-postids/blob/main/docs/DATASETS.md) ·
[**Release v2.3.0**](https://github.com/petro-tshakwanda/hcds-postids/releases/tag/v2.3.0)

## Abstract

Recent campaigns hide Base64-encoded executables, archives and scripts after the logical end of
JPEG and PNG files, which still open normally. Flagging every such residue fails, because cameras
and encoders add benign trailers. This engineering study presents HCD-S, a deterministic
adjudicator for JPEG, PNG, GIF, WebP, HEIF/AVIF, PDF, TIFF and MP4 files. One final policy, frozen
before a pre-registered third wave, detected 98.27% of 7,168 appended files and 99.04% of 1,565
appends to third-wave files, with no outright miss. Its false-positive rate was 0.051% on 136,452
held-out files (0.003–0.183% when sources are resampled) and 0.51% on 3,896 government documents,
but 16.93% on originals from 16 camera models, three of which caused most errors. With full rule
sets, Snort 3, Suricata, Zeek and ClamAV together flagged 22.25% of appended EICAR strings,
executable headers and campaign replicas; HCD-S recovered 98.73% of their misses. A public package
reproduces every number.

[Supplementary material (PDF)](assets/hcds-postids-supplementary.pdf)

## How it works

![Post-IDS composition: HCD-S re-inspects only files on which the native detector raised no alert](assets/fig_architecture.png)

HCD-S finds the logical end of a file from its own structure (an end marker, or, for TIFF and
ISO-BMFF files, the last byte that the file's own references use), and adjudicates the residue:

| Decision | Meaning |
|---|---|
| `CLEAN` | no residue after the logical end |
| `LEGITIMATE` | the residue matches a producer grammar whose capacity is proven finite (e.g. ≤ 22.2 bits at 1 MiB for GIF) |
| `SUSPICIOUS` | any other residue |
| `INDETERMINATE` | the structure itself is inconsistent; the adjudicator abstains instead of guessing |

## Key results

| | Result (final policy v2.2.1) |
|---|---|
| Appended files, 8 formats (7,168) | 98.27% detected, 124 abstentions, no explicit miss |
| Wave-1 held-out benign files (136,452 from 28 sources) | FPR 0.051%; source-bootstrap CI 0.003–0.183%; worst source 6.84% |
| Wave-2 third-party benign files (515) / generated (700) | FPR 4.27% / 0% |
| EICAR, PE header, replicas of 7 documented campaigns (8,000) | 98.74% flagged, 0 admitted |
| Fuzzing (10^6 inputs per format) | 0 failures after 3 defects fixed |
| Engines with full rule sets on EICAR, PE and campaign replicas | engines 22.25%; HCD-S recovers 98.73% of their misses |
| Third wave, pre-registered (1,565 appends; 4,908 benign) | 99.04% detected; FPR 0.51% documents, 16.93% camera originals |

![False positives and abstentions by source](assets/fig_benign_by_source.png)

![Outcomes of the ten adaptive attack classes](assets/fig_adaptive.png)

## Reproduce

```bash
git clone https://github.com/petro-tshakwanda/hcds-postids.git && cd hcds-postids && mkdir -p data
docker build -t hcds-postids:2.2 -f environment/Dockerfile .
make shell                                  # then, inside the container:
python3 -m pytest -q tests && bash experiments/reproduce_all.sh
```

The [reproduction guide](https://github.com/petro-tshakwanda/hcds-postids/blob/main/docs/REPRODUCE.md)
gives every command, where to run it, what it produces and how long it takes.

## Cite

```bibtex
@article{mukinayi2026hcds,
  author  = {Mukinayi, Fernand Mpiana and Tshakwanda, Petro M. and Kasereka, Selain K. and Kumar, Harsh and Mulenda, Nathana{\"e}l Kasoro},
  title   = {Capacity-Bounded Structural Adjudication of Post-Terminal Appends for Recovering
             Intrusion Detection False Negatives},
  journal = {IEEE Access},
  year    = {2026},
  note    = {Submitted. Code: https://github.com/petro-tshakwanda/hcds-postids}
}
```

*This is the submitted version of the article. After acceptance, the published version and its
DOI will be linked here, with the IEEE copyright notice.*
