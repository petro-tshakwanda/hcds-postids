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
[**Release v2.2.0**](https://github.com/petro-tshakwanda/hcds-postids/releases/tag/v2.2.0)

## Abstract

Attackers hide payloads after the logical end of image, video, and document files, which still
open normally and often raise no intrusion detection alert. Flagging every residue fails, because
cameras and encoders add benign trailers. We present HCD-S, a deterministic adjudicator that
resolves the logical end of JPEG, PNG, GIF, WebP, HEIF/AVIF, PDF, TIFF, and MP4 files, using the
last byte the file's own references use when a format has no end marker, and decides whether the
residue is clean, legitimate, suspicious, or indeterminate. Every admitted trailer grammar has a
proven finite capacity. Re-inspecting only files that an upstream detector did not flag provably
cannot lower sensitivity and adds at most the adjudicator's own false-positive rate. Rules were
frozen before confirmation. On 136,452 held-out files the false-positive rate was 0.092%, and on a
second wave of 1,215 files from 11 independent sources it was 1.81%; the camera rules proposed
after the first wave cut camera-JPEG false positives by 75%. HCD-S detected 98.75% of 6,000
appended files without an explicit miss. Adaptive adversaries who know the policy were confined to
bounded codes, abstention induction, or forged references that place data inside the file's
declared content. Snort 3, Suricata, and Zeek raised no alert on appended files, and composition
recovered 98.75% of these misses. Over TLS, the engines reconstructed no file, whereas a
decrypting proxy running HCD-S blocked 990 of 1,000 appended files, adding 0.044 ms per file.
A public package reproduces every number.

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

| | Result |
|---|---|
| Benign held-out corpus (136,452 files, frozen policy v2) | false-positive rate 0.092% |
| Second wave (1,215 files, 11 independent producers, frozen v2.2) | false-positive rate 1.81%; TIFF 0.23%, MP4 2.97% |
| Appended payloads (6,000 pairs) | 98.75% detected, no explicit miss |
| Snort 3 / Suricata / Zeek on appended files | no alert; Post-IDS composition recovered 98.75% |
| Encrypted transport (TLS 1.3) | engines see no file; HCD-S in a decrypting proxy blocked 990 / 1,000 at 0.044 ms per file |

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
