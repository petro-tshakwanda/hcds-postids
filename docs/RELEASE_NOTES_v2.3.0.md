# Release 2.3.0 — answer to the co-author review

* **Final policy v2.2.1**, frozen and pre-registered on 2026-12-12 (`manifests/FROZEN.lock`,
  `manifests/frozen_src_v221.tar.gz`); `36_locks.py --check-frozen v221` guards the third wave.
* **Hardening found by fuzzing**: bounded ISO-BMFF sample tables (`stsz`, `stsc`, `stco`/`co64`, `stz2`),
  bounded `trun` loops (≤ 2^24 samples without per-sample fields, entries inside the box), merged
  reference ranges with bisection. Three resource-exhaustion defects of 2.2.0 fixed; 17 regression
  inputs in `tests/fuzz_regressions/`; 0 decision changes on every stored object (`44_regression.py`).
* **New analyses**: robust statistics (`37`), limits (`38`), fuzzing (`39`), standard validators (`15b`),
  detectable payloads and campaign replicas (`18`, PDET), third wave (`05c`, `06b`/`10`/`08b` with
  `HCDS_WAVE=3`), real samples, static and offline (`43`), laptop summaries (`53`), report (`50b`).
* **Container**: JHOVE 1.28, qpdf 11.9, GPAC 2.2.1 (`environment/install/90_validators.sh`); image tag 2.3.
* **Paper**: engineering framing, single final policy, per-source and per-producer specificity,
  propositions in an appendix, supplementary PDF (`paper/supp.tex`).
* Release 2.2.0 (first submission) is unchanged and remains available.
