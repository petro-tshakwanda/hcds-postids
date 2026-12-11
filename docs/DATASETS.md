# Corpora

Every file evaluated in the article is public and can be retrieved byte for byte by anyone. No file
is redistributed in this repository: `experiments/05_fetch_public_corpora.sh` downloads the exact
Ubuntu 24.04 package versions in `manifests/corpora/ubuntu_packages.lock` (with their `.deb` SHA-256
in `ubuntu_debs.sha256`) and checks out the exact Git commits in `git_sources.lock`.
`07_generate_encoded.py` re-creates the encoder-produced WebP/HEIC/AVIF files with the encoder
versions in `encoders.lock`. `06_index_corpora.py` then identifies each file by content, removes
duplicates by SHA-256 across all sources and writes `manifests/corpora/index.csv`
(`sha256, source, role, format, size, relpath`).

## Roles (fixed before any adjudication)

* **DEV**: nine sources used only to check the design of policy v2 before it was frozen.
* **CONF**: held-out sources; every confirmatory number in the article comes from these.
* **STRESS**: format test suites with deliberately malformed files; used for coverage only.

Totals after deduplication: CONF 136,452 files; DEV 26,872; STRESS 2,509; 165,833 in all, from 45 sources.

## Sources

Counts are unique files per format (a package often contains several formats).

| Source id | Role | Origin (pinned) | JPEG | PNG | GIF | WEBP | HEIF | PDF | Total |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `cam_metadata_extractor` | CONF | GitHub `drewnoakes/metadata-extractor-images` @7b56b64 | 391 | 437 | 22 | 23 | 17 | 2 | 892 |
| `gen_avif_libheif` | CONF | encoded by `07_generate_encoded.py` | 0 | 0 | 0 | 0 | 599 | 0 | 599 |
| `gen_heic_libheif` | CONF | encoded by `07_generate_encoded.py` | 0 | 0 | 0 | 0 | 599 | 0 | 599 |
| `gen_webp_cwebp` | CONF | encoded by `07_generate_encoded.py` | 0 | 0 | 0 | 599 | 0 | 0 | 599 |
| `gif_cards` | CONF | Ubuntu `pysolfc-cardsets` 2.0+dfsg2-2.1 | 0 | 102 | 11577 | 0 | 0 | 0 | 11679 |
| `gif_doxygen` | CONF | Ubuntu `trilinos-doc` 13.2.0-5build2 | 5 | 3022 | 6775 | 0 | 0 | 0 | 9802 |
| `gif_picons_domains` | CONF | Ubuntu `picon-domains` 2018.02.28-1 | 0 | 0 | 3270 | 0 | 0 | 0 | 3270 |
| `gif_picons_usenix` | CONF | Ubuntu `picon-usenix` 1995.04.13-9build1 | 0 | 0 | 5925 | 0 | 0 | 0 | 5925 |
| `gif_picons_users` | CONF | Ubuntu `picon-users` 2017.01.02-1build1 | 0 | 0 | 3149 | 0 | 0 | 0 | 3149 |
| `gif_ttkthemes` | CONF | Ubuntu `tcl-ttkthemes` 3.2.2+git20220101+07e6509cc6bf-2 | 0 | 798 | 1201 | 0 | 0 | 0 | 1999 |
| `gif_wims` | CONF | Ubuntu `wims-modules` 2:4.27b+dfsg1-2 | 291 | 609 | 3746 | 0 | 0 | 1 | 4647 |
| `jpg_alienarena` | CONF | Ubuntu `alien-arena-data` 7.71.3+ds-1 | 514 | 0 | 0 | 0 | 0 | 0 | 514 |
| `jpg_blenderdoc` | CONF | Ubuntu `blender-doc` 3.6-3 | 364 | 2071 | 3 | 105 | 0 | 0 | 2543 |
| `jpg_endlesssky` | CONF | Ubuntu `endless-sky-data` 0.10.4-1build2 | 514 | 5069 | 0 | 0 | 0 | 0 | 5583 |
| `jpg_freedroid` | CONF | Ubuntu `freedroidrpg-data` 1.0-1build2 | 4553 | 915 | 0 | 0 | 0 | 0 | 5468 |
| `jpg_redeclipse` | CONF | Ubuntu `redeclipse-data` 1.6.0-1 | 1192 | 2457 | 0 | 0 | 0 | 0 | 3649 |
| `jpg_sauerbraten` | CONF | Ubuntu `sauerbraten` 0.0.20201227-1 | 5243 | 697 | 1 | 0 | 0 | 0 | 5941 |
| `jpg_stk` | CONF | Ubuntu `supertuxkart-data` 1.4+dfsg-3ubuntu1 | 477 | 2079 | 0 | 0 | 0 | 0 | 2556 |
| `pdf_texlive_extra` | CONF | Ubuntu `texlive-latex-extra-doc` 2023.20240207-1 | 111 | 422 | 23 | 0 | 0 | 3405 | 3961 |
| `pdf_texlive_pictures` | CONF | Ubuntu `texlive-pictures-doc` 2023.20240207-1 | 12 | 57 | 0 | 0 | 0 | 525 | 594 |
| `pdf_texlive_pub` | CONF | Ubuntu `texlive-publishers-doc` 2023.20240207-1 | 77 | 201 | 0 | 0 | 0 | 838 | 1116 |
| `png_minty` | CONF | Ubuntu `mint-y-icons` 1.7.2-1 | 0 | 19502 | 0 | 0 | 0 | 0 | 19502 |
| `png_paper` | CONF | Ubuntu `paper-icon-theme` 1.5.0+git20200312.aa3e8af-6 | 0 | 6449 | 0 | 0 | 0 | 0 | 6449 |
| `png_wesnoth` | CONF | Ubuntu `wesnoth-1.16-data` 1:1.16.11-1build3 | 65 | 13592 | 0 | 0 | 0 | 0 | 13657 |
| `png_widelands` | CONF | Ubuntu `widelands-data` 2:1.1-4build4 | 30 | 14518 | 0 | 0 | 0 | 0 | 14548 |
| `png_yaru` | CONF | Ubuntu `yaru-theme-icon` 24.04.2-0ubuntu1 | 0 | 6447 | 0 | 0 | 0 | 0 | 6447 |
| `webp_qtcreator` | CONF | Ubuntu `qtcreator-doc` 13.0.0-1 | 5 | 442 | 2 | 233 | 0 | 0 | 682 |
| `webp_shotcut` | CONF | Ubuntu `shotcut-data` 24.02.29+ds-1build1 | 0 | 0 | 0 | 82 | 0 | 0 | 82 |
| `cam_exif_samples` | DEV | GitHub `ianare/exif-samples` @5332a9c | 91 | 0 | 0 | 0 | 5 | 0 | 96 |
| `gif_album` | DEV | Ubuntu `album-data` 4.05-9 | 41 | 101 | 391 | 0 | 0 | 0 | 533 |
| `gif_nagios` | DEV | Ubuntu `nagios-images` 0.9.5 | 245 | 644 | 630 | 0 | 0 | 0 | 1519 |
| `gif_scratch` | DEV | Ubuntu `scratch` 1.4.0.6~dfsg1-6.1 | 61 | 136 | 635 | 0 | 0 | 0 | 832 |
| `jpg_opencvdoc` | DEV | Ubuntu `opencv-doc` 4.6.0+dfsg-13.1ubuntu1 | 606 | 1724 | 10 | 0 | 0 | 0 | 2340 |
| `jpg_povray` | DEV | Ubuntu `povray-examples` 1:3.7.0.10-3build4 | 1161 | 2 | 19 | 0 | 0 | 0 | 1182 |
| `pdf_texlive_science` | DEV | Ubuntu `texlive-science-doc` 2023.20240207-1 | 4 | 2 | 0 | 0 | 0 | 349 | 355 |
| `png_jsmath` | DEV | Ubuntu `jsmath-fonts` 1.3-5 | 0 | 19918 | 0 | 0 | 0 | 0 | 19918 |
| `webp_blupimania` | DEV | Ubuntu `blupimania-common` 1.6.2-17-g5f6cf8b-1 | 0 | 2 | 0 | 95 | 0 | 0 | 97 |
| `test_avif` | STRESS | GitHub `AOMediaCodec/av1-avif` @bf4c18d | 3 | 86 | 0 | 0 | 163 | 0 | 252 |
| `test_heifconf` | STRESS | GitHub `nokiatech/heif_conformance` @6ff1e33 | 0 | 0 | 0 | 0 | 63 | 0 | 63 |
| `test_libheif` | STRESS | GitHub `strukturag/libheif` @12a259a | 0 | 6 | 0 | 0 | 148 | 0 | 154 |
| `test_libjpegturbo` | STRESS | GitHub `libjpeg-turbo/libjpeg-turbo` @33a062f | 4 | 3 | 0 | 0 | 0 | 0 | 7 |
| `test_libpng` | STRESS | GitHub `pnggroup/libpng` @0fdef30 | 1 | 178 | 0 | 0 | 0 | 0 | 179 |
| `test_libwebp` | STRESS | GitHub `webmproject/libwebp-test-data` @06ddd96 | 0 | 2 | 0 | 131 | 0 | 0 | 133 |
| `test_pdfjs` | STRESS | GitHub `mozilla/pdf.js` @ea88574 | 1 | 24 | 1 | 0 | 0 | 1116 | 1142 |
| `test_pillow` | STRESS | GitHub `python-pillow/Pillow` @5386d91 | 63 | 421 | 40 | 36 | 17 | 2 | 579 |

## Cohorts

Built by `08_sample_cohort.py` from CONF sources (source-stratified, deterministic, seed `20260513`),
disjoint by SHA-256 (`manifests/OVERLAP_AUDIT.txt`), and listed in `manifests/cohorts/*.csv`:

| Cohort | Carriers | Formats | Objects evaluated |
|---|---:|---|---:|
| PAIRED | 6,000 | JPEG/PNG/GIF 1,600 each; WebP/HEIF/PDF 400 each | 12,000 (carrier + A1-APPEND derivative) |
| TRUNC | 2,400 | GIF 1,600; JPEG 400; PNG 400 | 4,800 (truncated + truncated-then-appended) |
| ADAPT | 1,400 | JPEG 400; GIF 400; PNG, PDF, HEIF 200 each | 3,800 adaptive attack objects |
| BG | 22,200 | JPEG 4,000; PNG 8,000; GIF 8,000; WebP 600; HEIF 600; PDF 1,000 | 22,200 benign objects (IDS background) |

The SHA-256 of every evaluated object is in `manifests/derivatives/<COHORT>.sha256`;
`make verify` re-hashes a re-run and compares.

## Licences

Each package and repository keeps its own licence (Debian copyright files, repository LICENSE files).
Only hashes, relative paths, package versions and commits are published here.

## Optional: datasets of the original draft

The first draft of the article used licensed image collections (BOSSBase, Open Images, YFCC100M,
and others). They are not needed to reproduce any result of the article. For readers who hold
them, `01_make_manifest.py` and `02_build_carriers.py` build cohorts from a local copy with the
same pipeline (`02_build_carriers.py` refuses files whose hash differs from the manifest).

## Second wave (stage `wave2`)

Fetched by `experiments/05b_fetch_wave2.sh` at the commits of `manifests/corpora/git_sources_wave2.lock`
(Git LFS objects resolved and checked by SHA-256); generated files by `07b_generate_wave2.py`
(`manifests/corpora/encoders_wave2.lock`). Roles are assigned per source before any CONF2 file is
adjudicated; STRESS2 is selected by path (`fuzz|poc|crash|cve|issue|corrupt|oom|bug|invalid`).
Files already present in wave 1 (54) are dropped.

| Source | Repository @ commit | CONF2 | DEV2 | STRESS2 |
|---|---|---:|---:|---:|
| w2_exifr | MikeKovarik/exifr @ 6cbf6e9 | 48 | 0 | 14 |
| w2_exifreader | mattiasw/ExifReader @ 88fbbec | 11 | 0 | 1 |
| w2_exiftool | exiftool/exiftool @ a0eb57a | 68 | 0 | 0 |
| w2_exiv2 | Exiv2/exiv2 @ 1d660e9 | 133 | 0 | 153 |
| w2_ffc | MPEGGroup/FileFormatConformance @ 767a5bc | 167 | 0 | 0 |
| w2_gopro | gopro/gpmf-parser @ 40a3826 | 18 | 0 | 0 |
| w2_immich | immich-app/test-assets @ ee92ed3 | 52 | 0 | 0 |
| w2_libexif | libexif/libexif @ 90a7b51 | 9 | 0 | 0 |
| w2_ultrahdr | google/libultrahdr @ d8e97e3 | 9 | 0 | 0 |
| w2_imagetiff | image-rs/image-tiff @ 3302936 | 0 | 206 | 132 |
| w2_mp4parse | mozilla/mp4parse-rust @ e9ee67b | 0 | 76 | 27 |
| w2_gen_tiff_pillow | Pillow TIFF encoder (generated) | 400 | 0 | 0 |
| w2_gen_mp4_ffmpeg | FFmpeg 6.1.1 (MP4, faststart, fragmented MP4, MOV) | 300 | 0 | 0 |
| **Total** | 13 sources | **1,215** | **282** | **327** |

Cohorts (`08b_wave2_cohorts.py`, `manifests/cohorts/PAIRED2.csv`, `ADAPT2.csv`), all inside CONF2
(`manifests/OVERLAP_AUDIT.txt`): PAIRED2 1,168 carriers (JPEG 210, HEIF 44, TIFF 443, MP4 471),
ADAPT2 344 carriers (ten classes of `17_make_adaptive2.py`).
