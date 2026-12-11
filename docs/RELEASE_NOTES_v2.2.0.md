Code, manifests and per-object outputs of the IEEE Access submission
"Capacity-Bounded Structural Adjudication of Post-Terminal Appends for Recovering Intrusion
Detection False Negatives" (Mukinayi, Tshakwanda, Kasereka, Kumar, Mulenda).

New since v2.0.1
- Policy v2.2 (frozen before confirmation; source in `manifests/frozen_src_v22.tar.gz`): TIFF and
  MP4/MOV/3GP support; reference coverage for formats without an end marker; bounded grammars for
  Samsung `sefd` records, GPAC producer tags, Nokia `NHW_` tags, XMP `uuid` boxes and extra `mdat`
  boxes that hold referenced items.
- Policy v2.2.1 (post hoc): truncation abstention only for registered box types.
- Second confirmation wave: 1,824 files from 13 pinned sources (CONF2 1,215 from 11 sources),
  PAIRED2 and ADAPT2 cohorts (ten new adaptive classes).
- Encrypted-transport experiment: Suricata and Zeek on TLS 1.3, and HCD-S as a mitmproxy add-on.
- Docker image `hcds-postids:2.2` adds FFmpeg, libtiff tools, mitmproxy, OpenSSL, tcpdump, curl.
- 74 unit tests; full step-by-step guide in `docs/REPRODUCE.md`.

Attached: the submitted version of the article (PDF).
