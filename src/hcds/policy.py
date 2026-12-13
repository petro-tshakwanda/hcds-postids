"""Adjudication policies.

`V1` is the frozen policy of the original study (HCDS-FROZEN-1.0.0): JPEG/PNG/GIF only.
`V2` (HCDS-2.0.0) adds, in this order of the manuscript (Section IV-F):
  * capacity-bounded admissibility for short JPEG trailers (micro-trailer grammar);
  * resynchronization over corrupt entropy-coded JPEG data (fewer abstentions);
  * deep ISO-BMFF validation of Motion Photo video components;
  * LZW-consistency resolution of truncated GIF streams (fewer abstentions, no forced decisions);
  * WebP, HEIF/AVIF and PDF branches.
Every rule is a switch, so that single-rule ablations are `dataclasses.replace(V2, rule=False)`.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, fields, replace


@dataclass(frozen=True)
class Policy:
    policy_id: str = "HCDS-2.0.0"
    # ---- PNG
    png_crc_check: bool = True                 # verify every chunk CRC while resolving IEND
    # ---- JPEG
    jpeg_motion_google: bool = True            # admit complete Google Motion Photo containers
    jpeg_motion_samsung: bool = True           # admit complete Samsung SEF Motion Photo trailers
    jpeg_motion_deep_bmff: bool = True         # v2: require a video track whose samples cover mdat
    jpeg_micro_trailer: bool = True            # v2: admit bounded micro-trailers (b^n, (CRLF)^n)
    jpeg_micro_max: int = 16                   # v2: maximum micro-trailer length (bytes)
    jpeg_scan_resync: bool = True              # v2: skip invalid FFxx (xx<0xC0) inside entropy data
    # ---- GIF
    gif_pad_null: bool = True                  # 0x00^+
    gif_pad_space: bool = True                 # SP^+
    gif_pad_crlf: bool = True                  # (CR LF)^+
    gif_pad_ws4: bool = True                   # W_{1:4}
    gif_missing_trailer_ok: bool = True        # state A: complete blocks, no 0x3B trailer
    gif_truncation_lzw: bool = True            # v2: resolve EOF-in-sub-block by LZW consistency
    # ---- new formats (v2)
    webp: bool = True
    heif: bool = True
    pdf: bool = True
    # ---- post hoc candidates (OFF in v2; exploratory, motivated by CONF false positives)
    jpeg_mpf: bool = False                     # CIPA DC-007 Multi-Picture Format declared images
    jpeg_zero_pad: bool = False                # 0x00^n after EOI, any n (capacity log2 L)
    jpeg_micro_d9: bool = False                # add 0xD9 to the micro-trailer byte set
    # ---- policy v2.2 (OFF in v1, v2, v2.1c): designed before the second-wave corpora were adjudicated
    bmff_ref_coverage: bool = False            # ISO-BMFF: an mdat/idat box is part of the file iff every byte not
                                               #   referenced by iloc extents or track/fragment samples is zero
    bmff_truncation_abstain: bool = False      # ISO-BMFF: a last box whose declared size exceeds the file -> abstain
    bmff_xmp_uuid: bool = False                # ISO-BMFF: admit a top-level XMP 'uuid' box (in-band metadata)
    heif_sefd: bool = False                    # HEIF: admit a Samsung 'sefd' box holding only bounded SEF records
    # ---- post hoc candidate v2.2.1 (OFF in v2.2): found on PAIRED2 attacks after the v2.2 freeze
    bmff_truncation_known_types: bool = False  # abstain on an oversized last box only if its type is a
                                               #   registered top-level 4CC (not any printable 4 bytes)
    tiff: bool = False                         # TIFF / TIFF-based raw branch (reference-coverage boundary)
    mp4: bool = False                          # MP4 / MOV / 3GP branch (reference-coverage boundary)
    # ---- abstention handling (ablation only; the policy itself never forces)
    force_unresolved: str = ""                 # "" (abstain), "SUSPICIOUS" or "CLEAN"

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def rule_names() -> list[str]:
        return [f.name for f in fields(Policy) if f.type in ("bool", bool)]


V2 = Policy()
V1 = replace(V2, policy_id="HCDS-FROZEN-1.0.0", jpeg_motion_deep_bmff=False, jpeg_micro_trailer=False,
             jpeg_scan_resync=False, gif_truncation_lzw=False, webp=False, heif=False, pdf=False)
V21C = replace(V2, policy_id="HCDS-2.1-candidate", jpeg_mpf=True, jpeg_zero_pad=True, jpeg_micro_d9=True)
V22 = replace(V21C, policy_id="HCDS-2.2.0", bmff_ref_coverage=True, bmff_truncation_abstain=True,
              bmff_xmp_uuid=True, heif_sefd=True, tiff=True, mp4=True)
# v2.2.1 was a post hoc candidate after wave 2; it is the FINAL policy since release 2.3.0 (manifests/FROZEN.lock).
V221 = replace(V22, policy_id="HCDS-2.2.1", bmff_truncation_known_types=True)
POLICIES = {"v1": V1, "v2": V2, "v21c": V21C, "v22": V22, "v221": V221}


def get(name: str) -> Policy:
    """`v1`, `v2`, `v21c`, `v22`, or `v2-no:<rule>[,<rule>...]` / `v1-no:<rule>` for ablations,
    or `v2-force:SUSPICIOUS|CLEAN` for the abstention ablation."""
    if name in POLICIES:
        return POLICIES[name]
    base, _, spec = name.partition("-")
    pol = POLICIES[base]
    if spec.startswith("no:"):
        off = {r: False for r in spec[3:].split(",") if r}
        bad = set(off) - set(Policy.rule_names())
        if bad:
            raise ValueError(f"unknown rule(s): {sorted(bad)}")
        return replace(pol, policy_id=f"{pol.policy_id}/{name}", **off)
    if spec.startswith("force:"):
        return replace(pol, policy_id=f"{pol.policy_id}/{name}", force_unresolved=spec[6:])
    raise ValueError(name)
