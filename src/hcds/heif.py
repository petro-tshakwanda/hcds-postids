"""HEIF / AVIF (ISO/IEC 23008-12, ISO-BMFF) branch, policy v2.

The top-level box sequence must start with 'ftyp' and contain 'meta'. The logical end E is the
start of the first byte range that is not a well-formed top-level box of an expected type, or
the start of a box that can carry unbounded hidden data without being part of the image:
  * a 'free'/'skip' padding box whose payload is not all zero, or a third padding box;
  * a second 'mdat' box.
Zero-filled padding boxes (at most two) are admissible, which keeps the capacity of the
admitted structure to at most 2*log2(L) bits for files of length L.
No post-terminal residual is admissible.
"""
from __future__ import annotations

import re

from . import isobmff, sef
from .policy import V2, Policy
from .types import Parse, ParseState, Verdict

HEIF_BRANDS = {b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"hevm", b"hevs", b"mif1", b"mif2",
               b"msf1", b"avif", b"avis", b"avio"}
TOP_LEVEL = {b"ftyp", b"meta", b"mdat", b"free", b"skip", b"moov", b"uuid", b"moof", b"mfra", b"styp",
             b"sidx", b"emsg", b"wide", b"pdin", b"idat", b"prft"}


def identify(data: bytes) -> bool:
    if len(data) < 16 or data[4:8] != b"ftyp":
        return False
    size = int.from_bytes(data[0:4], "big")
    brands = {data[8:12]} | {data[i:i + 4] for i in range(16, min(size, 64), 4)}
    return bool(brands & HEIF_BRANDS)


XMP_UUID = bytes.fromhex("BE7ACFCB97A942E89C71999491E3AFAC")
# bounded producer tags written by reference software (capacity in experiments/34_capacity_bound.py)
GPAC_TAG = re.compile(rb"IsoMedia File Produced (?:with|by) GPAC(?: \d{1,2}\.\d{1,2}(?:\.\d{1,2})?(?:-DEV)?"
                      rb"(?:-rev\d{1,5})?(?:-g[0-9a-f]{7,10})?(?:-[A-Za-z]{1,8})?)?\x00*\Z")
NHW_TAG = re.compile(rb"NHW_\d{4}\Z")          # 8-byte 'mdat' written by the Nokia HEIF reference writer
SMALL_INCONSISTENCY = 64   # unreferenced non-zero bytes per media box that lead to abstention, not a decision
MAX_PADDING_BOXES = 2      # 'free'/'skip'/'wide' boxes admitted per file (more: boundary)
STRUCTURAL = {b"etyp", b"ftyp", b"meta", b"moov", b"moof", b"mfra", b"styp", b"sidx", b"emsg", b"prft", b"pdin", b"ssix"}


def parse_bmff_v22(data: bytes, pol: Policy, kind: str, required: set) -> Parse:
    """Policy v2.2 boundary for ISO-BMFF files (HEIF/AVIF and MP4/MOV/3GP), manuscript Sec. IV-G.

    Walk the top-level boxes; the logical end E is the start of the first box that is not part of
    the presentation, or the end of the last box. A box is part of the presentation if it is
      * structural (ftyp, meta, moov, moof, ...), or
      * media data ('mdat', 'idat') whose bytes not referenced by any iloc extent, track sample or
        fragment sample are all 0x00, or
      * one of at most two padding boxes ('free', 'skip', 'wide') that are zero-filled or hold a
        bounded producer tag (GPAC), or an 8-byte 'NHW_dddd' media box (Nokia HEIF writer), or
      * an XMP 'uuid' box (in-band metadata) [bmff_xmp_uuid], or
      * a Samsung 'sefd' box holding only bounded SEF records [heif_sefd, HEIF only].
    A last box whose declared size exceeds the file is a truncation: abstain [bmff_truncation_abstain]."""
    P = kind.upper()
    top = list(isobmff.boxes_with_start(data))
    if not top:
        return Parse(ParseState.U, None, f"{P}_NO_BOXES")
    last = top[-1][2]
    if last < len(data) and pol.bmff_truncation_abstain and isobmff.truncated_box_at(data, last, pol.bmff_truncation_known_types):
        return Parse(ParseState.U, None, f"{P}_TRUNCATED_BOX")
    types = {t for t, *_ in top}
    if not (types & required):
        return Parse(ParseState.U, None, f"{P}_NO_" + "_OR_".join(sorted(x.decode().upper() for x in required)))
    ref_errors: list = []
    refs = isobmff.referenced_ranges(data, top, ref_errors, file_meta=(kind == "heif"))
    pads, end, inconsistent, once = 0, 0, 0, set()
    for t, ps, be, st in top:
        if t in (b"ftyp", b"meta", b"moov"):
            if t in once:            # a second file-level ftyp/meta/moov is never read: not part of the file
                return Parse(ParseState.C, st, f"{P}_DUPLICATE_{t.decode().upper()}_BOX")
            once.add(t)
        if t in STRUCTURAL:
            pass
        elif t in (b"mdat", b"idat"):
            bad = isobmff.unreferenced_nonzero(data, ps, be, refs)
            nonzero = (be - ps) - data[ps:be].count(0)
            if bad and not NHW_TAG.match(data[ps:be]):
                if bad == nonzero and not ref_errors:
                    # nothing references this media box at all: it is not part of the presentation
                    return Parse(ParseState.C, st, f"{P}_UNREFERENCED_MEDIA_DATA", {"refs": len(refs)})
                if ref_errors:
                    # the references themselves could not be resolved: no evidence either way
                    return Parse(ParseState.U, None, f"{P}_REFERENCES_UNRESOLVED")
                if bad > SMALL_INCONSISTENCY:
                    return Parse(ParseState.C, st, f"{P}_UNREFERENCED_MEDIA_DATA", {"refs": len(refs)})
                inconsistent += bad
        elif t in (b"free", b"skip", b"wide"):
            pads += 1
            if pads > MAX_PADDING_BOXES or (data[ps:be].strip(b"\x00") and not GPAC_TAG.match(data[ps:be])):
                return Parse(ParseState.C, st, f"{P}_NONZERO_OR_EXCESS_PADDING_BOX")
        elif t == b"uuid" and pol.bmff_xmp_uuid and data[ps:ps + 16] == XMP_UUID \
                and data[ps + 16:ps + 64].lstrip().startswith((b"<?xpacket", b"<x:xmpmeta")):
            pass
        elif t == b"sefd" and kind == "heif" and pol.heif_sefd and sef.bounded_records(data[ps:be]):
            pass
        else:
            return Parse(ParseState.C, st, f"{P}_UNEXPECTED_TOP_LEVEL_BOX")
        end = be
    if inconsistent and end == len(data):
        # a few unreferenced bytes inside media data: the sample tables and the payload disagree
        # slightly; this is not evidence of an append, and it is not admissible either -> abstain
        return Parse(ParseState.U, None, f"{P}_SMALL_REFERENCE_INCONSISTENCY")
    return Parse(ParseState.C, end, f"{P}_BOXES_RESOLVED", {"refs": len(refs)})


def parse(data: bytes, pol: Policy = V2) -> Parse:
    if not identify(data):
        return Parse(ParseState.U, None, "HEIF_BAD_FTYP")
    if pol.bmff_ref_coverage:
        return parse_bmff_v22(data, pol, "heif", {b"meta"})
    seen_meta = False
    pads = mdats = 0
    end = 0
    for t, ps, be, start in isobmff.boxes_with_start(data):
        if t not in TOP_LEVEL:
            return Parse(ParseState.C, start, "HEIF_UNEXPECTED_TOP_LEVEL_BOX", {"meta": seen_meta})
        if t in (b"free", b"skip"):
            pads += 1
            if pads > MAX_PADDING_BOXES or data[ps:be].strip(b"\x00"):
                return Parse(ParseState.C, start, "HEIF_NONZERO_OR_EXCESS_PADDING_BOX", {"meta": seen_meta})
        if t == b"mdat":
            mdats += 1
            if mdats > 1:
                return Parse(ParseState.C, start, "HEIF_EXTRA_MDAT", {"meta": seen_meta})
        seen_meta |= t == b"meta"
        end = be
    if not seen_meta:
        return Parse(ParseState.U, None, "HEIF_NO_META")
    return Parse(ParseState.C, end, "HEIF_BOXES_RESOLVED", {"meta": True})


def validate(tail: bytes, context: dict, pol: Policy = V2) -> tuple[Verdict, str]:
    if pol.bmff_ref_coverage:
        return validate_v22(tail, "HEIF")
    return Verdict.S, "HEIF_POST_BOX_RESIDUAL"


def validate_v22(tail: bytes, prefix: str) -> tuple[Verdict, str]:
    """v2.2: a residual after the last box is admissible only if it is shorter than a box header
    and all zero (capacity log2 8 = 3 bits)."""
    if len(tail) < 8 and not tail.strip(b"\x00"):
        return Verdict.L, f"{prefix}_SHORT_ZERO_TAIL"
    return Verdict.S, f"{prefix}_POST_BOX_RESIDUAL"
