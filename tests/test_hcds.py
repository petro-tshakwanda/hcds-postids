"""Unit tests for HCD-S policies v1 (frozen) and v2 (run: pytest -q)."""
import pytest

import fixtures as fx
from hcds.adjudicate import adjudicate, adjudicate_bytes
from hcds.policy import V1, V2, get

SIZES = [32, 512, 8192, 131072]
BOTH = [V1, V2]


def payload(n):
    return bytes((i * 37 + 11) % 256 for i in range(n))


# ----------------------------------------------------------------------------- shared (v1 and v2)
@pytest.mark.parametrize("pol", BOTH, ids=["v1", "v2"])
@pytest.mark.parametrize("fmt", ["JPEG", "PNG", "GIF"])
def test_clean(pol, fmt):
    r = adjudicate_bytes(fx.image(fmt), pol=pol)
    assert r.decision == "CLEAN" and r.h_s == 0 and r.residual == 0


@pytest.mark.parametrize("pol", BOTH, ids=["v1", "v2"])
@pytest.mark.parametrize("fmt", ["JPEG", "PNG", "GIF"])
@pytest.mark.parametrize("size", SIZES)
def test_append_is_suspicious(pol, fmt, size):
    r = adjudicate_bytes(fx.image(fmt) + payload(size), pol=pol)
    assert r.decision == "SUSPICIOUS" and r.h_s == 1 and r.residual == size


@pytest.mark.parametrize("pol", BOTH, ids=["v1", "v2"])
@pytest.mark.parametrize("pad", [b"\x00" * 300, b" " * 50, b"\r\n" * 8, b"\n", b"\t \r\n"])
def test_gif_admissible_padding(pol, pad):
    assert adjudicate_bytes(fx.image("GIF") + pad, pol=pol).decision == "LEGITIMATE"


@pytest.mark.parametrize("pol", BOTH, ids=["v1", "v2"])
def test_gif_missing_trailer_is_admissible(pol):
    g = fx.image("GIF")
    assert g.endswith(b";") and adjudicate_bytes(g[:-1], pol=pol).decision == "LEGITIMATE"


def test_isolated_sef_markers_are_suspicious():
    for pol in BOTH:
        r = adjudicate_bytes(fx.image("JPEG") + b"junk MotionPhoto_Data SEFH more junk", pol=pol)
        assert r.decision == "SUSPICIOUS"


@pytest.mark.parametrize("pol", BOTH, ids=["v1", "v2"])
def test_motion_photos_with_real_video_track(pol):
    assert adjudicate_bytes(fx.image("JPEG") + fx.samsung_trailer(fx.mp4()), pol=pol).reason == "JPEG_MOTION_PHOTO_SAMSUNG"
    assert adjudicate_bytes(fx.google_motion_jpeg(fx.mp4()), pol=pol).reason == "JPEG_MOTION_PHOTO_GOOGLE"


def test_motion_photo_inconsistent_length_abstains():
    for pol in BOTH:
        assert adjudicate_bytes(fx.google_motion_jpeg(fx.mp4()) + b"extra", pol=pol).decision == "INDETERMINATE"


def test_png_crc_failure_abstains_not_suspicious():
    p = bytearray(fx.image("PNG"))
    p[20] ^= 0x01
    for pol in BOTH:
        assert adjudicate_bytes(bytes(p) + b"payload", pol=pol).decision == "INDETERMINATE"
    # ablation: without CRC checking the boundary is still resolved and the append is flagged
    assert adjudicate_bytes(bytes(p) + b"payload", pol=get("v2-no:png_crc_check")).decision == "SUSPICIOUS"


def test_unknown_format_and_technical_error(tmp_path):
    assert adjudicate_bytes(b"\x00\x01garbage").decision == "INDETERMINATE"
    r = adjudicate(tmp_path / "missing.png")
    assert r.status == "ERROR" and r.decision is None and r.h_s is None


# ----------------------------------------------------------------------------- v2 differences
def test_forged_motion_photo_without_video_samples():
    """Adaptive attack A3: wrap the payload in an mdat with no sample table covering it."""
    forged = fx.mp4(samples=[], with_video_track=True)[:-8] + fx.box(b"mdat", payload(4096))
    j = fx.image("JPEG") + fx.samsung_trailer(forged)
    assert adjudicate_bytes(j, pol=V1).decision == "LEGITIMATE"        # v1 admits the forged container
    assert adjudicate_bytes(j, pol=V2).decision == "INDETERMINATE"     # v2 refuses to admit it


def test_audio_only_container_not_admitted_by_v2():
    j = fx.image("JPEG") + fx.samsung_trailer(fx.mp4(with_video_track=False))
    assert adjudicate_bytes(j, pol=V2).decision == "INDETERMINATE"


@pytest.mark.parametrize("tail", [b"\r", b"\x00" * 16, b"\xff" * 3, b"\r\n" * 4, b" " * 7])
def test_jpeg_micro_trailer(tail):
    j = fx.image("JPEG") + tail
    assert adjudicate_bytes(j, pol=V1).decision == "SUSPICIOUS"
    r = adjudicate_bytes(j, pol=V2)
    assert r.decision == "LEGITIMATE" and r.reason == "JPEG_MICRO_TRAILER"


@pytest.mark.parametrize("tail", [b"\x00" * 17, b"\r\x00", b"AB", b"\n\r"])
def test_jpeg_micro_trailer_rejects_outside_grammar(tail):
    assert adjudicate_bytes(fx.image("JPEG") + tail, pol=V2).decision == "SUSPICIOUS"


def test_gif_truncation_lzw_consistent_resolves():
    g = fx.image("GIF", w=120, h=90)
    cut = g[: int(len(g) * 0.6)]
    assert adjudicate_bytes(cut, pol=V1).decision == "INDETERMINATE"
    r = adjudicate_bytes(cut, pol=V2)
    assert r.decision == "LEGITIMATE" and r.reason == "GIF_TRUNCATED_LZW_CONSISTENT"


def test_gif_truncation_plus_append_still_abstains():
    g = fx.image("GIF", w=120, h=90)
    cut = g[: int(len(g) * 0.6)] + payload(512)
    r = adjudicate_bytes(cut, pol=V2)
    assert r.decision == "INDETERMINATE" and "LZW" in r.reason


def test_force_ablation():
    g = fx.image("GIF", w=120, h=90)[:-30] + payload(64)
    assert adjudicate_bytes(g, pol=get("v2-force:SUSPICIOUS")).decision == "SUSPICIOUS"


# ----------------------------------------------------------------------------- new formats (v2)
def test_webp():
    w = fx.image("WEBP")
    assert adjudicate_bytes(w, pol=V2).decision == "CLEAN"
    assert adjudicate_bytes(w + payload(100), pol=V2).decision == "SUSPICIOUS"
    assert adjudicate_bytes(w, pol=V1).decision == "INDETERMINATE"      # v1: format not supported


def test_heif():
    h = fx.heif_like()
    assert adjudicate_bytes(h, pol=V2).decision == "CLEAN"
    assert adjudicate_bytes(h + payload(100), pol=V2).decision == "SUSPICIOUS"
    assert adjudicate_bytes(h + fx.box(b"free", b"\x00" * 32), pol=V2).decision == "CLEAN"
    r = adjudicate_bytes(h + fx.box(b"free", payload(64)), pol=V2)
    assert r.decision == "SUSPICIOUS" and r.reason == "HEIF_NONZERO_OR_EXCESS_PADDING_BOX"
    assert adjudicate_bytes(h + fx.box(b"mdat", payload(64)), pol=V2).reason == "HEIF_EXTRA_MDAT"


def test_pdf():
    p = fx.pdf()
    assert adjudicate_bytes(p, pol=V2).decision == "CLEAN"
    assert adjudicate_bytes(fx.pdf(incremental=True), pol=V2).decision == "CLEAN"
    assert adjudicate_bytes(p + b"\n\n\n", pol=V2).decision == "LEGITIMATE"
    assert adjudicate_bytes(p + payload(200), pol=V2).decision == "SUSPICIOUS"
    # a '%%EOF' inside appended data does not move the boundary
    fake = p + b"junk junk\nstartxref\n999999\n%%EOF\n"
    assert adjudicate_bytes(fake, pol=V2).decision == "SUSPICIOUS"
    # adaptive: forged marker pointing at the genuine (older) xref must not move the boundary
    real_xref = p.index(b"xref")
    forged = p + b"payload payload\nstartxref\n%d\n%%%%EOF\n" % real_xref
    assert adjudicate_bytes(forged, pol=V2).decision == "SUSPICIOUS"


def test_inband_png_chunk_is_out_of_scope():
    """In-band embedding is outside the threat model: no post-terminal residual exists."""
    assert adjudicate_bytes(fx.png_with_private_chunk(payload(4096)), pol=V2).decision == "CLEAN"


def test_jpeg_scan_resync():
    j = bytearray(fx.image("JPEG", w=64, h=48))
    sos = j.find(b"\xff\xda")
    k = sos + 2 + int.from_bytes(j[sos + 2:sos + 4], "big") + 10   # inside entropy-coded data
    j[k:k + 2] = b"\xff\x9f"                                          # invalid marker: corruption
    j = bytes(j)
    assert adjudicate_bytes(j, pol=V1).decision == "INDETERMINATE"
    assert adjudicate_bytes(j, pol=V2).decision == "CLEAN"
    r = adjudicate_bytes(j + b"appended payload", pol=V2)
    assert r.decision == "INDETERMINATE" and r.reason == "JPEG_TRAILER_AFTER_CORRUPT_SCAN"
    pdfs = fx.pdf()
    assert adjudicate_bytes(pdfs, pol=V2).decision == "CLEAN"
