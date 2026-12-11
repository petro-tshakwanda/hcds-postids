"""Unit tests for policy v2.2: ISO-BMFF reference coverage, bounded SEF records, TIFF and MP4."""
import os

import fixtures as fx
from hcds.adjudicate import adjudicate_bytes
from hcds.policy import V2, get

V22 = get("v22")


def rnd(n):
    return os.urandom(n)


def test_heif_reference_coverage():
    h = fx.heif_iloc()
    assert adjudicate_bytes(h, pol=V22).decision == "CLEAN"
    # a second mdat whose bytes no item references is the boundary
    r = adjudicate_bytes(h + fx.box(b"mdat", rnd(200)), pol=V22)
    assert r.decision == "SUSPICIOUS" and r.reason == "HEIF_UNREFERENCED_MEDIA_DATA"
    # zero-filled unreferenced media data carries nothing: admitted
    assert adjudicate_bytes(h + fx.box(b"mdat", b"\x00" * 64), pol=V22).decision == "CLEAN"
    # raw append after the last box
    assert adjudicate_bytes(h + rnd(100), pol=V22).decision == "SUSPICIOUS"
    assert adjudicate_bytes(h + b"\x00" * 5, pol=V22).decision == "LEGITIMATE"   # < box header, zero


def test_heif_truncated_box_abstains():
    h = fx.heif_iloc()
    hdr = (10_000).to_bytes(4, "big") + b"mdat"
    r = adjudicate_bytes(h + hdr + rnd(50), pol=V22)
    assert r.decision == "INDETERMINATE" and r.reason == "HEIF_TRUNCATED_BOX"


def test_sefd_bounded():
    ok = fx.sef([(0x0A01, b"Image_UTC_Data", b"1593487679058"), (0x0AA1, b"MCC_Data", b"466")])
    h = fx.heif_iloc()
    assert adjudicate_bytes(h + fx.box(b"sefd", ok), pol=V22).decision == "CLEAN"
    assert adjudicate_bytes(h + fx.box(b"sefd", ok), pol=V2).decision == "SUSPICIOUS"
    bad_value = fx.sef([(0x0A01, b"Image_UTC_Data", b"hidden payload!!")])
    assert adjudicate_bytes(h + fx.box(b"sefd", bad_value), pol=V22).decision == "SUSPICIOUS"
    unknown = fx.sef([(0x0A30, b"Any_Data", rnd(64))])
    assert adjudicate_bytes(h + fx.box(b"sefd", unknown), pol=V22).decision == "SUSPICIOUS"


def test_gpac_and_nhw_tags():
    h = fx.heif_iloc()
    tag = b"IsoMedia File Produced with GPAC 2.3-DEV-rev696-gf8a41b2ae-master\x00"
    assert adjudicate_bytes(h + fx.box(b"free", tag), pol=V22).decision == "CLEAN"
    assert adjudicate_bytes(h + fx.box(b"free", tag + b"x" * 40), pol=V22).decision == "SUSPICIOUS"
    assert adjudicate_bytes(h + fx.box(b"mdat", b"NHW_0001"), pol=V22).decision == "CLEAN"


def test_mp4():
    m = fx.mp4()
    r = adjudicate_bytes(m, pol=V22)
    assert r.fmt == "MP4" and r.decision == "CLEAN"
    assert adjudicate_bytes(m, pol=V2).decision == "INDETERMINATE"          # format not covered by v2
    assert adjudicate_bytes(m + rnd(512), pol=V22).decision == "SUSPICIOUS"
    assert adjudicate_bytes(m + fx.box(b"free", rnd(64)), pol=V22).decision == "SUSPICIOUS"
    assert adjudicate_bytes(m + fx.box(b"mdat", rnd(200)), pol=V22).reason == "MP4_UNREFERENCED_MEDIA_DATA"
    # a media box that nothing references is not part of the file, however small
    assert adjudicate_bytes(m + fx.box(b"mdat", b"\x01" * 32), pol=V22).decision == "SUSPICIOUS"
    # <= 64 unreferenced non-zero bytes inside a referenced media box: tables and payload disagree
    # slightly -> abstain, never admit
    i = m.rfind(b"mdat") - 4
    grown = m[:i] + (int.from_bytes(m[i:i + 4], "big") + 10).to_bytes(4, "big") + m[i + 4:] + b"\x01" * 10
    assert adjudicate_bytes(grown, pol=V22).decision == "INDETERMINATE"
    assert adjudicate_bytes(m + fx.box(b"free", b"\x00" * 64), pol=V22).decision == "CLEAN"


def test_tiff():
    for le in (True, False):
        t = fx.tiff(le=le)
        r = adjudicate_bytes(t, pol=V22)
        assert r.fmt == "TIFF" and r.decision == "CLEAN", r
        assert adjudicate_bytes(t + rnd(300), pol=V22).decision == "SUSPICIOUS"
        assert adjudicate_bytes(t + b"\x00" * 300, pol=V22).decision == "LEGITIMATE"
    # a private LONG tag that points into the residual: declared but unmodelled -> abstain
    t = fx.tiff()
    t2 = fx.tiff(extra_tags=[(65000, 4, 1, len(t) + 14)])
    r = adjudicate_bytes(t2 + rnd(300), pol=V22)
    assert r.decision == "INDETERMINATE" and r.reason == "TIFF_UNMODELLED_REFERENCE_INTO_RESIDUAL"
    # truncated strip
    assert adjudicate_bytes(fx.tiff()[:40], pol=V22).decision == "INDETERMINATE"


def test_v22_keeps_v21c_on_other_formats():
    for fmt in ("JPEG", "PNG", "GIF"):
        img = fx.image(fmt)
        assert adjudicate_bytes(img + rnd(100), pol=V22).decision == "SUSPICIOUS"
        assert adjudicate_bytes(img, pol=V22).decision == "CLEAN"
