"""Explicit limits (v2.3): counts read from a file never drive work beyond the file's own size.

Before v2.3 a sample table could declare up to 2^32 entries and the parser would allocate or loop
accordingly (memory or time exhaustion). Each case below must finish quickly with status OK."""
import struct, time

from hcds.adjudicate import adjudicate_bytes
from hcds.policy import get

POL = get("v221")


def _box(t, p):
    return struct.pack(">I", 8 + len(p)) + t + p


def _mp4(stsz=None, stsc=None, stco=None, trun=None):
    hdlr = _box(b"hdlr", b"\x00" * 8 + b"vide" + b"\x00" * 13)
    stbl = _box(b"stbl", (stsz or _box(b"stsz", b"\x00" * 4 + struct.pack(">II", 0, 1) + struct.pack(">I", 4)))
                + (stsc or _box(b"stsc", b"\x00" * 4 + struct.pack(">IIII", 1, 1, 1, 1)))
                + (stco or _box(b"stco", b"\x00" * 4 + struct.pack(">II", 1, 0))))
    trak = _box(b"trak", _box(b"mdia", hdlr + _box(b"minf", stbl)))
    out = _box(b"ftyp", b"isom\x00\x00\x02\x00isommp41") + _box(b"moov", trak)
    if trun is not None:
        tfhd = _box(b"tfhd", b"\x00\x00\x00\x00" + struct.pack(">I", 1))
        out += _box(b"moof", _box(b"traf", tfhd + trun))
    return out + _box(b"mdat", b"\x01\x02\x03\x04")


def _fast(data, limit_s=1.0, tries=3):
    """Best of `tries` wall-clock timings, so that a busy machine does not fail the test; the defects
    this guards against took 20-35 s per input, far above any limit used here."""
    best = float("inf")
    for _ in range(tries):
        t0 = time.perf_counter()
        r = adjudicate_bytes(data, pol=POL)
        best = min(best, time.perf_counter() - t0)
        if best < limit_s:
            break
    assert best < limit_s, f"parser time not bounded by input size ({best:.3f} s)"
    assert r.status == "OK", r.reason
    return r


def test_constant_sample_size_with_huge_count():
    _fast(_mp4(stsz=_box(b"stsz", b"\x00" * 4 + struct.pack(">II", 1, 0xFFFFFFFF))))


def test_sample_size_table_longer_than_box():
    _fast(_mp4(stsz=_box(b"stsz", b"\x00" * 4 + struct.pack(">II", 0, 0xFFFFFFF0))))


def test_chunk_table_longer_than_box():
    _fast(_mp4(stco=_box(b"stco", b"\x00" * 4 + struct.pack(">I", 0xFFFFFFFF))))


def test_sample_to_chunk_runs_beyond_chunk_count():
    _fast(_mp4(stsc=_box(b"stsc", b"\x00" * 4 + struct.pack(">IIII", 1, 1, 0xFFFFFFFF, 1))))
    _fast(_mp4(stsc=_box(b"stsc", b"\x00" * 4 + struct.pack(">I", 0xFFFFFFFF))))


def test_fragment_run_with_huge_count_and_no_per_sample_fields():
    _fast(_mp4(trun=_box(b"trun", b"\x00\x00\x00\x00" + struct.pack(">I", 0xFFFFFFFF))))


def test_fragment_run_longer_than_box():
    _fast(_mp4(trun=_box(b"trun", b"\x00\x00\x02\x00" + struct.pack(">I", 0x7FFFFFFF))))


def test_iloc_item_count_without_extents():
    hdlr = _box(b"hdlr", b"\x00" * 8 + b"pict" + b"\x00" * 13)
    iloc = _box(b"iloc", b"\x00\x00\x00\x00" + bytes([0x44, 0x00]) + struct.pack(">H", 0xFFFF))
    meta = _box(b"meta", b"\x00" * 4 + hdlr + iloc)
    data = _box(b"ftyp", b"heic\x00\x00\x00\x00mif1heic") + meta + _box(b"mdat", b"\x00" * 16)
    _fast(data)


def test_tiff_ifd_cycle_and_ifd_limit():
    # IFD0 at 8 points to itself as next IFD: a cycle must be detected, not followed forever
    ifd = struct.pack("<H", 1) + struct.pack("<HHII", 256, 4, 1, 1) + struct.pack("<I", 8)
    _fast(b"II*\x00" + struct.pack("<I", 8) + ifd)


def test_fuzz_regressions_are_fast():
    """Inputs found by experiments/39_fuzz.py that took 20-35 s each before v2.3 (millions of
    zero-length fragment samples, each media box re-scanning every reference)."""
    from pathlib import Path
    for f in sorted((Path(__file__).parent / "fuzz_regressions").glob("*.bin")):
        _fast(f.read_bytes(), limit_s=0.5)
