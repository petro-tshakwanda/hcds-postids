"""Synthetic but format-conformant fixtures shared by the tests and the adaptive-attack generators."""
from __future__ import annotations

import io
import struct
import zlib

from PIL import Image


def image(fmt: str, w: int = 32, h: int = 24, seed: int = 0) -> bytes:
    im = Image.new("RGB", (w, h), (120, 30, 200))
    for x in range(w):
        im.putpixel((x, (x + seed) % h), ((x * 7 + seed) % 256, 10, 250 - x % 250))
    b = io.BytesIO()
    if fmt == "GIF":
        im.convert("P").save(b, "GIF")
    elif fmt == "JPEG":
        im.save(b, "JPEG", quality=90)
    elif fmt == "PNG":
        im.save(b, "PNG")
    elif fmt == "WEBP":
        im.save(b, "WEBP", quality=80)
    else:
        raise ValueError(fmt)
    return b.getvalue()


def box(t: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", 8 + len(payload)) + t + payload


def full(t: bytes, version_flags: int, payload: bytes) -> bytes:
    return box(t, struct.pack(">I", version_flags) + payload)


def mp4(samples: list[bytes] | None = None, with_video_track: bool = True) -> bytes:
    """Minimal ISO-BMFF movie: ftyp, moov/trak (hdlr 'vide', stsz/stsc/stco) and mdat.
    Sample tables point exactly at the mdat payload, so deep validation succeeds."""
    samples = samples if samples is not None else [bytes([i]) * 40 for i in range(1, 4)]
    ftyp = box(b"ftyp", b"mp42" + b"\x00\x00\x00\x00" + b"mp42isom")
    hdlr = full(b"hdlr", 0, b"\x00" * 4 + (b"vide" if with_video_track else b"soun") + b"\x00" * 12 + b"v\x00")

    def build(chunk_off):
        stsz = full(b"stsz", 0, struct.pack(">II", 0, len(samples)) + b"".join(struct.pack(">I", len(s)) for s in samples))
        stsc = full(b"stsc", 0, struct.pack(">I", 1) + struct.pack(">III", 1, len(samples), 1))
        stco = full(b"stco", 0, struct.pack(">II", 1, chunk_off))
        stbl = box(b"stbl", stsz + stsc + stco)
        minf = box(b"minf", stbl)
        mdia = box(b"mdia", hdlr + minf)
        return box(b"moov", box(b"trak", mdia))

    moov = build(0)
    chunk_off = len(ftyp) + len(moov) + 8
    moov = build(chunk_off)
    mdat = box(b"mdat", b"".join(samples))
    return ftyp + moov + mdat


def samsung_trailer(video: bytes) -> bytes:
    name = b"MotionPhoto_Data"
    block = struct.pack("<HHI", 0, 0x0A30, len(name)) + name + video
    directory = b"SEFH" + struct.pack("<II", 106, 1) + struct.pack("<HHII", 0, 0x0A30, len(block), len(block))
    return block + directory + struct.pack("<I", len(directory)) + b"SEFT"


def google_motion_jpeg(video: bytes, jpg: bytes | None = None) -> bytes:
    jpg = jpg or image("JPEG")
    xmp = (b'<x:xmpmeta><rdf:Description GCamera:MotionPhoto="1" '
           b'GCamera:MicroVideoOffset="%d"/></x:xmpmeta>' % len(video))
    seg = b"http://ns.adobe.com/xap/1.0/\x00" + xmp
    app1 = b"\xff\xe1" + struct.pack(">H", len(seg) + 2) + seg
    return jpg[:2] + app1 + jpg[2:] + video


def heif_like(extra_boxes: bytes = b"") -> bytes:
    """Structurally valid HEIF top level (ftyp heic, meta, mdat); image payload is dummy."""
    ftyp = box(b"ftyp", b"heic" + b"\x00\x00\x00\x00" + b"mif1heic")
    meta = full(b"meta", 0, full(b"hdlr", 0, b"\x00" * 4 + b"pict" + b"\x00" * 13))
    return ftyp + meta + extra_boxes + box(b"mdat", b"\x11" * 64)


def pdf(objects: int = 3, incremental: bool = False) -> bytes:
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offs = []
    for i in range(1, objects + 1):
        offs.append(len(out))
        out += b"%d 0 obj\n<< /Type /Test /N %d >>\nendobj\n" % (i, i)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (objects + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offs)
    out += b"trailer\n<< /Size %d >>\nstartxref\n%d\n%%%%EOF\n" % (objects + 1, xref)
    if incremental:
        o = len(out)
        out += b"%d 0 obj\n<< /Type /Update >>\nendobj\n" % (objects + 1)
        x2 = len(out)
        out += b"xref\n%d 1\n%010d 00000 n \ntrailer\n<< /Size %d /Prev %d >>\nstartxref\n%d\n%%%%EOF\n" % (
            objects + 1, o, objects + 2, xref, x2)
    return bytes(out)


def png_with_private_chunk(payload: bytes) -> bytes:
    """In-band embedding (out of HCD-S scope): a private ancillary chunk before IEND."""
    p = image("PNG")
    i = p.rfind(b"IEND") - 4
    chunk = struct.pack(">I", len(payload)) + b"prVt" + payload
    chunk += struct.pack(">I", zlib.crc32(b"prVt" + payload) & 0xFFFFFFFF)
    return p[:i] + chunk + p[i:]


# ------------------------------------------------------------------ policy v2.2 fixtures
def heif_iloc(n_items: int = 2, item_len: int = 40, extra_mdat: bytes = b"") -> bytes:
    """HEIF whose meta/iloc (version 0, 4-byte offsets/lengths) references every byte of mdat."""
    ftyp = box(b"ftyp", b"heic" + b"\x00\x00\x00\x00" + b"mif1heic")
    hdlr = full(b"hdlr", 0, b"\x00" * 4 + b"pict" + b"\x00" * 13)

    def meta(mdat_payload_start):
        ent = b"".join(struct.pack(">HHHII", i + 1, 0, 1, mdat_payload_start + i * item_len, item_len)
                       for i in range(n_items))
        iloc = full(b"iloc", 0, bytes([0x44, 0x00]) + struct.pack(">H", n_items) + ent)
        return full(b"meta", 0, hdlr + iloc)

    m = meta(0)
    start = len(ftyp) + len(m) + 8
    m = meta(start)
    data = b"".join(bytes([0x20 + i]) * item_len for i in range(n_items))
    return ftyp + m + box(b"mdat", data) + extra_mdat


def sef(records: list[tuple[int, bytes, bytes]], version: int = 106) -> bytes:
    blocks, entries, pos = b"", [], 0
    for t, name, value in records:
        blk = struct.pack("<HHI", 0, t, len(name)) + name + value
        entries.append((t, pos, len(blk)))
        blocks += blk
        pos += len(blk)
    d0 = len(blocks)
    directory = b"SEFH" + struct.pack("<II", version, len(entries)) + b"".join(
        struct.pack("<HHII", 0, t, d0 - p, n) for t, p, n in entries)
    return blocks + directory + struct.pack("<I", len(directory)) + b"SEFT"


def tiff(width: int = 8, height: int = 8, le: bool = True, extra_tags=()) -> bytes:
    """Uncompressed 8-bit grey TIFF: header, pixel strip, one IFD (+ optional (tag, type, count, value))."""
    E = "<" if le else ">"
    pix = bytes(range(width * height))[: width * height]
    strip_off = 8
    ifd_off = strip_off + len(pix) + (len(pix) % 2)
    tags = sorted([(256, 3, 1, width), (257, 3, 1, height), (258, 3, 1, 8), (259, 3, 1, 1), (262, 3, 1, 1),
                   (273, 4, 1, strip_off), (277, 3, 1, 1), (278, 3, 1, height), (279, 4, 1, len(pix)),
                   *extra_tags])
    ent = b""
    for tag, typ, cnt, val in tags:
        v = struct.pack(E + "HH", val, 0) if typ == 3 else struct.pack(E + "I", val)
        ent += struct.pack(E + "HHI", tag, typ, cnt) + v
    hdr = (b"II" if le else b"MM") + struct.pack(E + "HI", 42, ifd_off)
    body = pix + b"\x00" * (len(pix) % 2)
    return hdr + body + struct.pack(E + "H", len(tags)) + ent + struct.pack(E + "I", 0)
