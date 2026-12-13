#!/usr/bin/env python3
"""Wrap every observation in a synthetic HTTP/1.1 download and write PCAPs.

Each object gets its own TCP connection with a unique 5-tuple
(client 10.<a>.<b>.<c>:<port> -> server 192.0.2.10:80), so that IDS alerts can
be mapped back to the object deterministically (object_map.csv). Content-Type
is set from the format; the request URI is a neutral name (/obj/<index>.<ext>) that reveals
neither the source file nor whether the object is a carrier or a derivative; segments are MSS-sized (1460 B); the 3-way handshake,
ACKs and FIN teardown are included so that stream reassembly and file
extraction in Snort/Suricata/Zeek operate normally.
PCAPs are sharded (default 2,000 flows per file) and are transient: they can
be deleted after the engines have run.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import array
import socket
import struct
from pathlib import Path

from common import EXT, ROOT, read_csv, write_csv

CT = {"JPEG": "image/jpeg", "PNG": "image/png", "GIF": "image/gif", "WEBP": "image/webp",
      "HEIF": "image/heic", "PDF": "application/pdf", "TIFF": "image/tiff", "MP4": "video/mp4"}
SERVER = "192.0.2.10"
MSS = 1460
ETH = bytes.fromhex("020000000002" "020000000001" "0800")
FLAGS = {"S": 0x02, "SA": 0x12, "A": 0x10, "PA": 0x18, "FA": 0x11}


def _csum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(array.array("H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def packet(src, dst, sport, dport, seq, ack, flags, payload=b""):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4,
                      FLAGS[flags], 65535, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp) + len(payload))
    c = _csum(pseudo + tcp + payload)
    tcp = tcp[:16] + struct.pack("H", c) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 0, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("H", _csum(ip)) + ip[12:]
    return ETH + ip + tcp + payload


class PcapWriter:
    def __init__(self, path):
        self.fh = open(path, "wb")
        self.fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))

    def write(self, pkts):
        for t, frame in pkts:
            sec = int(t)
            self.fh.write(struct.pack("<IIII", sec, int((t - sec) * 1e6), len(frame), len(frame)) + frame)

    def close(self):
        self.fh.close()


def flow(idx, body, fmt, name, t0):
    cip = f"10.{(idx >> 16) & 255}.{(idx >> 8) & 255}.{(idx & 255) or 1}"
    cport = 20000 + (idx % 40000)
    C, S = socket.inet_aton(cip), socket.inet_aton(SERVER)
    c_isn, s_isn = 1000, 5000
    pk, t = [], t0

    def add(frame):
        nonlocal t
        pk.append((t, frame))
        t += 0.0001
    add(packet(C, S, cport, 80, c_isn, 0, "S"))
    add(packet(S, C, 80, cport, s_isn, c_isn + 1, "SA"))
    add(packet(C, S, cport, 80, c_isn + 1, s_isn + 1, "A"))
    req = f"GET /{name} HTTP/1.1\r\nHost: files.example\r\nUser-Agent: hcds-eval\r\nAccept: */*\r\n\r\n".encode()
    add(packet(C, S, cport, 80, c_isn + 1, s_isn + 1, "PA", req))
    cseq = c_isn + 1 + len(req)
    hdr = (f"HTTP/1.1 200 OK\r\nContent-Type: {CT[fmt]}\r\nContent-Length: {len(body)}\r\n"
           f"Connection: close\r\n\r\n").encode()
    data, sseq = hdr + body, s_isn + 1
    add(packet(S, C, 80, cport, sseq, cseq, "A"))
    for off in range(0, len(data), MSS):
        seg = data[off:off + MSS]
        add(packet(S, C, 80, cport, sseq, cseq, "PA", seg))
        sseq += len(seg)
        add(packet(C, S, cport, 80, cseq, sseq, "A"))
    add(packet(S, C, 80, cport, sseq, cseq, "FA"))
    add(packet(C, S, cport, 80, cseq, sseq + 1, "FA"))
    add(packet(S, C, 80, cport, sseq + 1, cseq + 1, "A"))
    return pk, cip, cport, t + 0.01


ap = argparse.ArgumentParser()
ap.add_argument("--cohort", required=True)
ap.add_argument("--shard", type=int, default=2000)
a = ap.parse_args()

obs = read_csv(ROOT / a.cohort / "observations.csv")
pdir = ROOT / a.cohort / "pcap"
pdir.mkdir(parents=True, exist_ok=True)
rows, w, t = [], None, 1_700_000_000.0
for i, o in enumerate(obs):
    if i % a.shard == 0:
        if w:
            w.close()
        shard = pdir / f"shard_{i // a.shard:04d}.pcap"
        w = PcapWriter(str(shard))
    body = Path(o["path"]).read_bytes()
    pk, cip, cport, t = flow(i + 1, body, o["format"], f"obj/{i + 1:06d}{EXT[o['format']]}", t)
    w.write(pk)
    rows.append({"obs_id": o["obs_id"], "pcap": shard.name, "client_ip": cip,
                 "client_port": cport, "server_ip": SERVER, "server_port": 80})
if w:
    w.close()
write_csv(ROOT / a.cohort / "object_map.csv", rows)
print(f"{len(rows)} flows in {len(list(pdir.glob('*.pcap')))} PCAP shards -> {pdir}")
