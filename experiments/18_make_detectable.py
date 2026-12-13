#!/usr/bin/env python3
"""PDET: appended payloads that signature engines CAN recognise (v2.3; review: "inject known
malicious appends and define recovery against each engine's own baseline").

Carriers: a balanced subset of the PAIRED carriers (default 400 per format). Each carrier gets
two derivatives, appended after its logical end:
  EICAR   the 68-byte EICAR anti-virus test string (harmless by design; every AV engine and many
          IDS rule sets detect it);
  PE      a minimal Windows PE header stub (DOS header, "This program cannot be run in DOS mode",
          PE signature, empty sections; no code), the pattern of executable-download rules.
Replicas (R_*): the trailer layouts of documented campaigns (Base64 between BaseStart-/-BaseEnd
after IEND or EOI, Base64 with '@' for 'A', reversed Base64, ZIP after IEND, PHP after EOI,
JavaScript after IEND, a second JPEG with APP1/APP13 segments after EOI), with inert content.
Positive controls (not in the metrics): the EICAR file and the PE stub served ALONE under the
carrier's Content-Type, to prove that the loaded rules fire on these payloads at all.

Recovery is then reported per engine against its own baseline:
  R_FN(e) = |{attacks missed by e, flagged by HCD-S}| / |{attacks missed by e}|
with the engine's own TPR on the appended objects reported beside it.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse, struct
from pathlib import Path

from common import EXT, FORMATS, ROOT, read_csv, rng_for, sha256_file, write_csv

EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def pe_stub() -> bytes:
    dos = bytearray(64); dos[0:2] = b"MZ"; struct.pack_into("<I", dos, 0x3C, 128)
    msg = b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21This program cannot be run in DOS mode.\r\r\n$"
    body = bytes(dos) + msg.ljust(64, b"\x00")
    coff = struct.pack("<4sHHIIIHH", b"PE\x00\x00", 0x14C, 0, 0, 0, 0, 0xE0, 0x0102)
    opt = struct.pack("<HBB", 0x10B, 14, 0).ljust(0xE0, b"\x00")
    return (body + coff + opt).ljust(1024, b"\x00")


PAYLOADS = {"EICAR": EICAR, "PE": pe_stub()}


def _zip_with_note() -> bytes:
    import io, zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("readme.txt", "inert test archive (hcds-postids PDET replica)\n" * 20)
    return b.getvalue()


def _second_jpeg() -> bytes:
    app1 = b"\xff\xe1" + (2 + 600).to_bytes(2, "big") + b"http://ns.adobe.com/xap/1.0/\x00" + b"<x:xmpmeta/>".ljust(571, b" ")
    app13 = b"\xff\xed" + (2 + 900).to_bytes(2, "big") + b"Photoshop 3.0\x00" + b"8BIM\x04\x04" + bytes(880)
    return b"\xff\xd8" + app1 + app13 + bytes(range(256)) * 4


_B64 = __import__("base64").b64encode(pe_stub())
# Trailer layouts documented in threat reports (payloads are inert: the PE stub has no code).
REPLICAS = {
    "R_BASESTART_B64": ({"PNG", "JPEG"}, b"BaseStart-" + _B64 + b"-BaseEnd"),           # PURELOGS, Remcos loaders
    "R_B64_AT_FOR_A": ({"JPEG"}, _B64.replace(b"A", b"@")),                              # ISC 2025-06-16
    "R_B64_REVERSED": ({"JPEG"}, _B64[::-1]),                                            # ISC 2026-02-23 / 2026-06-15
    "R_ZIP_AFTER_IEND": ({"PNG"}, _zip_with_note()),                                     # ISC 2025-05-31
    "R_PHP_AFTER_EOI": ({"JPEG"}, b"<?php echo 'inert'; /* replica */ ?>\n"),            # ISC webshell images
    "R_JS_AFTER_IEND": ({"PNG"}, b";(function(){/*inert replica*/var k='x';})();\n"),     # StegoAd (Microsoft, 2026)
    "R_SECOND_JPEG": ({"JPEG"}, _second_jpeg()),                                         # Ironscales, 2025-10-26
}

ap = argparse.ArgumentParser()
ap.add_argument("--cohort", default="PDET")
ap.add_argument("--from-cohort", default="PAIRED")
ap.add_argument("--per-format", type=int, default=400)
ap.add_argument("--controls", type=int, default=50, help="payload-alone objects per payload")
a = ap.parse_args()

src = [r for r in read_csv(ROOT / a.from_cohort / "observations.csv") if r["label"] == "0"]
out = ROOT / a.cohort / "derivatives"; out.mkdir(parents=True, exist_ok=True)
obs = []
for fmt in FORMATS:
    group = [c for c in src if c["format"] == fmt]
    if not group:
        continue
    rng_for("pdet", a.cohort, fmt).shuffle(group)
    for c in group[:a.per_format]:
        p = Path(c["path"].replace("$HCDS_DATA", str(ROOT)))
        base = {"carrier_id": c["carrier_id"], "source": c["source"], "format": fmt}
        obs.append({**base, "obs_id": c["carrier_id"], "label": 0, "role": "benign", "content_type": "",
                    "payload_size": 0, "path": c["path"], "sha256": c["sha256"]})
        data = p.read_bytes()
        todo = list(PAYLOADS.items()) + [(k, v) for k, (fs, v) in REPLICAS.items() if fmt in fs]
        for kind, pay in todo:
            dst = out / f"{c['carrier_id']}+{kind}{EXT[fmt]}"
            dst.write_bytes(data + pay)
            obs.append({**base, "obs_id": f"{c['carrier_id']}+{kind}", "label": 1, "role": "attack",
                        "content_type": kind, "payload_size": len(pay), "path": str(dst), "sha256": sha256_file(dst)})
for kind, pay in PAYLOADS.items():
    for k in range(a.controls):
        fmt = FORMATS[k % len(FORMATS)]
        dst = out / f"CTRL-{kind}-{k:03d}{EXT[fmt]}"
        dst.write_bytes(pay)
        obs.append({"carrier_id": f"CTRL-{kind}-{k:03d}", "source": "control", "format": fmt,
                    "obs_id": f"CTRL-{kind}-{k:03d}", "label": 1, "role": "control", "content_type": f"CTRL_{kind}",
                    "payload_size": len(pay), "path": str(dst), "sha256": sha256_file(dst)})
write_csv(ROOT / a.cohort / "observations.csv", obs)
print(f"{a.cohort}: {sum(o['role'] == 'attack' for o in obs)} appended objects, "
      f"{sum(o['role'] == 'benign' for o in obs)} carriers, {sum(o['role'] == 'control' for o in obs)} controls")
