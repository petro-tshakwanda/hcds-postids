#!/usr/bin/env python3
"""Encrypted transport (experiment E8, manuscript Section VII-I). Run INSIDE the container.

The PAIRED objects of a deterministic panel (both members of N carriers) are downloaded over
HTTPS (TLS 1.3) from a local origin server, in four conditions:

  direct      client -> origin. The loopback traffic is captured (tcpdump) and replayed offline
              into Suricata and Zeek: without decryption, file reconstruction sees nothing.
  proxy       client -> mitmproxy (TLS-intercepting proxy, no add-on) -> origin.
  proxy+hcds  client -> mitmproxy with the HCD-S add-on -> origin. The add-on adjudicates every
              response body in-process (policy v2) before it is forwarded and records the decision.
  proxy+block same, but a SUSPICIOUS decision replaces the response by 403 (inline enforcement).

Outputs in $HCDS_DATA/PAIRED/tls/: objects_<cond>.csv (client latency per object), hcds_addon.csv
(add-on decisions and adjudication time), engines.json (Suricata/Zeek counts on the TLS capture),
summary.json.

  python3 experiments/42_tls_proxy.py --panel 1000
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import hashlib
import http.client
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path

from common import EXT, ROOT, SEED, read_csv, write_csv

REPO = Path(__file__).resolve().parents[1]
CTYPE = {"JPEG": "image/jpeg", "PNG": "image/png", "GIF": "image/gif", "WEBP": "image/webp",
         "HEIF": "image/heif", "PDF": "application/pdf", "TIFF": "image/tiff", "MP4": "video/mp4"}
ADDON = REPO / "experiments" / "hcds_mitm_addon.py"


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True, **kw)


def make_ca(d: Path):
    """A throw-away CA and a server certificate for the origin at 127.0.0.1."""
    d.mkdir(parents=True, exist_ok=True)
    sh(f"openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=hcds-test-ca -keyout {d}/ca.key -out {d}/ca.pem")
    (d / "san.cnf").write_text("subjectAltName=DNS:origin.test,IP:127.0.0.1\n")
    sh(f"openssl req -newkey rsa:2048 -nodes -subj /CN=origin.test -keyout {d}/srv.key -out {d}/srv.csr")
    sh(f"openssl x509 -req -in {d}/srv.csr -CA {d}/ca.pem -CAkey {d}/ca.key -CAcreateserial -days 2 "
       f"-extfile {d}/san.cnf -out {d}/srv.pem")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True       # no 40 ms delayed-ACK stalls on small responses
    objects = {}

    def do_GET(self):
        o = self.objects.get(self.path)
        if o is None:
            self.send_error(404)
            return
        body = Path(o["path"]).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", CTYPE[o["format"]])
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def serve(port, certdir):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certdir / "srv.pem", certdir / "srv.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def fetch_all(objs, port, cafile, proxy=None):
    ctx = ssl.create_default_context(cafile=str(cafile))
    rows = []
    conn = None
    for o in objs:
        if conn is None:
            if proxy:
                conn = http.client.HTTPSConnection("127.0.0.1", proxy, context=ctx, timeout=60)
                conn.set_tunnel("127.0.0.1", port)
            else:
                conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=60)
        t0 = time.perf_counter()
        conn.request("GET", o["url"])
        r = conn.getresponse()
        body = r.read()
        dt = (time.perf_counter() - t0) * 1e3
        rows.append({"obs_id": o["obs_id"], "status": r.status, "bytes": len(body), "ms": round(dt, 3),
                     "intact": int(hashlib.sha256(body).hexdigest() == o["sha256"]),
                     "hcds": r.getheader("X-HCDS-Decision", "")})
        if r.getheader("Connection", "").lower() == "close":
            conn.close()
            conn = None
    return rows


def wait_port(port, t=30):
    end = time.time() + t
    while time.time() < end:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.2)
    raise RuntimeError(f"port {port} not listening")


def mitm(port, upstream_ca, outdir, addon_mode):
    confdir = outdir / "mitmconf"
    args = ["mitmdump", "--listen-host", "127.0.0.1", "--listen-port", str(port), "--set", f"confdir={confdir}",
            "--set", f"ssl_verify_upstream_trusted_ca={upstream_ca}", "--set", "connection_strategy=lazy",
            "-q"]
    env = dict(os.environ)
    if addon_mode:
        args += ["-s", str(ADDON)]
        env.update({"HCDS_ADDON_OUT": str(outdir / f"hcds_addon_{addon_mode}.csv"), "HCDS_ADDON_MODE": addon_mode,
                    "PYTHONPATH": str(REPO / "src")})
    p = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL, stderr=open(outdir / f"mitm_{addon_mode or 'plain'}.log", "w"))
    wait_port(port)
    return p, confdir / "mitmproxy-ca-cert.pem"


def stats(rows):
    import statistics
    ms = sorted(r["ms"] for r in rows)
    q = lambda f: ms[min(len(ms) - 1, int(f * len(ms)))]
    return {"n": len(ms), "p50_ms": round(statistics.median(ms), 3), "p95_ms": round(q(0.95), 3),
            "p99_ms": round(q(0.99), 3), "mean_ms": round(sum(ms) / len(ms), 3),
            "intact": sum(r["intact"] for r in rows), "status_200": sum(r["status"] == 200 for r in rows),
            "status_403": sum(r["status"] == 403 for r in rows)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cohort", default="PAIRED")
    ap.add_argument("--panel", type=int, default=1000, help="carriers (both members) in the panel")
    ap.add_argument("--max-bytes", type=int, default=2 << 20)
    a = ap.parse_args()
    D = ROOT / a.cohort
    out = D / "tls"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    obs = [o for o in read_csv(D / "observations.csv") if int(os.path.getsize(o["path"])) <= a.max_bytes]
    by_c = {}
    for o in obs:
        by_c.setdefault(o["carrier_id"], []).append(o)
    key = lambda c: hashlib.sha256(f"{SEED}|tls|{c}".encode()).hexdigest()
    keep = sorted((c for c, v in by_c.items() if len(v) == 2), key=key)[: a.panel]
    objs = []
    for i, c in enumerate(sorted(keep)):
        for o in sorted(by_c[c], key=lambda o: o["obs_id"]):
            o = dict(o, url=f"/obj/{len(objs) + 1:06d}{EXT[o['format']]}")
            objs.append(o)
    Handler.objects = {o["url"]: o for o in objs}
    certs = out / "certs"
    make_ca(certs)
    OP, PP = 8443, 8080
    srv = serve(OP, certs)
    summary = {"objects": len(objs), "carriers": len(keep), "tls": "TLSv1.3"}

    # ---- direct, captured on loopback
    cap = subprocess.Popen(["tcpdump", "-i", "lo", "-s", "0", "-U", "-w", str(out / "direct.pcap"), f"tcp port {OP}"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    rows = fetch_all(objs, OP, certs / "ca.pem")
    time.sleep(2)
    cap.terminate(); cap.wait()
    write_csv(out / "objects_direct.csv", rows)
    summary["direct"] = stats(rows)

    # ---- engines on the encrypted capture
    eng = {}
    sd = out / "suricata"; sd.mkdir()
    subprocess.run(["suricata", "-c", "/etc/suricata/suricata.yaml", "-r", str(out / "direct.pcap"), "-l", str(sd), "-k", "none"],
                   capture_output=True)
    ev = [json.loads(l) for l in open(sd / "eve.json")] if (sd / "eve.json").exists() else []
    eng["suricata_fileinfo"] = sum(e.get("event_type") == "fileinfo" for e in ev)
    eng["suricata_tls_sessions"] = sum(e.get("event_type") == "tls" for e in ev)
    eng["suricata_http"] = sum(e.get("event_type") == "http" for e in ev)
    eng["suricata_alerts"] = sum(e.get("event_type") == "alert" for e in ev)
    zd = out / "zeek"; zd.mkdir()
    subprocess.run(["zeek", "-C", "-r", str(out / "direct.pcap"), str(REPO / "configs" / "zeek" / "local.zeek")],
                   cwd=zd, capture_output=True)
    cnt = lambda f: sum(1 for l in open(zd / f) if not l.startswith("#")) if (zd / f).exists() else 0
    eng.update({"zeek_files": cnt("files.log"), "zeek_ssl": cnt("ssl.log"), "zeek_http": cnt("http.log")})
    (out / "engines.json").write_text(json.dumps(eng, indent=1))
    summary["engines_on_tls"] = eng

    # ---- proxy conditions
    for cond, mode in (("proxy", None), ("proxy_hcds", "observe"), ("proxy_block", "block")):
        p, mca = mitm(PP, certs / "ca.pem", out, mode)
        rows = fetch_all(objs, OP, mca, proxy=PP)
        p.terminate(); p.wait()
        write_csv(out / f"objects_{cond}.csv", rows)
        summary[cond] = stats(rows)
    srv.shutdown()
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
