#!/usr/bin/env python3
"""Live conditional cascade: end-to-end cost including reconstruction and scheduling (experiment E7).

Pipeline (manuscript Section VII-G):
  tcpreplay --(veth pair)--> Suricata (AF_PACKET, live) --eve.json + file-store--> orchestrator
  orchestrator: for every reconstructed file (eve 'fileinfo'), wait a hold-down window for an alert
  on the same flow; policy P5 runs HCD-S only if no alert arrived, policy P3 always runs it.
  HCD-S runs in a pool of persistent worker processes.

For every object it records: t_close (file completed, Suricata capture clock), t_ready (end of
hold-down), t_start/t_end (HCD-S execution), the alert flag and the decision. Run INSIDE the
container (needs CAP_NET_ADMIN and CAP_NET_RAW):
  python3 experiments/40_live_cascade.py --cohort PAIRED --policy P5 --mbps 200 --workers 2 \
          [--alert-rule gif] [--hold-ms 50]
Writes $HCDS_DATA/<cohort>/live/<run-id>/{objects.csv,summary.json}.
"""
import sys as _sys, pathlib as _pl; _sys.path.insert(0, str(_pl.Path(__file__).resolve().parent))  # noqa: E702
import argparse
import resource
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from common import ROOT, read_csv, write_csv  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
ALERT_RULES = {
    "none": "",
    # controlled condition: alert on every GIF response, so that P(S=1) equals the GIF share
    "gif": 'alert http any any -> any any (msg:"HCDS-LIVE controlled alert: GIF response"; '
           'flow:established,to_client; http.content_type; content:"image/gif"; sid:9100001; rev:1;)',
}

_WORKER_POL = None


def _winit(policy):
    global _WORKER_POL
    from hcds.policy import get
    _WORKER_POL = get(policy)


def _adjudicate(path):
    from hcds.adjudicate import adjudicate
    t0 = time.time()
    r = adjudicate(path, _WORKER_POL)
    return t0, time.time(), r.decision, r.reason


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=True, check=True, **kw)


def proc_cpu(pid):
    try:
        f = Path(f"/proc/{pid}/stat").read_text().split()
        return (int(f[13]) + int(f[14])) / os.sysconf("SC_CLK_TCK")
    except OSError:
        return float("nan")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cohort", required=True)
    ap.add_argument("--policy", choices=["P3", "P5"], default="P5")
    ap.add_argument("--hcds-policy", default="v2")
    ap.add_argument("--mbps", type=float, default=100.0)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--hold-ms", type=float, default=50.0)
    ap.add_argument("--alert-rule", choices=list(ALERT_RULES), default="none")
    ap.add_argument("--drain-s", type=float, default=20.0)
    ap.add_argument("--iface", default="hcds0")
    ap.add_argument("--rep", type=int, default=1, help="repetition number (run directory suffix _r<rep> if > 1)")
    a = ap.parse_args()

    D = ROOT / a.cohort
    run_id = f"{a.policy}_{a.alert_rule}_{int(a.mbps)}mbps_w{a.workers}_h{int(a.hold_ms)}" + (f"_r{a.rep}" if a.rep > 1 else "")
    out = D / "live" / run_id
    shutil.rmtree(out, ignore_errors=True)
    (out / "filestore").mkdir(parents=True)
    rules = out / "live.rules"
    base = Path(os.environ.get("HCDS_RULES", "/opt/hcds/rules")) / "suricata" / "suricata.rules"
    rules.write_text((base.read_text() if base.exists() else "") + "\n" + ALERT_RULES[a.alert_rule] + "\n")

    # ---- virtual link
    sh(f"ip link del {a.iface}a 2>/dev/null || true")
    sh(f"ip link add {a.iface}a type veth peer name {a.iface}b && ip link set {a.iface}a up && "
       f"ip link set {a.iface}b up && ip link set {a.iface}a mtu 9000 && ip link set {a.iface}b mtu 9000")
    # ---- Suricata, live on the receiving end
    cmd = (f"exec suricata -c /etc/suricata/suricata.yaml --include {REPO}/configs/suricata/hcds-live.yaml "
           f"--af-packet={a.iface}b -S {rules} -l {out} -k none")
    sur = subprocess.Popen(cmd, shell=True, stdout=open(out / "suricata.out", "w"), stderr=subprocess.STDOUT,
                           preexec_fn=os.setsid)
    eve = out / "eve.json"
    # wait for the engine to be ready: loading tens of thousands of rules (full ET Open) can take minutes
    t_load, started = time.time(), False
    while time.time() - t_load < float(os.environ.get("HCDS_LIVE_START_S", "900")):
        if (out / "suricata.log").exists() and "Engine started" in (out / "suricata.log").read_text(errors="ignore"):
            started = True; break
        if sur.poll() is not None:
            break
        time.sleep(0.5)
    if not started:
        os.killpg(os.getpgid(sur.pid), signal.SIGKILL) if sur.poll() is None else None
        sh(f"ip link del {a.iface}a 2>/dev/null || true")
        raise SystemExit(f"Suricata did not start; see {out / 'suricata.out'} and {out / 'suricata.log'}")
    print(f"Suricata ready after {time.time() - t_load:.0f} s", flush=True)
    time.sleep(1.0)

    pool = ProcessPoolExecutor(a.workers, initializer=_winit, initargs=(a.hcds_policy,))
    list(pool.map(_adjudicate, [__file__] * a.workers))    # warm the workers
    flow_alert, pending, futs, records = set(), {}, {}, {}
    t_cpu0 = time.process_time()
    sur_pid = sur.pid

    replay = subprocess.Popen(f"tcpreplay -q -i {a.iface}a --mbps={a.mbps} {D}/pcap/*.pcap",
                              shell=True, stdout=open(out / "tcpreplay.out", "w"), stderr=subprocess.STDOUT)
    t_replay0 = time.time()
    while not eve.exists():
        time.sleep(0.01)
    fh = open(eve)
    idle_since, replay_done_at, buf = None, None, ""
    while True:
        chunk = fh.readline()
        now = time.time()
        line = ""
        if chunk:
            buf += chunk
            if buf.endswith("\n"):        # a complete EVE record; otherwise keep reading
                line, buf = buf, ""
        if line:
            ev = json.loads(line)
            et, fid = ev.get("event_type"), ev.get("flow_id")
            if et != "stats":                      # periodic stats records do not count as activity
                idle_since = None
            if et == "alert":
                flow_alert.add(fid)
            elif et == "fileinfo":
                fi = ev["fileinfo"]
                ts = time.mktime(time.strptime(ev["timestamp"][:19], "%Y-%m-%dT%H:%M:%S")) + \
                    float("0." + ev["timestamp"][20:26])
                sha = fi.get("sha256", "")
                path = out / "filestore" / sha[:2] / sha
                key = (ev.get("src_ip"), ev.get("src_port"), ev.get("dest_ip"), ev.get("dest_port"))
                pending[fid] = {"flow_id": fid, "key": key, "sha256": sha, "size": fi.get("size"),
                                "t_close": ts, "t_seen": now, "path": str(path), "stored": fi.get("stored")}
        elif not chunk:
            if replay.poll() is not None and replay_done_at is None:
                replay_done_at = now
            idle_since = idle_since or now
            time.sleep(0.002)
        # release objects whose hold-down expired
        for fid in [f for f, p in pending.items() if now - p["t_seen"] >= a.hold_ms / 1e3]:
            p = pending.pop(fid)
            p["t_ready"] = now
            p["alert"] = int(fid in flow_alert)
            if a.policy == "P5" and p["alert"]:
                p.update(t_start="", t_end="", decision="NATIVE_POSITIVE", reason="")
                records[fid] = p
            else:
                futs[fid] = (p, pool.submit(_adjudicate, p["path"]))
        for fid in [f for f, (_, fu) in futs.items() if fu.done()]:
            p, fu = futs.pop(fid)
            t0, t1, dec, why = fu.result()
            p.update(t_start=t0, t_end=t1, decision=dec, reason=why)
            records[fid] = p
        if replay_done_at and not pending and not futs and idle_since and now - idle_since > a.drain_s:
            break
    t_end = time.time()
    cpu_orch = time.process_time() - t_cpu0
    cpu_sur = proc_cpu(sur_pid)
    os.killpg(os.getpgid(sur.pid), signal.SIGTERM)
    try:                                # with a large rule set, Suricata's shutdown can take minutes
        sur.wait(timeout=float(os.environ.get("HCDS_LIVE_STOP_S", "600")))
    except subprocess.TimeoutExpired:
        os.killpg(os.getpgid(sur.pid), signal.SIGKILL); sur.wait()
    ru = lambda: (lambda r: r.ru_utime + r.ru_stime)(resource.getrusage(resource.RUSAGE_CHILDREN))
    before = ru()                       # reaped children so far: Suricata, tcpreplay, ip
    pool.shutdown()
    cpu_workers = ru() - before         # HCD-S worker processes only
    sh(f"ip link del {a.iface}a 2>/dev/null || true")

    # ---- map flows back to objects and summarize
    omap = {(m["client_ip"], int(m["client_port"])): m["obs_id"] for m in read_csv(D / "object_map.csv")}
    rows = []
    for p in records.values():
        ip_s, port_s, ip_d, port_d = p["key"]
        obs = omap.get((ip_d, port_d)) or omap.get((ip_s, port_s)) or ""
        lat = (p["t_end"] - p["t_close"]) if p["t_end"] != "" else (p["t_ready"] - p["t_close"])
        rows.append({"obs_id": obs, "flow_id": p["flow_id"], "size": p["size"], "alert": p["alert"],
                     "decision": p["decision"], "reason": p["reason"], "t_close": p["t_close"],
                     "t_ready": p["t_ready"], "t_start": p["t_start"], "t_end": p["t_end"],
                     "queue_ms": "" if p["t_start"] == "" else round(1e3 * (p["t_start"] - p["t_ready"]), 3),
                     "hcds_ms": "" if p["t_start"] == "" else round(1e3 * (p["t_end"] - p["t_start"]), 3),
                     "e2e_ms": round(1e3 * lat, 3)})
    write_csv(out / "objects.csv", rows)
    t_last = max([p["t_end"] if p["t_end"] != "" else p["t_ready"] for p in records.values()] or [t_end])
    stats = [json.loads(x) for x in open(eve) if '"event_type":"stats"' in x]
    last = stats[-1]["stats"] if stats else {}
    import statistics as st
    e2e = sorted(r["e2e_ms"] for r in rows)
    q = lambda p: e2e[min(len(e2e) - 1, int(p * len(e2e)))] if e2e else float("nan")
    summary = {
        "run_id": run_id, "rep": a.rep, "policy": a.policy, "hcds_policy": a.hcds_policy, "mbps": a.mbps,
        "workers": a.workers, "hold_ms": a.hold_ms, "alert_rule": a.alert_rule,
        "objects_sent": len(omap), "files_reconstructed": len(rows),
        "alerted": sum(r["alert"] for r in rows), "hcds_runs": sum(r["t_start"] != "" for r in rows),
        "e2e_ms_p50": q(0.50), "e2e_ms_p95": q(0.95), "e2e_ms_p99": q(0.99),
        "e2e_ms_mean": st.fmean(e2e) if e2e else float("nan"),
        "wall_s": t_last - t_replay0, "throughput_files_s": len(rows) / max(1e-9, t_last - t_replay0),
        "replay_s": (replay_done_at or t_end) - t_replay0,
        "cpu_orchestrator_s": cpu_orch, "cpu_suricata_s": cpu_sur, "cpu_workers_s": cpu_workers,
        "kernel_packets": last.get("capture", {}).get("kernel_packets"),
        "kernel_drops": last.get("capture", {}).get("kernel_drops"),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
