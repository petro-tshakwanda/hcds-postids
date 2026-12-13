"""mitmproxy add-on: adjudicate every decrypted response body with HCD-S before forwarding it.

  mitmdump -s experiments/hcds_mitm_addon.py        (PYTHONPATH must contain src/)
Environment:
  HCDS_ADDON_MODE   observe (default): add the header X-HCDS-Decision and forward;
                    block: replace a SUSPICIOUS response by 403 (inline enforcement)
                    block_strict: also block INDETERMINATE (abstention counted as an alert)
  HCDS_ADDON_MAX_BYTES  largest body adjudicated (default 268435456 = 256 MiB); larger bodies follow
                    HCDS_ADDON_OVERLOAD: closed (default; reported INDETERMINATE/SIZE_LIMIT and, in a
                    blocking mode, replaced by 403) or open (forwarded with X-HCDS-Decision: NOT_ADJUDICATED)
  HCDS_ADDON_POLICY policy name (default v2)
  HCDS_ADDON_OUT    CSV of (url, sha256, decision, reason, adjudication ms)
Only response bodies whose Content-Type is image/*, video/mp4 or application/pdf are adjudicated.
"""
import csv
import os
import time

from mitmproxy import http

from hcds.adjudicate import adjudicate_bytes
from hcds.policy import get

POL = get(os.environ.get("HCDS_ADDON_POLICY", "v2"))
MODE = os.environ.get("HCDS_ADDON_MODE", "observe")
OUT = os.environ.get("HCDS_ADDON_OUT")
MAX_BYTES = int(os.environ.get("HCDS_ADDON_MAX_BYTES", str(256 << 20)))
OVERLOAD = os.environ.get("HCDS_ADDON_OVERLOAD", "closed")
BLOCK = {"block": {"SUSPICIOUS"}, "block_strict": {"SUSPICIOUS", "INDETERMINATE"}}.get(MODE, set())
TYPES = ("image/", "video/mp4", "application/pdf")


class HCDS:
    def __init__(self):
        self.fh = open(OUT, "w", newline="") if OUT else None
        self.w = csv.writer(self.fh) if self.fh else None
        if self.w:
            self.w.writerow(["url", "sha256", "decision", "reason", "adjudication_ms"])

    def response(self, flow: http.HTTPFlow):
        ct = flow.response.headers.get("content-type", "")
        if not ct.startswith(TYPES) or flow.response.content is None:
            return
        if len(flow.response.content) > MAX_BYTES:          # overload policy for oversized objects
            decision, reason, sha, ms = (("INDETERMINATE", "SIZE_LIMIT") if OVERLOAD == "closed"
                                         else ("NOT_ADJUDICATED", "SIZE_LIMIT")) + ("", 0.0)
        else:
            t0 = time.perf_counter()
            r = adjudicate_bytes(flow.response.content, flow.request.path, POL)
            ms = (time.perf_counter() - t0) * 1e3
            decision, reason, sha = r.decision or "ERROR", r.reason, r.sha256
        flow.response.headers["X-HCDS-Decision"] = decision
        if self.w:
            self.w.writerow([flow.request.path, sha, decision, reason, f"{ms:.3f}"])
            self.fh.flush()
        if decision in BLOCK:
            flow.response = http.Response.make(403, b"blocked by HCD-S: " + reason.encode(),
                                               {"Content-Type": "text/plain", "X-HCDS-Decision": decision})

    def done(self):
        if self.fh:
            self.fh.close()


addons = [HCDS()]
