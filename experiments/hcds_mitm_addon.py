"""mitmproxy add-on: adjudicate every decrypted response body with HCD-S before forwarding it.

  mitmdump -s experiments/hcds_mitm_addon.py        (PYTHONPATH must contain src/)
Environment:
  HCDS_ADDON_MODE   observe (default): add the header X-HCDS-Decision and forward;
                    block: replace a SUSPICIOUS response by 403 (inline enforcement)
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
        t0 = time.perf_counter()
        r = adjudicate_bytes(flow.response.content, flow.request.path, POL)
        ms = (time.perf_counter() - t0) * 1e3
        flow.response.headers["X-HCDS-Decision"] = r.decision or "ERROR"
        if self.w:
            self.w.writerow([flow.request.path, r.sha256, r.decision, r.reason, f"{ms:.3f}"])
            self.fh.flush()
        if MODE == "block" and r.decision == "SUSPICIOUS":
            flow.response = http.Response.make(403, b"blocked by HCD-S: " + r.reason.encode(),
                                               {"Content-Type": "text/plain", "X-HCDS-Decision": "SUSPICIOUS"})

    def done(self):
        if self.fh:
            self.fh.close()


addons = [HCDS()]
