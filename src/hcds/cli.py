"""Command-line interface.

  hcds [--policy v2] scan FILE [FILE ...]   one JSON line per file
  hcds scan --list paths.txt                 paths read from a file
  hcds serve                                 persistent mode (COST-B): reads one path per
                                             line on stdin, writes one JSON line
Policies: v1 (frozen original), v2 (default), v2-no:<rule>[,...] (ablation),
          v2-force:SUSPICIOUS|CLEAN (abstention ablation).
"""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .adjudicate import adjudicate
from .policy import get as get_policy


def _emit(res, out):
    d = res.to_dict()
    out.write(json.dumps(d) + "\n")
    out.flush()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="hcds", description="HCD-S structural adjudicator")
    ap.add_argument("--version", action="version", version=f"hcds {__version__}")
    ap.add_argument("--policy", default="v2", help="v1 | v2 | v2-no:<rule> | v2-force:<STATE>")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("files", nargs="*")
    s.add_argument("--list", help="text file with one path per line")
    sub.add_parser("serve")
    a = ap.parse_args(argv)
    out = sys.stdout
    pol = get_policy(a.policy)
    if a.cmd == "scan":
        paths = list(a.files)
        if a.list:
            with open(a.list) as fh:
                paths += [ln.strip() for ln in fh if ln.strip()]
        for p in paths:
            _emit(adjudicate(p, pol), out)
    else:
        for line in sys.stdin:
            p = line.strip()
            if p:
                _emit(adjudicate(p, pol), out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
