#!/usr/bin/env python3
"""
pulsedive.py — Pulsedive risk-scored indicator CLI (stdlib only).

Pulsedive links indicators to threats, feeds and other indicators and gives
each one a risk score with its contributing attributes. Free tier without a
key is heavily limited; `--lazy` returns the cached view instead of forcing
a fresh appraisal (uses fewer credits).

RETRIEVAL ONLY: no analyze/submit/probe verbs exist in this CLI.

Auth: `PULSEDIVE_API_KEY` (optional on the free tier, recommended).

Usage:
  pulsedive.py indicator <value> [--lazy] [--summary] [--dry-run]
  pulsedive.py explore <query> [--limit N] [--dry-run]
  pulsedive.py threat <threat-name> [--dry-run]

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://pulsedive.com/api"
LABEL = "Pulsedive"


def handler(args):
    key = lc.optional_key("PULSEDIVE_API_KEY")
    if args.command == "indicator":
        params = {"indicator": lc.need(args.value, "indicator"), "key": key}
        if args.lazy:
            params["lazy"] = "1"
        if not args.summary:
            params["pretty"] = "1"
        return lc.request_json("GET", BASE + "/info.php", params=params,
                               dry_run=args.dry_run, label=LABEL, secrets=(key,),
                               allow_empty=(404,))
    if args.command == "explore":
        params = {"q": lc.need(args.query, "query"), "key": key}
        if args.limit:
            params["limit"] = args.limit
        return lc.request_json("GET", BASE + "/explore.php", params=params,
                               dry_run=args.dry_run, label=LABEL, secrets=(key,),
                               allow_empty=(404,))
    if args.command == "threat":
        params = {"threat": lc.need(args.threat, "threat name"), "key": key}
        return lc.request_json("GET", BASE + "/threat.php", params=params,
                               dry_run=args.dry_run, label=LABEL, secrets=(key,),
                               allow_empty=(404,))
    raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)


def build_parser():
    p = argparse.ArgumentParser(prog="pulsedive.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("indicator", help="risk score, attributes, threats and feeds for one indicator")
    a.add_argument("value")
    a.add_argument("--lazy", action="store_true", help="cached appraisal only (cheapest)")
    a.add_argument("--summary", action="store_true", help="omit verbose fields")

    b = sub.add_parser("explore", help="search indicators/threats, e.g. 'threat=Cobalt Strike'")
    b.add_argument("query")
    b.add_argument("--limit", type=int, default=25)

    c = sub.add_parser("threat", help="threat profile by name")
    c.add_argument("threat")

    for parser in (a, b, c):
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("pulsedive.py", __doc__, build_parser, handler)
