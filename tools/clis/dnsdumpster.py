#!/usr/bin/env python3
"""
dnsdumpster.py — DNSDumpster domain-mapping CLI (stdlib only).

DNSDumpster returns the domain's DNS record set, its network map and banner
data for the resolved hosts. It is a fast way to enumerate a domain's
footprint before pivoting.

RETRIEVAL ONLY: only the stored-dataset read endpoints (/domain/, /banners/)
are wired. No enumeration triggers, no scanner endpoints, no submission.

Rate limit: the documented API limit is 1 request per 2 seconds; this CLI
enforces the interval process-wide.

Auth: `DNSDUMPSTER_API_KEY`, sent in the `X-API-Key` header.

Usage:
  dnsdumpster.py domain <domain> [--dry-run]
  dnsdumpster.py banners <cidr> [--dry-run]

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://api.dnsdumpster.com"
LABEL = "DNSDumpster"
MIN_INTERVAL = 2.0
_last_call = {"at": 0.0}


def throttle():
    wait = MIN_INTERVAL - (time.time() - _last_call["at"])
    if wait > 0:
        time.sleep(wait)
    _last_call["at"] = time.time()


def handler(args):
    key = lc.optional_key("DNSDUMPSTER_API_KEY")
    if args.command == "domain":
        path = f"/domain/{urllib.parse.quote(lc.need(args.value, 'domain'), safe='')}"
    elif args.command == "banners":
        path = f"/banners/{urllib.parse.quote(lc.need(args.value, 'CIDR'), safe='')}"
    else:  # pragma: no cover
        raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)

    if not args.dry_run:
        throttle()
    return lc.request_json("GET", BASE + path, headers={"X-API-Key": key},
                           dry_run=args.dry_run, ok_status=(200,), label=LABEL,
                           secrets=(key,), allow_empty=(404,))


def build_parser():
    p = argparse.ArgumentParser(prog="dnsdumpster.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("domain", help="DNS records + network map for a domain")
    a.add_argument("value")

    b = sub.add_parser("banners", help="banner dataset for a CIDR block")
    b.add_argument("value")

    for parser in (a, b):
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("dnsdumpster.py", __doc__, build_parser, handler)
