#!/usr/bin/env python3
"""
leakix.py — LeakIX exposure CLI (stdlib only).

LeakIX indexes internet-exposed services and data leaks (open directories,
misconfigured databases, leaked credentials in config files). Use it to check
whether a host you are investigating exposes something, not to enumerate.

RETRIEVAL ONLY: no scanning, no report, no submission endpoints.

Auth: `LEAKIX_API_KEY`, sent in the `api-key` header. Some reads work
unauthenticated at a much lower rate.

Usage:
  leakix.py ip <ip> [--dry-run]
  leakix.py domain <domain> [--dry-run]
  leakix.py subdomains <domain> [--dry-run]
  leakix.py search <query> [--page N] [--dry-run]

Exit codes: 0 success · 1 network/API error · 3 bad arguments
"""

import argparse
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://leakix.net"
LABEL = "LeakIX"


def get(path, params=None, dry_run=False):
    key = lc.optional_key("LEAKIX_API_KEY")
    headers = {"api-key": key} if key else {}
    return lc.request_json("GET", BASE + path, headers=headers, params=params,
                           dry_run=dry_run, label=LABEL, secrets=(key,), allow_empty=(404,))


def handler(args):
    if args.command == "ip":
        return get(f"/host/{urllib.parse.quote(lc.need(args.value, 'IP'), safe='')}",
                   dry_run=args.dry_run)
    if args.command == "domain":
        return get(f"/domain/{urllib.parse.quote(lc.need(args.value, 'domain'), safe='')}",
                   dry_run=args.dry_run)
    if args.command == "subdomains":
        return get(f"/api/subdomains/{urllib.parse.quote(lc.need(args.value, 'domain'), safe='')}",
                   dry_run=args.dry_run)
    if args.command == "search":
        return get("/api/search", params={"q": lc.need(args.query, "query"), "page": args.page},
                   dry_run=args.dry_run)
    raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)


def build_parser():
    p = argparse.ArgumentParser(prog="leakix.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("ip", help="services exposed on an IP")
    a.add_argument("value")

    b = sub.add_parser("domain", help="services and leaks on a domain")
    b.add_argument("value")

    c = sub.add_parser("subdomains", help="known subdomains for a domain")
    c.add_argument("value")

    d = sub.add_parser("search", help="LeakIX query, e.g. 'plugin=Jenkins'")
    d.add_argument("query")
    d.add_argument("--page", type=int, default=0)

    for parser in (a, b, c, d):
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("leakix.py", __doc__, build_parser, handler)
