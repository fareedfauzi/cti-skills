#!/usr/bin/env python3
"""
zoomeye.py — ZoomEye cyberspace-search CLI (stdlib only).

ZoomEye indexes hosts and services with a query syntax of its own. It is a
useful third engine when a C2-hunting query fits neither Shodan nor Censys
filters, and it covers CN-space infrastructure well.

RETRIEVAL ONLY: no scan, no honeypot, no submission endpoints.

Auth: `ZOOMEYE_API_KEY`, sent in the `API-KEY` header.

Usage:
  zoomeye.py search <query> [--page N] [--page-size N] [--dry-run]
  zoomeye.py ip <ip> [--page N] [--dry-run]
  zoomeye.py domain <domain> [--page N] [--dry-run]

Query examples:
  'app:"Cobalt Strike"'          product
  'port:50050'                   port
  'iconhash:"<mmh3>"'            favicon hash

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

V2 = "https://api.zoomeye.ai/v2/search"
LABEL = "ZoomEye"


def search(query, page, page_size, dry_run):
    key = lc.optional_key("ZOOMEYE_API_KEY")
    body = {"q": query, "page": max(1, page), "pagesize": max(1, min(page_size, 100))}
    return lc.request_json("POST", V2, headers={"API-KEY": key}, json_body=body,
                           dry_run=dry_run, ok_status=(200,), label=LABEL,
                           secrets=(key,), allow_empty=(404,))


def handler(args):
    if args.command == "search":
        return search(lc.need(args.query, "query"), args.page, args.page_size, args.dry_run)
    if args.command == "ip":
        return search(f'ip="{lc.need(args.value, "IP")}"', args.page, args.page_size, args.dry_run)
    if args.command == "domain":
        return search(f'site="{lc.need(args.value, "domain")}"', args.page, args.page_size,
                      args.dry_run)
    raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)


def build_parser():
    p = argparse.ArgumentParser(prog="zoomeye.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("search", help="run one ZoomEye query")
    a.add_argument("query")

    b = sub.add_parser("ip", help="all observed services on an IP")
    b.add_argument("value")

    c = sub.add_parser("domain", help="hosts under a domain")
    c.add_argument("value")

    for parser in (a, b, c):
        parser.add_argument("--page", type=int, default=1)
        parser.add_argument("--page-size", type=int, default=20)
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("zoomeye.py", __doc__, build_parser, handler)
