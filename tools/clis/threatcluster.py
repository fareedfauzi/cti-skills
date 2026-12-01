#!/usr/bin/env python3
"""
threatcluster.py — ThreatCluster reverse-lookup CLI (stdlib only).

ThreatCluster clusters reporting around infrastructure. A reverse lookup
answers "which campaigns mention this indicator", which is a cheap way to test
whether an IOC is already contextualised before you write anything.

Free keys see a 7-day window; an older record returns HTTP 403 with
`lookback_exceeded`. Budgets are per key (100 credits/day on Free) and each
lookup costs 1 credit — check `me` first if you are about to loop.

RETRIEVAL ONLY: read endpoints only.

Auth: `THREATCLUSTER_API_KEY`, sent in the `X-API-Key` header.

Usage:
  threatcluster.py lookup <value> [--type ip|domain|hash|url] [--limit N] [--dry-run]
  threatcluster.py me [--dry-run]

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://threatcluster.io/api/public/v1"
LABEL = "ThreatCluster"
ENTITY = {"ip": "ip", "domain": "domain", "hash": "hash", "url": "url"}


def get(path, params=None, dry_run=False):
    key = lc.optional_key("THREATCLUSTER_API_KEY")
    return lc.request_json("GET", BASE + path, headers={"X-API-Key": key}, params=params,
                           dry_run=dry_run, ok_status=(200,), label=LABEL,
                           secrets=(key,), allow_empty=(404,))


def handler(args):
    if args.command == "me":
        return get("/me", dry_run=args.dry_run)
    value = lc.need(args.value, "indicator")
    if len(value) < 3:
        raise lc.ApiError("lookups need at least 3 characters", code=lc.EXIT_ARGS)
    params = {"value": value, "limit": max(1, min(args.limit, 100))}
    kind = args.type or lc.classify_indicator(value)
    entity = ENTITY.get(kind)
    if kind == "hash":
        entity = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(value), "hash")
    if entity:
        params["entity_type"] = entity
    return get("/iocs/lookup", params=params, dry_run=args.dry_run)


def build_parser():
    p = argparse.ArgumentParser(prog="threatcluster.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("lookup", help="clusters that mention one indicator (costs 1 credit)")
    a.add_argument("value")
    a.add_argument("--type", choices=["ip", "domain", "hash", "url"], default="")
    a.add_argument("--limit", type=int, default=25)

    b = sub.add_parser("me", help="plan, scopes and remaining credits (free, no credit)")

    for parser in (a, b):
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("threatcluster.py", __doc__, build_parser, handler)
