#!/usr/bin/env python3
"""
silentpush.py — Silent Push enrichment CLI (stdlib only).

Silent Push keeps historical scan, passive-DNS and WHOIS data with lookalike
and enrichment helpers — useful for "what else sits on this infrastructure"
and for name-similarity hunting around a brand domain.

RETRIEVAL ONLY: the passive endpoints only. Live-scan, screenshot-on-demand,
monitor and submit endpoints are deliberately not wired.

Auth: `SILENT_PUSH_API_KEY`, sent in the `X-API-KEY` header.

Usage:
  silentpush.py enrich <domain|ipv4|ipv6> <value> [--dry-run]
  silentpush.py domaininfo <domain> [--dry-run]
  silentpush.py padns <record-type> <value> [--dry-run]   # a, aaaa, mx, ns, txt, any …
  silentpush.py search <query> [--limit N] [--dry-run]

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://api.silentpush.com"
LABEL = "Silent Push"
RECORD_TYPES = {"a", "aaaa", "cname", "mx", "ns", "ptr4", "ptr6", "soa", "txt", "any"}


def get(path, params=None, dry_run=False):
    key = lc.optional_key("SILENT_PUSH_API_KEY")
    return lc.request_json("GET", BASE + path, headers={"X-API-KEY": key}, params=params,
                           dry_run=dry_run, ok_status=(200,), label=LABEL,
                           secrets=(key,), allow_empty=(404,))


def handler(args):
    if args.command == "enrich":
        kind = lc.need(args.indicator_type, "indicator type")
        value = urllib.parse.quote(lc.need(args.value, "value"), safe="")
        return get(f"/api/v1/merge-api/explore/enrich/{kind}/{value}", dry_run=args.dry_run)
    if args.command == "domaininfo":
        value = urllib.parse.quote(lc.need(args.value, "domain"), safe="")
        return get(f"/api/v1/merge-api/explore/domain/domaininfo/{value}", dry_run=args.dry_run)
    if args.command == "padns":
        record = lc.need(args.record_type, "record type").lower()
        if record not in RECORD_TYPES:
            raise lc.ApiError("record type must be one of " + ", ".join(sorted(RECORD_TYPES)),
                              code=lc.EXIT_ARGS)
        value = urllib.parse.quote(lc.need(args.value, "value"), safe="")
        return get(f"/api/v1/merge-api/explore/padns/lookup/query/{record}/{value}",
                   dry_run=args.dry_run)
    if args.command == "search":
        return get("/api/v1/merge-api/explore/domain/search",
                   params={"q": lc.need(args.query, "query"), "limit": args.limit},
                   dry_run=args.dry_run)
    raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)


def build_parser():
    p = argparse.ArgumentParser(prog="silentpush.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("enrich", help="enrichment record for a domain / ipv4 / ipv6")
    a.add_argument("indicator_type", choices=["domain", "ipv4", "ipv6"])
    a.add_argument("value")

    b = sub.add_parser("domaininfo", help="domain record: WHOIS, nameservers, first/last seen")
    b.add_argument("value")

    c = sub.add_parser("padns", help="passive DNS lookup for one record type")
    c.add_argument("record_type")
    c.add_argument("value")

    d = sub.add_parser("search", help="domain search (Silent Push query language)")
    d.add_argument("query")
    d.add_argument("--limit", type=int, default=25)

    for parser in (a, b, c, d):
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("silentpush.py", __doc__, build_parser, handler)
