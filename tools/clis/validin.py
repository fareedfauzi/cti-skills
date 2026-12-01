#!/usr/bin/env python3
"""
validin.py — Validin passive DNS / OSINT history CLI (stdlib only).

Validin keeps historical DNS, certificate, crawl and WHOIS records with
pivots between them — the source of choice for "what did this domain look
like last month" and for infrastructure clustering by rare record values.

RETRIEVAL ONLY: no scan, no crawl trigger, no submission.

Auth: `VALIDIN_API_KEY`, sent as `Authorization: Bearer`.

Usage:
  validin.py domain <domain> [--kind reputation|dns-history|subdomains|certificates|pivots|registration-history|osint-history|crawl-history] [--dry-run]
  validin.py ip <ip> [--kind reputation|dns-history|hostname|pivots|crawl-history] [--dry-run]
  validin.py hash <hash> [--kind pivots|crawl-history] [--dry-run]
  validin.py group <threat-group> [--kind summary|indicators] [--dry-run]

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://app.validin.com"
LABEL = "Validin"

KINDS = {
    "domain": {
        "reputation": "/api/axon/domain/reputation/quick/{v}",
        "dns-history": "/api/axon/domain/dns/history/{v}",
        "dns-extra": "/api/axon/domain/dns/extra/{v}",
        "subdomains": "/api/axon/domain/subdomains/{v}",
        "certificates": "/api/axon/domain/certificates/{v}",
        "crawl-history": "/api/axon/domain/crawl/history/{v}",
        "pivots": "/api/axon/domain/pivots/{v}",
        "registration-history": "/api/axon/domain/registration/history/{v}",
        "osint-history": "/api/axon/domain/osint/history/{v}",
    },
    "ip": {
        "reputation": "/api/axon/ip/reputation/quick/{v}",
        "dns-history": "/api/axon/ip/dns/history/{v}",
        "hostname": "/api/axon/ip/dns/hostname/{v}",
        "dns-extra": "/api/axon/ip/dns/extra/{v}",
        "pivots": "/api/axon/ip/pivots/{v}",
        "crawl-history": "/api/axon/ip/crawl/history/{v}",
        "osint-history": "/api/axon/ip/osint/history/{v}",
    },
    "hash": {
        "pivots": "/api/axon/hash/pivots/{v}",
        "crawl-history": "/api/axon/hash/crawl/history/{v}",
    },
    "group": {
        "summary": "/api/threat/group/{v}/summary",
        "indicators": "/api/threat/group/{v}/indicators",
    },
}
DEFAULT_KIND = {"domain": "reputation", "ip": "reputation", "hash": "pivots", "group": "summary"}


def handler(args):
    kind = args.kind or DEFAULT_KIND[args.asset_type]
    path = KINDS[args.asset_type].get(kind)
    if not path:
        raise lc.ApiError(
            f"--kind {kind!r} is not valid for {args.asset_type}; choose from "
            + ", ".join(sorted(KINDS[args.asset_type])), code=lc.EXIT_ARGS)
    value = lc.need(args.value, args.asset_type)
    if args.asset_type == "hash":
        value = lc.normalize_hash(value)
    key = lc.optional_key("VALIDIN_API_KEY")
    url = BASE + path.format(v=urllib.parse.quote(value, safe=""))
    return lc.request_json("GET", url, headers={"Authorization": f"Bearer {key}"},
                           params={"limit": args.limit} if args.limit else None,
                           dry_run=args.dry_run, ok_status=(200,), label=LABEL,
                           secrets=(key,), allow_empty=(404,))


def build_parser():
    p = argparse.ArgumentParser(prog="validin.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")
    for asset_type, help_text in (
        ("domain", "historical DNS, certs, subdomains, WHOIS and pivots for a domain"),
        ("ip", "historical DNS, hostnames and pivots for an IP"),
        ("hash", "pivots and crawl history for a file hash"),
        ("group", "Validin threat-group summary or indicator list"),
    ):
        sp = sub.add_parser(asset_type, help=help_text)
        sp.set_defaults(asset_type=asset_type)
        sp.add_argument("value")
        sp.add_argument("--kind", default="", help="record type (see --help)")
        sp.add_argument("--limit", type=int, default=0)
        lc.add_dry_run(sp)
    return p


if __name__ == "__main__":
    lc.run("validin.py", __doc__, build_parser, handler)
