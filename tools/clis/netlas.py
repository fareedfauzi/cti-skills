#!/usr/bin/env python3
"""
netlas.py — Netlas.io internet-scan search CLI (stdlib only).

Netlas indexes responses, DNS records and certificates with its own query
language and keeps a generous free tier, which makes it a practical third
engine for certificate/favicon/JARM pivots.

RETRIEVAL ONLY: no scanning, no host refresh, no submission.

Auth: `NETLAS_API_KEY`, sent as `Authorization: Bearer`.

Usage:
  netlas.py search <query> [--size N] [--start N] [--dry-run]
  netlas.py ip <ip> [--size N] [--dry-run]
  netlas.py domain <domain> [--size N] [--dry-run]
  netlas.py cert <sha256> [--size N] [--dry-run]

Query examples:
  'uri:"/submit.php"'                     HTTP response field
  'certificate.subject.common_name:"x"'   certificate field
  'jarm:"29d29d..."'                      JARM fingerprint

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://app.netlas.io/api"
LABEL = "Netlas"


def handler(args):
    if args.command == "search":
        query = lc.need(args.query, "query")
    elif args.command == "ip":
        query = f'ip:"{lc.need(args.value, "IP")}"'
    elif args.command == "domain":
        query = f'domain:"{lc.need(args.value, "domain")}"'
    elif args.command == "cert":
        query = f'certificate.sha256:"{lc.normalize_hash(args.value)}"'
    else:  # pragma: no cover
        raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)

    if len(query) > 1000 or "\n" in query:
        raise lc.ApiError("query too long or contains a newline", code=lc.EXIT_ARGS)
    key = lc.optional_key("NETLAS_API_KEY")
    return lc.request_json("GET", BASE + "/responses/",
                           headers={"Authorization": f"Bearer {key}"},
                           params={"q": query, "start": max(0, args.start),
                                   "fields": "*" if args.size else None},
                           dry_run=args.dry_run, label=LABEL, secrets=(key,),
                           allow_empty=(404,))


def build_parser():
    p = argparse.ArgumentParser(prog="netlas.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("search", help="run one Netlas query")
    a.add_argument("query")

    for name, help_text in (("ip", "responses for an IP"),
                            ("domain", "responses for a domain"),
                            ("cert", "responses presenting a certificate (SHA-256)")):
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument("value")

    for parser in sub.choices.values():
        parser.add_argument("--size", type=int, default=20)
        parser.add_argument("--start", type=int, default=0)
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("netlas.py", __doc__, build_parser, handler)
