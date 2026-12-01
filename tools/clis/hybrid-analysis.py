#!/usr/bin/env python3
"""
hybrid-analysis.py — Hybrid Analysis (Falcon Sandbox) CLI (stdlib only).

Hybrid Analysis exposes a public multi-engine sandbox corpus with MITRE
mapping, signatures and network indicators. This CLI is RETRIEVAL ONLY: no
submission, no quick-scan, no re-analysis.

Auth: `HYBRID_ANALYSIS_API_KEY`, sent as `api-key`, with the required
`User-Agent: Falcon Sandbox` header.

Usage:
  hybrid-analysis.py hash <hash> [--dry-run]
  hybrid-analysis.py search <query> [--dry-run]     # hash / domain / ip / url
  hybrid-analysis.py domain <domain> [--limit N] [--dry-run]
  hybrid-analysis.py ip <ip> [--limit N] [--dry-run]
  hybrid-analysis.py url <url> [--limit N] [--dry-run]

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://www.hybrid-analysis.com/api/v2"
LABEL = "Hybrid Analysis"


def headers():
    key = lc.optional_key("HYBRID_ANALYSIS_API_KEY")
    return {"api-key": key, "User-Agent": "Falcon Sandbox"}, key


def get(path, params=None, dry_run=False):
    hdrs, key = headers()
    return lc.request_json("GET", BASE + path, headers=hdrs, params=params,
                           dry_run=dry_run, label=LABEL, secrets=(key,), allow_empty=(404,))


def post_terms(form, dry_run=False):
    hdrs, key = headers()
    return lc.request_json("POST", BASE + "/search/terms", headers=hdrs, form=form,
                           dry_run=dry_run, label=LABEL, secrets=(key,), allow_empty=(404,))


def handler(args):
    if args.command == "hash":
        digest = lc.normalize_hash(args.value)
        if len(digest) == 64:
            out = get(f"/report/{digest}/summary", dry_run=args.dry_run)
        else:
            hdrs, key = headers()
            out = lc.request_json("POST", BASE + "/search/hash", headers=hdrs,
                                  form={"hash": digest}, dry_run=args.dry_run,
                                  label=LABEL, secrets=(key,), allow_empty=(404,))
    elif args.command == "search":
        out = post_terms({"query": lc.need(args.value, "query")}, args.dry_run)
    elif args.command in {"domain", "ip", "url"}:
        out = post_terms({args.command: lc.need(args.value, args.command)}, args.dry_run)
    else:  # pragma: no cover
        raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)

    if not args.dry_run and isinstance(out, list) and args.limit:
        return {"_total": len(out), "data": out[:args.limit]}
    return out


def build_parser():
    p = argparse.ArgumentParser(prog="hybrid-analysis.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("hash", help="report summary by SHA-256, or search by md5/sha1")
    a.add_argument("value")

    b = sub.add_parser("search", help="free-text search term")
    b.add_argument("value")

    for name, help_text in (("domain", "reports that mention a domain"),
                            ("ip", "reports that mention an IP"),
                            ("url", "reports that mention a URL")):
        c = sub.add_parser(name, help=help_text)
        c.add_argument("value")
        c.add_argument("--limit", type=int, default=25)

    for parser in (a, b):
        parser.add_argument("--limit", type=int, default=25)
    for parser in sub.choices.values():
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("hybrid-analysis.py", __doc__, build_parser, handler)
