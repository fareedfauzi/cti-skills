#!/usr/bin/env python3
"""
malshare.py — MalShare sample-availability CLI (stdlib only).

MalShare is a free malware repository. Use it to answer "is this hash
downloadable here, and what metadata comes with it" before deciding whether a
sample is worth acquiring in a controlled environment.

RETRIEVAL ONLY: the download, upload and URL-submission actions are not wired
— this CLI never moves a sample file.

Auth: `MALSHARE_API_KEY`, sent as the `api_key` query parameter (never logged).

Usage:
  malshare.py details <hash> [--dry-run]
  malshare.py search <query> [--limit N] [--dry-run]
  malshare.py types [--dry-run]
  malshare.py feed [--limit N] [--dry-run]

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

API = "https://malshare.com/api.php"
LABEL = "MalShare"


def call(action, dry_run=False, **extra):
    key = lc.optional_key("MALSHARE_API_KEY")
    if not key:
        raise lc.ApiError("missing API key — set MALSHARE_API_KEY (free at malshare.com)",
                          code=lc.EXIT_KEY)
    params = {"api_key": key, "action": action}
    params.update({k: v for k, v in extra.items() if v not in (None, "")})
    return lc.request_json("GET", API, params=params, dry_run=dry_run,
                           ok_status=(200,), label=LABEL, secrets=(key,),
                           allow_empty=(404,))


def handler(args):
    if args.command == "details":
        return call("details", args.dry_run, hash=lc.normalize_hash(args.value))
    if args.command == "search":
        return call("search", args.dry_run, query=lc.need(args.query, "query"))
    if args.command == "types":
        return call("gettypes", args.dry_run)
    if args.command == "feed":
        return call("getlist", args.dry_run)
    raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)


def build_parser():
    p = argparse.ArgumentParser(prog="malshare.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("details", help="metadata for one hash")
    a.add_argument("value")

    b = sub.add_parser("search", help="search the repository metadata")
    b.add_argument("query")
    b.add_argument("--limit", type=int, default=25)

    c = sub.add_parser("types", help="supported file types")
    d = sub.add_parser("feed", help="recent additions")

    for parser in (a, b, c, d):
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("malshare.py", __doc__, build_parser, handler)
