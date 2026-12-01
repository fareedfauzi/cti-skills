#!/usr/bin/env python3
"""
ransomlook.py — RansomLook ransomware-ecosystem CLI (stdlib only).

RansomLook tracks ransomware group leak sites, their posts, victims and
cryptocurrency addresses. Use it to attribute a victim mention to a group, or
to check whether a group is still active before claiming it is.

Keyless by default (the public site API is open); set `RANSOMLOOK_API_KEY` only
if the maintainers give you one.

RETRIEVAL ONLY: read endpoints only.

Usage:
  ransomlook.py search <query> [--dry-run]
  ransomlook.py group <group> [--dry-run]
  ransomlook.py actor <actor> [--dry-run]
  ransomlook.py crypto <group> [--dry-run]
  ransomlook.py posts [--days N] [--dry-run]
  ransomlook.py export [--db groups|posts|actors] [--dry-run]

Exit codes: 0 success · 1 network/API error · 3 bad arguments
"""

import argparse
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://www.ransomlook.io/api"
LABEL = "RansomLook"


def get(path, params=None, dry_run=False):
    key = lc.optional_key("RANSOMLOOK_API_KEY")
    headers = {"Authorization": key} if key else {}
    return lc.request_json("GET", BASE + path, headers=headers, params=params,
                           dry_run=dry_run, ok_status=(200,), label=LABEL,
                           secrets=(key,), allow_empty=(404,))


def handler(args):
    if args.command == "search":
        return get("/search", {"query": lc.need(args.query, "query")}, args.dry_run)
    if args.command == "group":
        name = urllib.parse.quote(lc.need(args.group, "group name").lower(), safe="")
        return get(f"/group/{name}", dry_run=args.dry_run)
    if args.command == "actor":
        name = urllib.parse.quote(lc.need(args.actor, "actor name"), safe="")
        return get(f"/actor/{name}", dry_run=args.dry_run)
    if args.command == "crypto":
        name = urllib.parse.quote(lc.need(args.group, "group name").lower(), safe="")
        return get(f"/crypto/{name}", dry_run=args.dry_run)
    if args.command == "posts":
        days = args.days
        if not 1 <= days <= 365:
            raise lc.ApiError("--days must be between 1 and 365", code=lc.EXIT_ARGS)
        return get("/posts", {"days": days}, args.dry_run)
    if args.command == "export":
        db = args.db
        if db not in {"groups", "posts", "actors"}:
            raise lc.ApiError("--db must be groups, posts or actors", code=lc.EXIT_ARGS)
        return get(f"/export/{db}", dry_run=args.dry_run)
    raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)


def build_parser():
    p = argparse.ArgumentParser(prog="ransomlook.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("search", help="search groups, posts and actors")
    a.add_argument("query")

    b = sub.add_parser("group", help="group profile: description, links, victims")
    b.add_argument("group")

    c = sub.add_parser("actor", help="actor profile (a person/alias behind a group)")
    c.add_argument("actor")

    d = sub.add_parser("crypto", help="cryptocurrency addresses attributed to a group")
    d.add_argument("group")

    e = sub.add_parser("posts", help="recent leak-site posts")
    e.add_argument("--days", type=int, default=7)

    f = sub.add_parser("export", help="bulk export of a small reference table")
    f.add_argument("--db", default="groups")

    for parser in sub.choices.values():
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("ransomlook.py", __doc__, build_parser, handler)
