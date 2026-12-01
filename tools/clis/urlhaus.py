#!/usr/bin/env python3
"""
urlhaus.py — abuse.ch URLhaus CLI (stdlib only, no install).

URLhaus tracks malware distribution URLs: payload hosts, delivery URLs, and
their current status (online / offline) plus payload hashes.

RETRIEVAL ONLY: no URL submission, no takedown requests, no sample download.

Auth: `ABUSECH_AUTH_KEY` (abuse.ch Auth-Key), sent in the `Auth-Key` header.

Usage:
  urlhaus.py url <url> [--dry-run]
  urlhaus.py host <host-or-ip> [--dry-run]
  urlhaus.py payload <sha256> [--dry-run]
  urlhaus.py tag <tag> [--limit N] [--dry-run]

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://urlhaus-api.abuse.ch/v1/"
LABEL = "URLhaus"


def post(path, form, dry_run=False):
    key = lc.optional_key("ABUSECH_AUTH_KEY", "URLHAUS_API_KEY")
    body = lc.request_json("POST", BASE + path, headers={"Auth-Key": key}, form=form,
                           dry_run=dry_run, ok_status=(200,), label=LABEL,
                           secrets=(key,), allow_empty=(404,))
    if str(body.get("query_status") or "").startswith("illegal"):
        return {"query_status": body.get("query_status"), "data": [], "note": f"{LABEL}: no result"}
    return body


def handler(args):
    if args.command == "url":
        out = post("url/", {"url": lc.need(args.value, "URL")}, args.dry_run)
    elif args.command == "host":
        host = lc.need(args.value, "host or IP")
        out = post("host/", {"host": host}, args.dry_run)
    elif args.command == "payload":
        out = post("payload/", {"sha256_hash": lc.normalize_hash(args.value)}, args.dry_run)
    elif args.command == "tag":
        out = post("tag/", {"tag": lc.need(args.tag, "tag")}, args.dry_run)
    else:  # pragma: no cover
        raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)

    if args.dry_run:
        return out

    # Normalise: url/payload return the record under a named key; host/tag return lists.
    limit = getattr(args, "limit", 0)
    for key in ("urls", "payloads"):
        if isinstance(out.get(key), list) and limit:
            out[key] = out[key][:limit]
    return out


def build_parser():
    p = argparse.ArgumentParser(prog="urlhaus.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("url", help="one URL: status, threat type, tags, payloads")
    a.add_argument("value")

    b = sub.add_parser("host", help="all URLs served by a host or IP")
    b.add_argument("value")
    b.add_argument("--limit", type=int, default=0)

    c = sub.add_parser("payload", help="payload record by SHA-256")
    c.add_argument("value")

    d = sub.add_parser("tag", help="URLs carrying a tag (e.g. emotet)")
    d.add_argument("tag")
    d.add_argument("--limit", type=int, default=0)

    for parser in (a, b, c, d):
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("urlhaus.py", __doc__, build_parser, handler)
