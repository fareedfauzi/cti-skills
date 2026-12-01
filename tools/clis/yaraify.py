#!/usr/bin/env python3
"""
yaraify.py — abuse.ch YARAify CLI (stdlib only, no install).

YARAify runs community YARA rules against samples. Use it to answer "does a
known rule already catch this hash, and what does that rule look for?".

RETRIEVAL ONLY: no rule upload, no file submission, no re-scan.

Auth: `ABUSECH_AUTH_KEY` (abuse.ch Auth-Key), sent in the `Auth-Key` header.

Usage:
  yaraify.py hash <hash> [--dry-run]
  yaraify.py imphash <imphash> [--dry-run]
  yaraify.py rule <rule-name> [--dry-run]
  yaraify.py clamav <clamav-signature> [--dry-run]

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

API = "https://yaraify-api.abuse.ch/api/v1/"
LABEL = "YARAify"


def post(payload, dry_run=False):
    key = lc.optional_key("ABUSECH_AUTH_KEY", "YARAIFY_API_KEY")
    body = lc.request_json("POST", API, headers={"Auth-Key": key}, json_body=payload,
                           dry_run=dry_run, ok_status=(200,), label=LABEL,
                           secrets=(key,), allow_empty=(404,))
    status = str(body.get("query_status") or "")
    if status.startswith("illegal") or status in {"no_results", "hash_not_found"}:
        return {"query_status": status, "data": [], "note": f"{LABEL}: {status}"}
    return body


def handler(args):
    if args.command == "hash":
        payload = {"query": "lookup_hash", "search_term": lc.normalize_hash(args.value)}
    elif args.command == "imphash":
        payload = {"query": "lookup_imphash", "search_term": lc.need(args.value, "imphash").lower()}
    elif args.command == "rule":
        payload = {"query": "get_yara_rule", "rule_name": lc.need(args.rule, "rule name")}
    elif args.command == "clamav":
        payload = {"query": "lookup_clamav", "search_term": lc.need(args.signature, "ClamAV signature")}
    else:  # pragma: no cover
        raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)
    return post(payload, args.dry_run)


def build_parser():
    p = argparse.ArgumentParser(prog="yaraify.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("hash", help="which YARAify rules match this hash")
    a.add_argument("value")

    b = sub.add_parser("imphash", help="samples sharing an imphash")
    b.add_argument("value")

    c = sub.add_parser("rule", help="fetch one rule's source and metadata")
    c.add_argument("rule")

    d = sub.add_parser("clamav", help="samples matching a ClamAV signature")
    d.add_argument("signature")

    for parser in (a, b, c, d):
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("yaraify.py", __doc__, build_parser, handler)
