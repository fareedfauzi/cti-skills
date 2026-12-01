#!/usr/bin/env python3
"""
triage.py — Hatching Triage sandbox CLI (stdlib only, no install).

Triage is a sandbox with a public corpus: submit-free retrieval of an
existing report by sample ID or hash. This CLI reads reports; it never
submits a sample.

Auth: `TRIAGE_API_KEY`, sent as `Authorization: Bearer`.

Usage:
  triage.py report <sample-id> [--dry-run]
  triage.py search <hash> [--dry-run]
  triage.py profile <sample-id> [--dry-run]

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://api.tria.ge/v0"
LABEL = "Triage"


def call(method, path, *, json_body=None, dry_run=False):
    key = lc.optional_key("TRIAGE_API_KEY")
    return lc.request_json(method, BASE + path, headers={"Authorization": f"Bearer {key}"},
                           json_body=json_body, dry_run=dry_run, ok_status=(200, 201),
                           label=LABEL, secrets=(key,), allow_empty=(404,))


def handler(args):
    if args.command == "report":
        out = call("GET", f"/samples/{lc.need(args.sample_id, 'sample id')}/overview",
                   dry_run=args.dry_run)
    elif args.command == "profile":
        out = call("GET", f"/samples/{lc.need(args.sample_id, 'sample id')}/profile",
                   dry_run=args.dry_run)
    elif args.command == "search":
        digest = lc.normalize_hash(args.value)
        algo = {32: "md5", 40: "sha1", 64: "sha256"}[len(digest)]
        out = call("POST", "/search", json_body={"query": f"{algo}:{digest}"},
                   dry_run=args.dry_run)
    else:  # pragma: no cover
        raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)
    return out


def build_parser():
    p = argparse.ArgumentParser(prog="triage.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("report", help="overview report for a Triage sample id (e.g. 240101-abc123)")
    a.add_argument("sample_id")

    b = sub.add_parser("profile", help="static profile for a Triage sample id")
    b.add_argument("sample_id")

    c = sub.add_parser("search", help="find reports for a md5/sha1/sha256")
    c.add_argument("value")

    for parser in (a, b, c):
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("triage.py", __doc__, build_parser, handler)
