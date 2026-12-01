#!/usr/bin/env python3
"""
threatfox.py — abuse.ch ThreatFox CLI (stdlib only, no install).

ThreatFox is abuse.ch's IOC-sharing platform: malware C2 URLs/domains/IPs,
payload delivery URLs, and their malware family labels.

This CLI is RETRIEVAL ONLY. It has no submit, upload or report verbs.

Auth: `ABUSECH_AUTH_KEY` (one abuse.ch Auth-Key works for ThreatFox, URLhaus,
MalwareBazaar and YARAify). Sent in the `Auth-Key` header, never in argv.

Usage:
  threatfox.py ioc <value> [--days N] [--dry-run]
  threatfox.py malware <family> [--days N] [--dry-run]
  threatfox.py tag <tag> [--days N] [--dry-run]
  threatfox.py recent [--days N] [--dry-run]
  threatfox.py malware-list [--dry-run]

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

API = "https://threatfox-api.abuse.ch/api/v1/"
LABEL = "ThreatFox"
NO_RESULT = {"query_status": "no_result", "data": []}


def post(payload, dry_run=False):
    key = lc.optional_key("ABUSECH_AUTH_KEY", "THREATFOX_API_KEY")
    body = lc.request_json("POST", API, headers={"Auth-Key": key}, json_body=payload,
                           dry_run=dry_run, ok_status=(200, 201, 202), label=LABEL,
                           secrets=(key,), allow_empty=(404,))
    status = str(body.get("query_status") or "")
    if status.startswith("illegal") or status in {"no_results", "no_result"}:
        return {"query_status": status, "data": [], "note": f"{LABEL}: {status or 'no result'}"}
    if body.get("query_status") == "unauthorized" or "unauthorized" in json_text(body):
        raise lc.ApiError(f"{LABEL}: unauthorized — set ABUSECH_AUTH_KEY", status=401)
    return body


def json_text(obj):
    import json
    return json.dumps(obj).lower()


def days_arg(values):
    if values is not None:
        if not 1 <= values <= 365:
            raise lc.ApiError("--days must be between 1 and 365", code=lc.EXIT_ARGS)
        return values
    return None


def handler(args):
    if args.command == "ioc":
        payload = {"query": "search_ioc", "search_term": lc.need(args.value, "indicator")}
        # search_ioc has no documented day filter; the API ignores unknown keys.
    elif args.command == "malware":
        payload = {"query": "malwareinfo", "malware": lc.need(args.family, "malware family")}
    elif args.command == "tag":
        payload = {"query": "taginfo", "tag": lc.need(args.tag, "tag")}
    elif args.command == "recent":
        payload = {"query": "get_iocs", "days": days_arg(args.days) or 1}
    elif args.command == "malware-list":
        payload = {"query": "malware_list"}
    else:  # pragma: no cover - argparse enforces the choices
        raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)

    body = post(payload, dry_run=args.dry_run)
    if args.dry_run:
        return body

    limit = args.limit
    data = body.get("data")
    if isinstance(data, list) and limit:
        body["data"] = data[:limit]
        body["_returned"] = len(body["data"])
        body["_total"] = len(data)
    body["_query"] = payload.get("query")
    return body


def build_parser():
    p = argparse.ArgumentParser(prog="threatfox.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("ioc", help="search one IOC (ip, domain, url; md5/sha1/sha256 also accepted)")
    a.add_argument("value")
    a.add_argument("--limit", type=int, default=0, help="cap returned rows (0 = all)")

    b = sub.add_parser("malware", help="all IOCs for one malware family label, e.g. Cobalt Strike")
    b.add_argument("family")
    b.add_argument("--limit", type=int, default=0)

    c = sub.add_parser("tag", help="IOCs carrying a tag")
    c.add_argument("tag")
    c.add_argument("--limit", type=int, default=0)

    d = sub.add_parser("recent", help="IOCs added in the last N days")
    d.add_argument("--days", type=int, default=1)
    d.add_argument("--limit", type=int, default=0)

    e = sub.add_parser("malware-list", help="malware families ThreatFox tracks")
    e.add_argument("--limit", type=int, default=0)

    for parser in (a, b, c, d, e):
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("threatfox.py", __doc__, build_parser, handler)
