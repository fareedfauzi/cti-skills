#!/usr/bin/env python3
"""
fofa.py — FOFA asset-search CLI (stdlib only).

FOFA indexes internet-facing assets with its own query language (host, cert,
icon_hash, ja3s, jarm, body, header fields). Useful for C2-hunting queries
that Shodan or Censys do not cover as well.

RETRIEVAL ONLY: FOFA's refresh/scan endpoints are intentionally not wired.

Auth: `FOFA_API_KEY` (email:key credentials also accepted).

Usage:
  fofa.py search <query> [--size N] [--page N] [--fields minimal|rich] [--dry-run]
  fofa.py my [--dry-run]

Query examples:
  'app="Cobalt Strike"'                      product match
  'icon_hash="-123456789"'                   favicon MMH3
  'cert="Cobalt Strike"'                     certificate subject/issuer
  'protocol="http" && port="50050"'          banner/port combination

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import base64
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://fofa.info/api/v1"
LABEL = "FOFA"

MINIMAL = ("host,ip,port,protocol,domain,title,server,country,region,city,"
           "as_number,as_organization,base_protocol")
RICH = MINIMAL + (",os,product,product_version,status_code,jarm,ja3s,icon_hash,"
                  "header_hash,banner_hash,cname,lastupdatetime")


def handler(args):
    key = lc.optional_key("FOFA_API_KEY")
    if args.command == "my":
        return lc.request_json("GET", BASE + "/info/my", params={"key": key},
                               dry_run=args.dry_run, label=LABEL, secrets=(key,))
    query = lc.need(args.query, "query")
    if len(query) > 2000:
        raise lc.ApiError("query longer than FOFA's 2000-character limit", code=lc.EXIT_ARGS)
    fields = RICH if args.fields == "rich" else MINIMAL
    params = {
        "key": key,
        "qbase64": base64.b64encode(query.encode()).decode(),
        "size": max(1, min(args.size, 100)),
        "page": max(1, args.page),
        "fields": fields,
    }
    return lc.request_json("GET", BASE + "/search/all", params=params,
                           dry_run=args.dry_run, label=LABEL, secrets=(key,))


def build_parser():
    p = argparse.ArgumentParser(prog="fofa.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("search", help="run one FOFA query")
    a.add_argument("query")
    a.add_argument("--size", type=int, default=20, help="1-100 results per page")
    a.add_argument("--page", type=int, default=1)
    a.add_argument("--fields", choices=["minimal", "rich"], default="minimal")

    b = sub.add_parser("my", help="account quota and remaining API credits")

    for parser in (a, b):
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("fofa.py", __doc__, build_parser, handler)
