#!/usr/bin/env python3
"""
kaspersky-tip.py — Kaspersky Threat Intelligence Portal (OpenTIP) CLI.

OpenTIP exposes Kaspersky's verdict on a hash/ip/domain/url plus related
objects, TTPs, actors and downloaded/accessed URLs — useful as an
independent second opinion, especially on non-Western malware families.

RETRIEVAL ONLY: no file submission, no sandbox detonation.

Auth: `KASPERSKY_TIP_API_KEY`, sent as `Authorization: Bearer`.

Usage:
  kaspersky-tip.py lookup <value> [--type hash|ip|domain|url] [--count N] [--dry-run]
  kaspersky-tip.py search <keyword> [--count N] [--dry-run]

`lookup` infers the type from the value when --type is omitted.

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://tip.kaspersky.com/api"
LABEL = "Kaspersky TIP"

SECTIONS = {
    "hash": ["Zone", "RelatedObjects", "FileGeneralInfo", "DetectionsInfo", "FileDownloadedFromUrls",
             "FileAccessedUrls", "FileStartedObjects", "TTPs", "Actors", "Software", "Industries"],
    "domain": ["Zone", "RelatedObjects", "DomainGeneralInfo", "FilesAccessed", "FilesDownloaded",
               "Whois", "TTPs", "Actors", "Software", "Industries"],
    "ip": ["Zone", "RelatedObjects", "IpGeneralInfo", "FilesAccessed", "FilesDownloaded",
           "Whois", "TTPs", "Actors", "Software", "Industries"],
    "url": ["Zone", "RelatedObjects", "UrlGeneralInfo", "FilesDownloaded", "TTPs", "Actors"],
}


def call(method, path, *, params=None, json_body=None, dry_run=False):
    key = lc.optional_key("KASPERSKY_TIP_API_KEY")
    return lc.request_json(method, BASE + path, headers={"Authorization": f"Bearer {key}"},
                           params=params, json_body=json_body, dry_run=dry_run,
                           ok_status=(200, 201), label=LABEL, secrets=(key,), allow_empty=(404,))


def handler(args):
    if args.command == "search":
        body = {"query": lc.need(args.keyword, "keyword"), "skip": 0, "count": args.count}
        return call("POST", "/search", json_body=body, dry_run=args.dry_run)

    value = lc.need(args.value, "indicator")
    kind = args.type or lc.classify_indicator(value)
    if kind in {"jarm", "email", "unknown"}:
        raise lc.ApiError(
            f"cannot infer a TIP indicator type for {value!r}; pass --type hash|ip|domain|url",
            code=lc.EXIT_ARGS)
    quoted = urllib.parse.quote(value, safe="") if kind == "url" else value
    params = {"count": args.count, "sections": ",".join(SECTIONS[kind])}
    return call("GET", f"/{kind}/{quoted}", params=params, dry_run=args.dry_run)


def build_parser():
    p = argparse.ArgumentParser(prog="kaspersky-tip.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("lookup", help="Kaspersky verdict and related objects for one indicator")
    a.add_argument("value")
    a.add_argument("--type", choices=["hash", "ip", "domain", "url"], default="")

    b = sub.add_parser("search", help="TIP reporting search (articles, dark web, vulnerabilities)")
    b.add_argument("keyword")

    for parser in (a, b):
        parser.add_argument("--count", type=int, default=20)
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("kaspersky-tip.py", __doc__, build_parser, handler)
