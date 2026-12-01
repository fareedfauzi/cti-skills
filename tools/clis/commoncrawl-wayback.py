#!/usr/bin/env python3
"""
commoncrawl-wayback.py — Common Crawl + Wayback Machine CLI (stdlib only, no key).

Two free web-archive corpora, one CLI, because the analyst question is the
same: "what did this host serve, and when".

  * Common Crawl — the full crawled corpus index (since 2008). Good for
    phishing-kit fingerprints and for finding redirect/payload paths that the
    live site no longer exposes.
  * Wayback Machine — per-URL capture history. Good for dating a defacement,
    catching a taken-down phishing page, or recovering a payload URL.

Both are public and need no API key. Please be polite: `--limit` is capped and
the Wayback CDX endpoint is rate limited by Internet Archive.

RETRIEVAL ONLY: no capture requests (Save Page Now), no WARC downloads.

Usage:
  commoncrawl-wayback.py cc-index <url-or-pattern> [--index CC-MAIN-2025-05] [--limit N] [--dry-run]
  commoncrawl-wayback.py cc-collections [--dry-run]
  commoncrawl-wayback.py wayback <url> [--from YYYYMMDD] [--to YYYYMMDD] [--limit N] [--dry-run]
  commoncrawl-wayback.py available <url> [--dry-run]

Exit codes: 0 success · 1 network/API error · 3 bad arguments
"""

import argparse
import json
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

CC_COLLINFO = "https://index.commoncrawl.org/collinfo.json"
CC_INDEX = "https://index.commoncrawl.org/{index}-index"
WAYBACK_CDX = "https://web.archive.org/cdx/search/cdx"
WAYBACK_AVAIL = "https://archive.org/wayback/available"
LABEL = "Common Crawl / Wayback"


def cc_index_url(pattern, index, limit, dry_run):
    params = {"url": pattern, "output": "json", "limit": max(1, min(limit, 500))}
    return lc.request_json("GET", CC_INDEX.format(index=index), params=params,
                           dry_run=dry_run, ok_status=(200,), label=LABEL,
                           allow_empty=(404, 400))


def parse_ndjson(text):
    """The CC index returns newline-delimited JSON; return rows as a list."""
    rows = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


def handler(args):
    if args.command == "cc-collections":
        out = lc.request_json("GET", CC_COLLINFO, dry_run=args.dry_run, label=LABEL)
        if args.dry_run or not isinstance(out, list):
            return out
        return {"_total": len(out), "collections": out[:15]}

    if args.command == "cc-index":
        pattern = lc.need(args.value, "url or pattern")
        index = args.index
        if not args.dry_run and not index:
            latest = lc.request_json("GET", CC_COLLINFO, label=LABEL)
            if isinstance(latest, list) and latest:
                index = str(latest[0].get("id") or "CC-MAIN-2025-05")
        index = index or "CC-MAIN-2025-05"
        out = cc_index_url(pattern, index, args.limit, args.dry_run)
        if args.dry_run:
            return out
        if "text" in out:
            rows = parse_ndjson(out["text"])
            return {"index": index, "_returned": len(rows), "pages": rows[:args.limit]}
        return {"index": index, **out}

    if args.command in {"wayback", "available"}:
        url = lc.need(args.value, "URL")
        if not lc.looks_like_url(url) and not lc.looks_like_domain(url):
            raise lc.ApiError("expected an http(s) URL or a bare domain", code=lc.EXIT_ARGS)
        if args.command == "available":
            return lc.request_json("GET", WAYBACK_AVAIL, params={"url": url},
                                   dry_run=args.dry_run, label=LABEL, allow_empty=(404,))
        params = {
            "url": url,
            "output": "json",
            "limit": max(1, min(args.limit, 500)),
            "collapse": "digest",
            "filter": "statuscode:200",
        }
        if args.date_from:
            params["from"] = args.date_from
        if args.date_to:
            params["to"] = args.date_to
        out = lc.request_json("GET", WAYBACK_CDX, params=params, dry_run=args.dry_run,
                              label=LABEL, allow_empty=(404,))
        if args.dry_run:
            return out
        if "text" in out or isinstance(out, list):
            rows = parse_ndjson(out.get("text", "")) if isinstance(out, dict) else out
            header = rows[0] if rows and isinstance(rows[0], list) else []
            body = rows[1:] if header else rows
            return {"url": url, "_returned": len(body),
                    "fields": header, "captures": body[:args.limit]}
        return out

    raise lc.ApiError(f"unknown command {args.command}", code=lc.EXIT_ARGS)


def build_parser():
    p = argparse.ArgumentParser(prog="commoncrawl-wayback.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("cc-index", help="Common Crawl index lookup by URL or url pattern")
    a.add_argument("value")
    a.add_argument("--index", default="", help="collection id, e.g. CC-MAIN-2025-05 (default: latest)")
    a.add_argument("--limit", type=int, default=50)

    b = sub.add_parser("cc-collections", help="available Common Crawl collections")

    c = sub.add_parser("wayback", help="Wayback capture history for a URL")
    c.add_argument("value")
    c.add_argument("--from", dest="date_from", default="")
    c.add_argument("--to", dest="date_to", default="")
    c.add_argument("--limit", type=int, default=50)

    d = sub.add_parser("available", help="closest Wayback snapshot to now for a URL")
    d.add_argument("value")

    for parser in sub.choices.values():
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("commoncrawl-wayback.py", __doc__, build_parser, handler)
