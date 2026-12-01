#!/usr/bin/env python3
"""
threatbook.py — ThreatBook (微步在线) community API CLI (stdlib only).

ThreatBook's community endpoints give judgements, tags, ports/banners,
certificates and ASN context, with strong coverage of Chinese-language
reporting and CN-hosted infrastructure.

RETRIEVAL ONLY: community lookup endpoints only; no scene/submit APIs.

Auth: `THREATBOOK_API_KEY`, sent as the `apikey` query parameter (never logged).

Usage:
  threatbook.py ip <ip> [--dry-run]
  threatbook.py domain <domain> [--dry-run]

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://api.threatbook.io/v1/community"
LABEL = "ThreatBook"


def handler(args):
    key = lc.optional_key("THREATBOOK_API_KEY")
    if not key:
        raise lc.ApiError("missing API key — set THREATBOOK_API_KEY", code=lc.EXIT_KEY)
    kind = args.command
    value = lc.need(args.value, kind)
    out = lc.request_json("POST", f"{BASE}/{kind}",
                          params={"apikey": key, "resource": value},
                          dry_run=args.dry_run, ok_status=(200,), label=LABEL,
                          secrets=(key,), allow_empty=(404,))
    if args.dry_run:
        return out
    code = out.get("response_code")
    if code not in (None, 200, 0) or str(out.get("msg", "Success")).lower() not in {"success", "ok"}:
        raise lc.ApiError(f"{LABEL}: provider error — {out.get('msg') or code}")
    return out


def build_parser():
    p = argparse.ArgumentParser(prog="threatbook.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("ip", help="IP reputation, tags, ports and ASN context")
    a.add_argument("value")

    b = sub.add_parser("domain", help="domain judgement and resolution history")
    b.add_argument("value")

    for parser in (a, b):
        lc.add_dry_run(parser)
    return p


if __name__ == "__main__":
    lc.run("threatbook.py", __doc__, build_parser, handler)
