#!/usr/bin/env python3
"""
driftnet.py — Driftnet internet-wide scan CLI (stdlib only).

Driftnet keeps historical scan data (protocol banners, favicons, JARM, JA4,
certificates, WHOIS, reverse DNS) and can answer "what else matches this
fingerprint". It is a pivoting engine, not a reputation service.

RETRIEVAL ONLY: on-demand scan, monitor and mutation endpoints are not wired.

Auth: `DRIFTNET_API_TOKEN`, sent as `Authorization: Bearer`.

Usage:
  driftnet.py query <dataset> <value> [--page N] [--type auto|ip|cidr|domain|hash|ja4|jarm|murmur3] [--dry-run]

Datasets: protocols, protocol_body, ports, ipports, domains, fdns, mx, txt, rdns,
          domain_whois, domain_reverse, ip_whois, ip_pwhois, rwhois, routes,
          ip_rdns, ip_reverse, ct, favicons, ja4, ja4t, jarm

Exit codes: 0 success · 1 network/API error · 2 missing key · 3 bad arguments
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _lookup_common as lc  # noqa: E402

BASE = "https://api.driftnet.io/v1"
LABEL = "Driftnet"

DATASETS = {
    "protocols": "/scan/protocols",
    "protocol_body": "/scan/protocols/body",
    "ports": "/scan/ports",
    "ipports": "/scan/ipports",
    "domains": "/scan/domains",
    "fdns": "/domain/fdns",
    "mx": "/domain/mx",
    "txt": "/domain/txt",
    "rdns": "/domain/rdns",
    "domain_whois": "/domain/whois",
    "domain_reverse": "/domain/reverse",
    "ip_whois": "/ip/whois",
    "ip_pwhois": "/ip/pwhois",
    "rwhois": "/ip/rwhois",
    "routes": "/ip/routes",
    "ip_rdns": "/ip/rdns",
    "ip_reverse": "/ip/reverse",
    "ct": "/ct/log",
    "favicons": "/scan/favicons",
    "ja4": "/scan/ja4scan",
    "ja4t": "/scan/ja4tscan",
    "jarm": "/scan/jarm",
}
# Datasets whose records are historical by nature; no most_recent flag is sent.
HISTORICAL = {"domain_whois", "ip_whois", "ip_pwhois", "routes", "rwhois",
              "domain_reverse", "ip_reverse"}
IP_DATASETS = {"/scan/protocols", "/scan/ports", "/scan/ipports", "/domain/fdns",
               "/domain/rdns", "/ip/whois", "/ip/pwhois", "/ip/rwhois", "/ip/rdns",
               "/ip/routes", "/scan/ja4scan", "/scan/ja4tscan", "/scan/jarm"}
HOST_DATASETS = {"/domain/whois", "/domain/fdns", "/domain/mx", "/domain/txt", "/scan/domains"}


def handler(args):
    dataset = lc.need(args.dataset, "dataset").lower()
    path = DATASETS.get(dataset)
    if not path:
        raise lc.ApiError("unknown dataset; choose from " + ", ".join(sorted(DATASETS)),
                          code=lc.EXIT_ARGS)
    value = lc.need(args.value, "value")
    page = max(0, min(args.page, 99))
    params = {"page": page}
    if dataset not in HISTORICAL:
        params["most_recent"] = "true"

    qtype = (args.type or "auto").lower()
    if path in HOST_DATASETS and (qtype in {"auto", "domain"}):
        params["domain" if path == "/domain/whois" else "host"] = value
        if path == "/domain/whois":
            params["apex_domain"] = "true"
    elif path in IP_DATASETS and (qtype in {"ip", "cidr"} or qtype == "auto"):
        params["ip"] = value
    elif path == "/scan/favicons" and qtype in {"md5", "sha1", "sha256", "murmur3"}:
        params[qtype] = value
    elif path in {"/scan/ja4scan", "/scan/ja4tscan", "/scan/jarm"} and qtype in {"ja4", "ja4t", "jarm", "hash"}:
        params["hash"] = value
    elif path in {"/domain/reverse", "/ip/reverse"}:
        params["phrase"] = value
    else:
        params["expression"] = f'"{value}"'

    key = lc.optional_key("DRIFTNET_API_TOKEN")
    return lc.request_json("GET", BASE + path, headers={"Authorization": f"Bearer {key}"},
                           params=params, dry_run=args.dry_run, ok_status=(200,),
                           label=LABEL, secrets=(key,), allow_empty=(204, 404))


def build_parser():
    p = argparse.ArgumentParser(prog="driftnet.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")
    a = sub.add_parser("query", help="query one dataset for a value or expression")
    a.add_argument("dataset")
    a.add_argument("value")
    a.add_argument("--page", type=int, default=0)
    a.add_argument("--type", default="auto",
                   choices=["auto", "ip", "cidr", "domain", "hash", "ja4", "ja4t",
                            "jarm", "murmur3", "md5", "sha1", "sha256"])
    lc.add_dry_run(a)
    return p


if __name__ == "__main__":
    lc.run("driftnet.py", __doc__, build_parser, handler)
