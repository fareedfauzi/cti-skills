#!/usr/bin/env python3
"""Pivot noise check.

Screens candidate pivot values before they enter a graph or a block list: resolvers,
certificate-authority plumbing, sandbox and reporting platforms, CDN edges, URL
shorteners, truncated placeholder strings, private address space and generic search
terms. Each rejected value comes back with the reason and the pivot that would work.

Standard library only. No network.

Usage
  python3 scripts/pivot_check.py 8.8.8.8 evil.example cdn.cloudflare.net
  python3 scripts/pivot_check.py --input values.json --json
  printf '%s\n' "1.1.1.1" "x.example" | python3 scripts/pivot_check.py

Input (JSON): {"values": ["1.1.1.1", {"value": "x", "type": "domain"}]}

Exit codes
  0  check ran
  1  --fail-on-noise was passed and at least one value is noise
  3  bad arguments or unreadable input
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

EXIT_OK = 0
EXIT_NOISE = 1
EXIT_ARGS = 3

PUBLIC_RESOLVERS = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "64.6.64.6", "64.6.65.6", "84.200.69.80",
    "84.200.70.40", "77.88.8.8", "77.88.8.1", "94.140.14.14", "94.140.15.15",
    "185.228.168.9", "76.76.2.0", "45.90.28.0", "9.9.9.10", "1.1.1.2",
}

CA_AND_CERT_DOMAINS = {
    "digicert.com", "sectigo.com", "usertrust.com", "globalsign.com",
    "entrust.net", "identrust.com", "letsencrypt.org", "comodoca.com",
    "godaddy.com", "amazontrust.com", "certum.pl", "quovadisglobal.com",
    "swisssign.com", "securetrust.com", "thawte.com", "verisign.com",
    "ocsp", "crl", "crt", "pki", "ca.",
}

REPORTING_AND_SANDBOX = {
    "virustotal.com", "urlscan.io", "hybrid-analysis.com", "any.run", "tria.ge",
    "app.any.run", "joesandbox.com", "joe sandbox", "malwarebazaar.abuse.ch",
    "threatfox.abuse.ch", "otx.alienvault.com", "abuseipdb.com", "censys.io",
    "search.censys.io", "shodan.io", "fofa.info", "zoomeye.org", "netlas.io",
    "securitytrails.com", "crt.sh", "greynoise.io", "spamhaus.org",
    "shadowserver.org", "bazaar.abuse.ch", "urlhaus.abuse.ch", "pulsedive.com",
    "threatbook.com", "intelx.io", "haveibeenpwned.com", "leakix.net",
    "scamalytics.com", "ipinfo.io", "viewdns.info", "dnsdumpster.com",
}

SHARED_PLATFORM_DOMAINS = {
    "cloudflare.com", "cloudflare.net", "akamaiedge.net", "akamaitechnologies.com",
    "fastly.net", "amazonaws.com", "azureedge.net", "googleusercontent.com",
    "cloudfront.net", "azurewebsites.net", "digitalocean.com", "herokuapp.com",
    "netlify.app", "vercel.app", "github.io", "pages.dev", "workers.dev",
    "blogspot.com", "wordpress.com", "wixsite.com", "shopify.com", "myshopify.com",
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "web.app", "firebaseapp.com",
}

GENERIC_SEARCH_TERMS = {
    "login", "admin", "index", "default", "test", "error", "apache", "nginx",
    "cpanel", "webmail", "dashboard", "welcome", "forbidden", "unauthorized",
    "it works", "iis windows server", "untitled", "home", "portal", "phpmyadmin",
}

PLACEHOLDER_VALUES = {
    "", "-", "--", "n/a", "na", "none", "null", "nil", "unknown", "undefined",
    "0.0.0.0", "127.0.0.1", "::1", "::", "redacted", "not available",
    "no result", "not found", "false", "true", "0", "127.0.0.1:80",
}

TRUNCATION_RE = re.compile(r"(?:\.\.\.|…|\[\.\.\.\]|<truncated>|truncated)$", re.I)
TEMPLATE_RE = re.compile(r"^\s*(?:\{\{|\$\{|%[sd]|x{3,}|<[^>]+>)", re.I)
HASH_RE = re.compile(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$|^[a-f0-9]{128}$", re.I)
JARM_RE = re.compile(r"^[a-f0-9]{62}$", re.I)
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def infer_type(value: str) -> str:
    v = value.strip()
    if IPV4_RE.match(v):
        return "ip"
    if ":" in v and not v.startswith("http") and len(v) > 6:
        try:
            ipaddress.IPv6Address(v)
            return "ipv6"
        except ValueError:
            pass
    if HASH_RE.match(v):
        return "hash"
    if JARM_RE.match(v):
        return "jarm"
    if re.match(r"^https?://", v, re.I):
        return "url"
    if "." in v and " " not in v and not TEMPLATE_RE.match(v):
        return "domain"
    return "term"


def host_of(value: str) -> str:
    v = value.strip().lower()
    v = re.sub(r"^https?://", "", v)
    return v.split("/")[0].split(":")[0].rstrip(".")


def matches_suffix(host: str, entries: set[str]) -> str:
    for entry in entries:
        if host == entry or host.endswith("." + entry) or entry in host:
            return entry
    return ""


def check(value: str, vtype: str | None = None) -> dict:
    raw = str(value or "").strip()
    kind = (vtype or infer_type(raw)).lower()
    low = raw.lower()

    def out(verdict: str, reason: str, alternative: str = "") -> dict:
        return {
            "value": raw,
            "type": kind,
            "verdict": verdict,
            "reason": reason,
            "alternative": alternative,
        }

    if low in PLACEHOLDER_VALUES or TEMPLATE_RE.match(raw):
        return out(
            "skip",
            "placeholder or template value",
            "provider returned a placeholder or a truncated field: re-query the source",
        )
    if TRUNCATION_RE.search(raw):
        kind = "truncated"
        return out(
            "skip",
            "value is visibly truncated",
            "re-query for the full field before pivoting on a prefix",
        )
    if len(raw) < 4:
        return out(
            "skip",
            "value too short to be discriminating",
            "require at least 4 characters; short tokens match everything",
        )

    host = host_of(raw) if kind in {"domain", "url"} else ""

    if kind == "ip":
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            return out("skip", "not a valid IP address", "re-check formatting")
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            return out(
                "skip",
                "private, loopback or reserved address space",
                "these appear in every internal log: pivot on the external peer instead",
            )
        if addr.is_multicast or raw in PUBLIC_RESOLVERS:
            return out(
                "skip",
                "public resolver or multicast address",
                "resolvers appear as the resolver, not the destination: use the queried FQDN",
            )
        return out("pivot", "routable address", "")

    if kind == "ipv6":
        return out(
            "review",
            "IPv6 pivot",
            "different address per connection is normal: pivot on the /64 prefix, not the address",
        )

    if kind in {"domain", "url"}:
        if host in PUBLIC_RESOLVERS:
            return out("skip", "public resolver address", "use the queried FQDN")
        hit = matches_suffix(host, REPORTING_AND_SANDBOX)
        if hit:
            return out(
                "skip",
                f"reporting or sandbox platform ({hit})",
                "these hosts are where evidence is published, not where activity happens",
            )
        if any(seg in host for seg in ("ocsp.", "crl.", "ca.", "pki.")) or matches_suffix(host, CA_AND_CERT_DOMAINS):
            return out(
                "skip",
                "certificate-authority plumbing (OCSP/CRL/CA host)",
                "CA infrastructure appears with every certificate: pivot on the certificate issuer "
                "plus subject pair, never on the CA host",
            )
        hit = matches_suffix(host, SHARED_PLATFORM_DOMAINS)
        if hit:
            return out(
                "review",
                f"shared platform or CDN edge ({hit})",
                "hunt at the specific hostname or URI path; do not block or cluster at the "
                "platform apex",
            )
        if kind == "domain" and low in GENERIC_SEARCH_TERMS:
            return out(
                "skip",
                "generic search term",
                "refine with a distinctive string (body hash, favicon hash, certificate subject)",
            )
        if kind == "domain" and low.count(".") == 0:
            return out("review", "single-label host", "internal hostname or search term: confirm scope")
        return out("pivot", "specific hostname", "")

    if kind == "hash":
        if len(set(low)) <= 2:
            return out(
                "skip",
                "degenerate hash value (padding or test string)",
                "empty-file, padded or placeholder hash: not evidence",
            )
        return out("pivot", "hash", "hash pivots are exact; note the algorithm from the length")

    if kind == "jarm":
        return out(
            "review",
            "JARM fingerprint",
            "shared by design across a server build: corroborate with certificate or content before "
            "clustering, and never block on it",
        )

    if low in GENERIC_SEARCH_TERMS:
        return out(
            "skip",
            "generic search term",
            "matches millions of hosts: add a second signal (product, port, title fragment)",
        )
    return out("review", "unclassified value", "confirm the type before pivoting")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="pivot_check.py", description="Screen pivot values for noise and blast radius."
    )
    ap.add_argument("values", nargs="*", help="values to check")
    ap.add_argument("--input", help="JSON file with a 'values' list (default: stdin if piped)")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    ap.add_argument("--fail-on-noise", action="store_true", help="exit 1 if any value is skipped")
    args = ap.parse_args(argv)

    items: list[tuple[str, str | None]] = [(v, None) for v in args.values]
    if args.input:
        try:
            payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ARGS
        for item in payload.get("values", payload if isinstance(payload, list) else []):
            if isinstance(item, dict):
                items.append((str(item.get("value", "")), item.get("type")))
            else:
                items.append((str(item), None))
    elif not items and not sys.stdin.isatty():
        for line in sys.stdin.read().splitlines():
            if line.strip():
                items.append((line.strip(), None))

    if not items:
        print("error: nothing to check", file=sys.stderr)
        return EXIT_ARGS

    results = [check(v, t) for v, t in items]
    skipped = [r for r in results if r["verdict"] == "skip"]
    review = [r for r in results if r["verdict"] == "review"]
    pivot = [r for r in results if r["verdict"] == "pivot"]

    if args.json:
        print(
            json.dumps(
                {
                    "summary": {
                        "checked": len(results),
                        "pivot": len(pivot),
                        "review": len(review),
                        "skip": len(skipped),
                    },
                    "results": results,
                },
                indent=2,
            )
        )
    else:
        print(f"Pivot noise check — {len(results)} value(s)\n")
        for r in results:
            mark = {"pivot": "PIVOT ", "review": "REVIEW", "skip": "SKIP  "}[r["verdict"]]
            print(f"  {mark}  {r['value']}  ({r['type']})")
            print(f"          {r['reason']}")
            if r["alternative"]:
                print(f"          -> {r['alternative']}")
        print(f"\n  {len(pivot)} pivot · {len(review)} review · {len(skipped)} skip")
        if skipped:
            print("  Skipped values are why so many hunts return 'thousands of results'.")
    if args.fail_on_noise and skipped:
        return EXIT_NOISE
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
