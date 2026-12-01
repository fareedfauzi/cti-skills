#!/usr/bin/env python3
"""
indicator.py — offline indicator triage helper (stdlib only, no network).

Classifies, defangs/refangs, extracts and optionally de-duplicates indicators
from text. Every decision is printed with the reason, so the output can be
pasted into a report as the evidence for a classification call.

No network calls at all: this CLI is safe to run on any text, including
material you would not send to a third party.

Usage:
  indicator.py classify <value> [<value> ...]
  indicator.py refang <value>
  indicator.py defang <value>
  indicator.py extract < file-or-path>        # reads stdin when path omitted
  indicator.py split <file> --column <N>      # unique indicators from one CSV column
  indicator.py risk <value>                   # structural risk signals only, no reputation

Options:
  --json     machine-readable output (default is human-readable)
  --format   text|json  (alias of --json)

Exit codes: 0 success · 1 input error · 3 bad arguments
"""

import argparse
import ipaddress
import json
import os
import re
import sys

EXIT_OK = 0
EXIT_INPUT = 1
EXIT_ARGS = 3

# --- refang / defang -------------------------------------------------------

REFANG_RULES = [
    (r"\[\.\]", "."), (r"\(\.\)", "."), (r"\{\.\}", "."), (r"\s+\.\s+", "."),
    (r"\[:\]", ":"), (r"\(:\)", ":"),
    (r"\[@\]", "@"), (r"\(@\)", "@"),
    (r"\bhxxp(s?):", r"http\1:"), (r"\bh\*\*p(s?):", r"http\1:"),
    (r"\bmeow\s*:\s*//", "http://"),
    (r"\[//\]", "//"), (r"\[/\]", "/"),
    (r"\[dot\]", "."), (r"\(dot\)", "."), (r"\s+dot\s+", "."),
    (r"\[at\]", "@"), (r"\(at\)", "@"),
]

DEFANG_RULES = [
    (r"\.", "[.]"),
    (r"://", "[:]//"),
    (r"@", "[at]"),
]


def refang(value):
    out = str(value or "").strip()
    for pattern, replacement in REFANG_RULES:
        out = re.sub(pattern, replacement, out, flags=re.I)
    return out.strip(" .,;\"'()<>[]")


def defang(value):
    out = refang(value)  # normalise first, so defanging twice is idempotent
    out = out.replace("://", "\x00")
    out = out.replace(".", "[.]").replace("\x00", "[:]//").replace("@", "[at]")
    return out


# --- classification --------------------------------------------------------

HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+\.?$", re.I)
URL_RE = re.compile(r"^(https?|ftp)://", re.I)
EMAIL_RE = re.compile(r"^[^@\s]+@(?:[a-z0-9-]+\.)+[a-z]{2,}$", re.I)
JARM_RE = re.compile(r"^[0-9a-f]{62}$")
ASN_RE = re.compile(r"^(as)?\d{1,10}$", re.I)

# TLDs that are common in abuse but legal; used as a risk signal, never a verdict.
ABUSED_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "cfd", "icu", "buzz", "sbs",
               "rest", "monster", "quest", "cyou", "work", "click", "zip", "mov"}
# Second-level labels that look like brands but are free-hosting or dynamic DNS.
FREE_HOST_LABELS = {"duckdns.org", "no-ip.org", "ddns.net", "hopto.org", "zapto.org",
                    "sytes.net", "myftp.org", "3utilities.com", "bounceme.net",
                    "servebeer.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
                    "loca.lt", "web.app", "firebaseapp.com", "pages.dev", "workers.dev",
                    "vercel.app", "netlify.app", "herokuapp.com", "glitch.me",
                    "repl.co", "replit.app", "onrender.com", "openaiusercontent.com"}
SUSPICIOUS_WORDS = {"login", "signin", "verify", "secure", "update", "account", "invoice",
                    "payment", "support", "microsoft", "office365", "sharepoint", "docusign",
                    "dropbox", "wallet", "seed", "unlock", "restore", "billing", "auth"}
PAYLOAD_EXT = {".exe", ".dll", ".scr", ".js", ".jse", ".vbs", ".hta", ".iso", ".img",
               ".lnk", ".msi", ".ps1", ".bat", ".cmd", ".jar", ".7z", ".zip", ".rar",
               ".docm", ".xlsm", ".pptm", ".one", ".chm", ".zipx"}


def _ip_reason(value):
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    reasons = []
    if addr.is_private:
        reasons.append("private range (RFC1918/ULA) — not routable on the internet")
    if addr.is_loopback:
        reasons.append("loopback")
    if addr.is_link_local:
        reasons.append("link-local")
    if addr.is_multicast:
        reasons.append("multicast")
    if addr.is_reserved:
        reasons.append("reserved range")
    if addr.version == 6:
        reasons.append("IPv6")
    if not reasons:
        reasons.append("globally routable")
    return ", ".join(reasons)


def classify(value):
    """Return a dict {value, type, defanged, valid, notes[], risk{level, signals[]}}."""
    raw = str(value or "").strip()
    candidate = refang(raw)
    notes = []
    kind = "unknown"
    risk_signals = []

    parsed = urllib_split(candidate)

    if URL_RE.match(candidate):
        kind = "url"
        host = parsed.get("host", "")
        notes.append(f"host {host or '<unparsed>'}")
        if parsed.get("scheme", "").lower() == "http":
            risk_signals.append("plaintext http")
        if parsed.get("port") and parsed["port"] not in {"80", "443"}:
            risk_signals.append(f"non-standard port {parsed['port']}")
        path = parsed.get("path", "").lower()
        ext = os.path.splitext(path.split("?")[0])[1]
        if ext in PAYLOAD_EXT:
            risk_signals.append(f"payload extension {ext}")
        if len(candidate) > 512:
            risk_signals.append("very long URL (possible obfuscation)")
        base_notes = classify_host(host)
        risk_signals.extend(base_notes)
    elif EMAIL_RE.match(candidate):
        kind = "email"
        notes.append("email address — pivot on the domain, not the local part")
        risk_signals.extend(classify_host(candidate.split("@")[1]))
    elif _ip_reason(candidate):
        kind = "ip"
        notes.append(_ip_reason(candidate))
        try:
            addr = ipaddress.ip_address(candidate)
            if addr.is_private or addr.is_reserved or addr.is_loopback:
                risk_signals.append("non-routable — treat as internal/benign in triage")
        except ValueError:
            pass
    elif re.fullmatch(r"[A-Za-z0-9+/=_-]{16,}", candidate) and _looks_base64(candidate) \
            and not DOMAIN_RE.match(candidate):
        kind = "opaque"
        notes.append("opaque token — base64-like or random identifier, not a routable indicator")
    elif re.fullmatch(r"[a-fA-F0-9]+", candidate) and len(candidate) in HASH_LEN:
        kind = "hash"
        notes.append(f"{HASH_LEN[len(candidate)]} ({len(candidate)} hex chars)")
        if candidate != candidate.lower():
            risk_signals.append("uppercase hex — hashes should be lowercased before lookup")
        if len(candidate) == 32:
            risk_signals.append("md5 — weak identity, confirm with sha256 before attributing")
    elif JARM_RE.match(candidate):
        kind = "jarm"
        notes.append("JARM fingerprint (62 hex chars)")
    elif ASN_RE.match(candidate):
        kind = "asn"
        notes.append("autonomous system number")
    elif DOMAIN_RE.match(candidate):
        kind = "domain"
        risk_signals.extend(classify_host(candidate))
        if candidate.startswith("*."):
            notes.append("wildcard")
    else:
        notes.append("not a recognised indicator shape")

    level = "none"
    if len(risk_signals) >= 3:
        level = "high"
    elif risk_signals:
        level = "elevated"

    return {
        "input": raw,
        "refanged": candidate if candidate != raw else None,
        "type": kind,
        "defanged": defang(candidate),
        "valid": kind != "unknown",
        "notes": notes,
        "risk": {"level": level, "signals": risk_signals},
    }


def _looks_base64(value):
    if not re.fullmatch(r"[A-Za-z0-9+/=_-]+", value):
        return False
    has_digit = any(c.isdigit() for c in value)
    has_alpha = any(c.isalpha() for c in value)
    return has_digit and has_alpha


def urllib_split(url):
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url if URL_RE.match(url) else "http://" + url)
    except ValueError:
        return {}
    return {
        "scheme": parts.scheme,
        "host": (parts.hostname or "").lower(),
        "port": str(parts.port) if parts.port else "",
        "path": parts.path,
    }


def classify_host(host):
    """Structural risk signals for a hostname. Reputation is never inferred here."""
    host = str(host or "").lower().strip(".")
    signals = []
    if not host:
        return signals
    if _ip_reason(host):
        return signals
    tld = host.rsplit(".", 1)[-1]
    if tld in ABUSED_TLDS:
        signals.append(f"frequently-abused TLD .{tld}")
    for free in FREE_HOST_LABELS:
        if host == free or host.endswith("." + free):
            signals.append(f"free-hosting/dynamic-DNS parent {free}")
            break
    labels = host.split(".")
    if len(labels) >= 4:
        signals.append(f"{len(labels)} labels (deep subdomain nesting)")
    for label in labels:
        if label in SUSPICIOUS_WORDS:
            signals.append(f"lure word in label: {label}")
            break
    if re.search(r"\d{3,}", host):
        signals.append("long digit run in hostname")
    if "xn--" in host:
        signals.append("punycode label — check for homoglyph impersonation")
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        signals.append("bare IP as host")
    if len(host) > 40:
        signals.append("unusually long hostname")
    return signals


# --- extraction ------------------------------------------------------------

EXTRACT_PATTERNS = [
    ("url", re.compile(r"\b(?:https?|hxxps?|h\*\*ps?)://[^\s<>\"'\)\]]+", re.I)),
    ("email", re.compile(r"\b[^@\s<>\"']+@(?:[a-z0-9-]+\[?\.\]?)+[a-z]{2,}\b", re.I)),
    ("hash", re.compile(r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b")),
    ("ip", re.compile(r"\b(?:\d{1,3}\[?\.\]?){3}\d{1,3}\b")),
    ("domain", re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\[?\.\]?)+"
                          r"(?:com|net|org|io|ru|cn|info|biz|xyz|top|shop|site|online|"
                          r"club|live|app|dev|co|me|su|cc|ws|tk|ml|ga|cf|gq)\b", re.I)),
]
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def extract(text):
    found = []
    seen = set()

    def add(kind, raw):
        value = refang(raw)
        if kind == "ip" or IPV4_RE.match(value):
            try:
                ipaddress.ip_address(value)
            except ValueError:
                return
            kind = "ip"
        if value.lower() in seen:
            return
        seen.add(value.lower())
        found.append({"type": kind, "value": value, "defanged": defang(value)})

    for kind, pattern in EXTRACT_PATTERNS:
        for match in pattern.finditer(text):
            raw = match.group(0).rstrip(".,;:")
            if kind == "domain" and "@" in raw:
                continue
            add(kind, raw)

    # A host already reported inside a captured URL is the same artefact, not a
    # second indicator — keep the URL (more specific) and drop the bare host.
    url_blob = " ".join(row["value"].lower() for row in found if row["type"] == "url")
    if url_blob:
        found = [row for row in found
                 if row["type"] in {"url", "email", "hash"}
                 or row["value"].lower() not in url_blob]
    return found


# --- commands --------------------------------------------------------------

def cmd_classify(args):
    rows = [classify(v) for v in args.values]
    if args.json:
        return {"count": len(rows), "indicators": rows}
    lines = []
    for row in rows:
        lines.append(f"{row['input']}")
        lines.append(f"  type      {row['type']}" + ("  (invalid)" if not row["valid"] else ""))
        if row["refanged"]:
            lines.append(f"  refanged  {row['refanged']}")
        lines.append(f"  defanged  {row['defanged']}")
        for note in row["notes"]:
            lines.append(f"  note      {note}")
        if row["risk"]["signals"]:
            lines.append(f"  risk      {row['risk']['level']}")
            for signal in row["risk"]["signals"]:
                lines.append(f"            - {signal}")
        lines.append("")
    return "\n".join(lines).rstrip()


def cmd_refang(args):
    out = refang(args.value)
    return {"refanged": out, "type": classify(out)["type"]} if args.json else out


def cmd_defang(args):
    out = defang(args.value)
    return {"defanged": out} if args.json else out


def read_text(path):
    if path in (None, "-"):
        return sys.stdin.read()
    if not os.path.exists(path):
        raise SystemExit(f"error: no such file: {path}")
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def cmd_extract(args):
    text = read_text(args.path)
    rows = extract(text)
    if args.json:
        return {"count": len(rows), "indicators": rows}
    if not rows:
        return "no indicators found"
    by_type = {}
    for row in rows:
        by_type.setdefault(row["type"], []).append(row["defanged"])
    lines = []
    for kind in sorted(by_type):
        lines.append(f"{kind} ({len(by_type[kind])})")
        lines.extend(f"  {v}" for v in by_type[kind])
    return "\n".join(lines)


def cmd_split(args):
    text = read_text(args.path if args.path else "-")
    column = args.column
    values, seen = [], set()
    for index, line in enumerate(text.splitlines()):
        if not line.strip():
            continue
        cells = re.split(r"[,\t;]", line)
        if index == 0 and args.header and args.column is None:
            continue
        if column is not None:
            if column < 0 or column >= len(cells):
                continue
            cell = cells[column]
        else:
            cell = line
        cell = refang(cell)
        if cell.lower() in seen:
            continue
        seen.add(cell.lower())
        values.append(cell)
    if args.json:
        return {"count": len(values), "values": values,
                "classified": [classify(v)["type"] for v in values[:200]]}
    return "\n".join(values)


def cmd_risk(args):
    row = classify(args.value)
    if args.json:
        return row
    lines = [f"{row['input']}  →  {row['type']}  risk={row['risk']['level']}"]
    if not row["risk"]["signals"]:
        lines.append("  no structural risk signals (not a reputation verdict)")
    for signal in row["risk"]["signals"]:
        lines.append(f"  - {signal}")
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="indicator.py", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command")

    a = sub.add_parser("classify", help="type + structural risk for each indicator")
    a.add_argument("values", nargs="+")

    b = sub.add_parser("refang", help="restore a defanged indicator")
    b.add_argument("value")

    c = sub.add_parser("defang", help="make an indicator safe to paste")
    c.add_argument("value")

    d = sub.add_parser("extract", help="pull indicators out of text")
    d.add_argument("path", nargs="?", default="-")

    e = sub.add_parser("split", help="unique indicators from a file or one CSV column")
    e.add_argument("path", nargs="?", default="-")
    e.add_argument("--column", type=int, default=None)
    e.add_argument("--header", action="store_true", help="skip the first row")

    f = sub.add_parser("risk", help="structural risk signals for one indicator")
    f.add_argument("value")

    for sub_parser in (a, b, c, d, e, f):
        sub_parser.add_argument("--json", "--format", dest="json", action="store_true")
    return parser


COMMANDS = {
    "classify": cmd_classify, "refang": cmd_refang, "defang": cmd_defang,
    "extract": cmd_extract, "split": cmd_split, "risk": cmd_risk,
}


def main():
    parser = build_parser()
    args = parser.parse_args()
    handler = COMMANDS.get(args.command)
    if handler is None:
        parser.print_help(sys.stderr)
        return EXIT_ARGS
    try:
        result = handler(args)
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    if isinstance(result, (dict, list)):
        print(json.dumps(result, indent=2))
    else:
        print(result)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
