#!/usr/bin/env python3
"""
_lookup_common.py — shared stdlib plumbing for cti-skills lookup CLIs.

Private module (leading underscore): not a CLI and not an integration. Every
`tools/clis/<name>.py` that ships Python-only imports it from the same
directory, so a lookup CLI stays a thin description of one provider's
endpoints while behaviour stays identical across the pack:

  * exit codes   0 success · 1 network/API error · 2 missing API key · 3 bad arguments
  * --dry-run    prints method, URL, redacted headers and body, exits 0, sends nothing
  * auth         key read from the environment only, never from argv
  * secrets      the key is masked in dry-run output and scrubbed from error text
  * output       one JSON object on stdout, human warnings on stderr
  * passive      read-only verbs only; no submit/upload/scan helpers exist here

Nothing in this module writes, uploads, or scans.
"""

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

EXIT_OK = 0
EXIT_HTTP = 1
EXIT_KEY = 2
EXIT_ARGS = 3

USER_AGENT = "cti-skills/2.1 (+https://github.com/Liberty91LTD/cti-skills)"

_SECRET_PARAM_RE = re.compile(r"(apikey|api_key|key|token|auth|Auth-Key|auth_key)=([^&\s]+)", re.I)


class ApiError(Exception):
    """Raised for HTTP and transport failures. Carries the exit code to use."""

    def __init__(self, message, code=EXIT_HTTP, status=None, body=None):
        super().__init__(message)
        self.code = code
        self.status = status
        self.body = body


# ---------- keys ----------

def env_key(*names):
    """Return the first non-empty environment variable among `names`."""
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def require_key(*names):
    """Return the key, or raise ApiError(exit 2) naming the variables to set."""
    value = env_key(*names)
    if not value:
        raise ApiError(
            "missing API key — set " + " or ".join(names) + " (scripts/setup.sh does this for you)",
            code=EXIT_KEY,
        )
    return value


def optional_key(*names):
    return env_key(*names)


# ---------- redaction ----------

def mask(value, keep=4):
    if not value:
        return "<unset>"
    value = str(value)
    if len(value) <= keep:
        return "<redacted>"
    return value[:keep] + "…<redacted>"


def scrub(text, *secrets):
    out = str(text or "")
    for secret in secrets:
        if secret:
            out = out.replace(secret, "<redacted>")
    return _SECRET_PARAM_RE.sub(lambda m: m.group(1) + "=<redacted>", out)


def safe_headers(headers, secret_headers=("apikey", "api-key", "x-api-key", "auth-key", "authorization")):
    out = {}
    for name, value in (headers or {}).items():
        out[name] = "<redacted>" if name.lower() in secret_headers else value
    return out


# ---------- HTTP ----------

def request_json(method, url, *, headers=None, params=None, json_body=None, form=None,
                 timeout=25, dry_run=False, ok_status=(200,), label="request",
                 secrets=(), allow_empty=()):
    """Perform one read-only HTTP request and return parsed JSON.

    allow_empty: status codes that mean "no record" — returned as
    {"data": [], "note": "<label>: no record"} rather than an error.
    """
    params = {k: v for k, v in (params or {}).items() if v not in (None, "")}
    form = {k: v for k, v in (form or {}).items() if v not in (None, "")}
    query = urllib.parse.urlencode(params, doseq=True)
    full_url = url + (("&" if "?" in url else "?") + query if query else "")

    hdrs = {"Accept": "application/json", "User-Agent": USER_AGENT}
    hdrs.update(headers or {})

    body = None
    if json_body is not None:
        body = json.dumps(json_body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    elif form:
        body = urllib.parse.urlencode(form).encode()
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")

    if dry_run:
        return {
            "dry_run": True,
            "method": method,
            "url": scrub(full_url, *secrets),
            "headers": safe_headers(hdrs),
            "body": json_body if json_body is not None else (form or None),
        }

    req = urllib.request.Request(full_url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            raw = resp.read()
            rate = {k: v for k, v in resp.headers.items()
                    if k.lower().startswith(("x-ratelimit", "x-requests-remaining", "retry-after"))}
    except urllib.error.HTTPError as exc:
        status = exc.code
        raw = exc.read() if hasattr(exc, "read") else b""
        text = scrub(raw.decode("utf-8", "replace")[:600], *secrets)
        if status in allow_empty:
            return {"data": [], "note": f"{label}: no record (HTTP {status})"}
        hint = {
            400: "invalid or non-routable input",
            401: "unauthorized — check the API key",
            403: "forbidden — key scope, plan, or entitlement",
            404: "not found",
            429: "rate limited or quota exhausted",
        }.get(status, "request failed")
        raise ApiError(f"{label}: {hint} (HTTP {status}) {text}".strip(), status=status, body=text)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ApiError(f"{label}: transport error — {scrub(exc, *secrets)}")

    if status not in ok_status:
        text = scrub(raw.decode("utf-8", "replace")[:600], *secrets)
        raise ApiError(f"{label}: unexpected HTTP {status} {text}".strip(), status=status, body=text)

    text = raw.decode("utf-8", "replace")
    if not text.strip():
        return {"data": [], "note": f"{label}: empty response"}
    try:
        payload = json.loads(text)
    except ValueError:
        return {"text": scrub(text[:8000], *secrets)}
    if rate:
        if isinstance(payload, dict):
            payload.setdefault("_rate_limits", rate)
        else:
            payload = {"data": payload, "_rate_limits": rate}
    return payload


# ---------- argument helpers ----------

def add_dry_run(parser):
    parser.add_argument("--dry-run", action="store_true",
                        help="print the HTTP request that would be made and exit 0 without sending it")
    return parser


def normalize_hash(value):
    value = str(value or "").strip().lower()
    if not re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128}", value):
        raise ApiError(f"not a hash: {value!r} (expected md5/sha1/sha256/sha512 hex)", code=EXIT_ARGS)
    return value


def looks_like_ip(value):
    value = str(value or "").strip()
    if value.count(":") >= 2 and re.fullmatch(r"[0-9a-fA-F:.]+", value):
        return True
    parts = value.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$", re.I)


def looks_like_domain(value):
    value = str(value or "").strip().strip(".").lower()
    return bool(DOMAIN_RE.match(value)) and not looks_like_ip(value)


def looks_like_url(value):
    return bool(re.match(r"^https?://", str(value or "").strip(), re.I))


def classify_indicator(value):
    """Return one of: ip, domain, url, hash, email, jarm, unknown."""
    value = str(value or "").strip()
    if looks_like_url(value):
        return "url"
    if re.fullmatch(r"[a-fA-F0-9]{64}", value) and re.fullmatch(r"[a-f0-9]{62}", value.lower()) is None:
        return "hash"
    if looks_like_ip(value):
        return "ip"
    if "@" in value and "." in value.split("@")[-1]:
        return "email"
    if re.fullmatch(r"[a-fA-F0-9]{62}", value):
        return "jarm"
    if looks_like_domain(value):
        return "domain"
    return "unknown"


def need(value, what="argument"):
    if not str(value or "").strip():
        raise ApiError(f"missing {what}", code=EXIT_ARGS)
    return str(value).strip()


# ---------- driver ----------

def run(prog, description, build_parser, handler):
    """Standard entry point. handler(args) returns a dict to print as JSON."""
    parser = build_parser()
    args = parser.parse_args()
    if getattr(args, "command", None) is None:
        parser.print_help(sys.stderr)
        sys.exit(EXIT_ARGS)
    try:
        result = handler(args)
    except ApiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        if exc.code == EXIT_ARGS:
            parser.print_usage(sys.stderr)
        sys.exit(exc.code)
    if result is None:
        result = {"ok": True}
    print(json.dumps(result, indent=2, sort_keys=False, default=str))
    sys.exit(EXIT_OK)


def with_dry_run(parser, func, *args, **kwargs):
    """Convenience: pass dry_run through to request_json from argparse namespace."""
    kwargs.setdefault("dry_run", False)
    return func(*args, **kwargs)
