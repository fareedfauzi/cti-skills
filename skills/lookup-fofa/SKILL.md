---
name: lookup-fofa
description: Use when you need internet-wide asset search with FOFA's query language — favicon hashes, certificate fields, JARM, body/header strings and protocol+port combinations, for C2 hunting and infrastructure clustering. Retrieval only.
metadata:
  version: 1.0.0
  tags: [lookup, attack-surface, c2-hunting]
  api: fofa
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-fofa

Run **FOFA** queries. FOFA's query language covers favicon hashes, certificate fields, `ja3s`/`jarm`, body and header strings, and protocol+port pairs — a strong third engine when a hunting idea does not fit Shodan or Censys filters, and notably good on CN-space infrastructure.

Retrieval only: search and account-info endpoints only. No scan or refresh triggers.

## When to invoke

- Hunting C2 frameworks by favicon hash, certificate subject or default path
- Clustering infrastructure by a rare banner/body string
- Checking what is exposed on a specific port+protocol combination
- `/indicator-pivoting` or a hunting task needs an engine beyond Shodan/Censys

## Prerequisites

`FOFA_API_KEY` (API key, or `email:key` credentials). Free accounts get a small result cap and a limited credit pool — check quota with `my` before a session.

## How to invoke

```bash
# Account quota and remaining credits
python3 tools/clis/fofa.py my

# Product match
python3 tools/clis/fofa.py search 'app="Cobalt Strike"' --size 20

# Favicon hash pivot (MMH3)
python3 tools/clis/fofa.py search 'icon_hash="-123456789"' --size 20

# Certificate-field pivot
python3 tools/clis/fofa.py search 'cert="Cobalt Strike"' --size 20

# Body/header string
python3 tools/clis/fofa.py search 'body="/submit.php?id="' --size 20

# Protocol + port
python3 tools/clis/fofa.py search 'protocol="http" && port="50050"' --size 20

# More result fields (JARM, ja3s, hashes, product/version)
python3 tools/clis/fofa.py search 'app="Apache"' --fields rich --size 50
```

Queries are base64-encoded automatically (FOFA's `qbase64` requirement); `--page` for pagination, `--size` capped at 100.

`--dry-run` shows the composed request without spending a credit.

## Reading the response

| Field | Why it matters |
|---|---|
| `results[][]` | One row per asset. Field order follows the `fields` you requested. |
| `host` / `ip` / `port` | The asset. `host` may include scheme and non-standard port — parse before pivoting. |
| `cert` / `icon_hash` / `jarm` | The clustering key. A rare value shared by two hosts is the pivot. |
| `title` / `banner` / `header` | Framework defaults (`Cobalt Strike`, `Metasploit`) are the classic tell. |
| `as_number` / `as_organization` | Hosting context; useful for separating bulletproof from cloud. |
| `lastupdatetime` | When FOFA last saw it. Stale rows may be dead. |

## Interpretation rules

- FOFA results are **crawler observations** — a match is "this was visible", not "this is malicious". Pair every hunt with a family signature or a known-good baseline.
- Default page titles and default TLS certs are shared by thousands of benign installs (especially for Metasploit and generic panel software). Quantify before claiming a cluster.
- Free-account results are truncated; a low count may mean "quota", not "nothing exists".
- Do not paste third-party credentials, tokens or customer data into a query — the query string leaves your environment (encoded, not encrypted).

## Response format

```yaml
source: fofa
query: <the FOFA expression, as sent>
query_time: <ISO8601>
total: <n>
returned: <n>
assets:
  - host: <value>
    ip: <ip>
    port: <port>
    protocol: <proto>
    title: <text>
    server: <banner product>
    as_organization: <org>
    country: <country>
    icon_hash: <mmh3>
    jarm: <hash>
```

## Rate limits

Free tier: small result caps and a limited monthly credit pool; paid tiers raise both. Prefer narrow queries and `--size 20` while iterating, then widen once the query is right.

## Source reliability (Admiralty default)

**B2** for the observation ("this host exposes this banner"), **C3** for any inference that the host is malicious infrastructure. Clustering claims need noise-filtering first.

## Related skills

- `/lookup-shodan`, `/lookup-censys`, `/lookup-zoomeye`, `/lookup-netlas` — other scan engines; cross-engine confirmation is the strongest signal
- `/lookup-driftnet` — fingerprint pivots (favicon, JARM, JA4)
- `/indicator-pivoting` — scoring and shared-infrastructure suppression
- `/ip-investigation`, `/domain-investigation`

## See also

- Integration setup: `tools/integrations/fofa.md`
- CLI: `tools/clis/fofa.py`
- Query syntax: https://en.fofa.info/api
