---
name: lookup-zoomeye
description: Use when you need cyberspace host/service search from a second non-Western engine — ZoomEye by IP, domain or its own query syntax, useful for CN-space infrastructure and for cross-confirming Shodan/FOFA findings. Retrieval only.
metadata:
  version: 1.0.0
  tags: [lookup, attack-surface, reconnaissance]
  api: zoomeye
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-zoomeye

Run **ZoomEye** queries. Same job as Shodan/Censys/FOFA with a different crawl — its value is coverage of Chinese and Asia-Pacific address space, plus an independent second opinion on any fingerprint.

Retrieval only: no scan, honeypot or submission endpoints.

## When to invoke

- Shodan and Censys both miss infrastructure you suspect is Asia-hosted
- You want a second engine to confirm a C2-hunting match
- You need services on a specific IP or hosts under a domain, quickly
- `/ip-investigation`, `/domain-investigation` needs exposure context

## Prerequisites

`ZOOMEYE_API_KEY`, sent in the `API-KEY` header. Free accounts get a small monthly result quota.

## How to invoke

```bash
# Raw ZoomEye query
python3 tools/clis/zoomeye.py search 'port:50050' --page-size 20
python3 tools/clis/zoomeye.py search 'app:"Cobalt Strike"'
python3 tools/clis/zoomeye.py search 'iconhash:"<mmh3>"'

# Convenience wrappers
python3 tools/clis/zoomeye.py ip 203.0.113.10
python3 tools/clis/zoomeye.py domain bad.example
```

`--page` and `--page-size` (max 100) control pagination.

`--dry-run` shows the POST body and redacted header without sending.

## Reading the response

| Field | Why it matters |
|---|---|
| `matches[]` | One record per service observation. |
| `portinfo.app` / `portinfo.product` | Service identification. |
| `portinfo.banner` | Raw banner — the empirical evidence. |
| `geoinfo.country` / `asn` | Hosting context. |
| `update_time` | Recency; ZoomEye data can lag. |
| `ssl.cert` | Certificate details for clustering. |

## Interpretation rules

- Same caveat as every scan engine: **observation, not verdict**. Default panels and default certs are shared by benign installs by the thousand.
- ZoomEye's crawl cadence differs from Shodan's; disagreement between engines usually means one crawled before a change. Check timestamps before concluding anything.
- Free-tier quotas truncate results — a single page may not be the whole population.
- Honeypots are present in all scan datasets. A suspiciously perfect match (exact C2 banner, odd geolocation, no supporting behaviour) deserves suspicion.

## Response format

```yaml
source: zoomeye
query: <expression>
query_time: <ISO8601>
total: <n>
matches:
  - ip: <ip>
    port: <port>
    app: <product>
    banner: <truncated>
    country: <country>
    asn: <number>
    update_time: <date>
```

## Rate limits

Free: limited monthly quota and reduced result counts. Paid tiers raise both. Keep `--page-size` modest while iterating on a query.

## Source reliability (Admiralty default)

**B2** for the observation; **C3** for infrastructure-attribution inferences. Cross-engine agreement raises this to **B2** for the *existence* claim.

## Related skills

- `/lookup-shodan`, `/lookup-censys`, `/lookup-fofa`, `/lookup-netlas` — parallel engines
- `/lookup-driftnet` — fingerprint-level pivots
- `/indicator-pivoting` — cluster scoring
- `/ip-investigation`, `/domain-investigation`

## See also

- Integration setup: `tools/integrations/zoomeye.md`
- CLI: `tools/clis/zoomeye.py`
- Docs: https://www.zoomeye.ai/doc
