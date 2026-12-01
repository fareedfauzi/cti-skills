---
name: lookup-validin
description: Use when you need historical DNS, certificate, WHOIS or crawl records for a domain, IP or hash — Validin keeps the timeline that current-DNS tools miss, and provides pivots between record types. Retrieval only.
metadata:
  version: 1.0.0
  tags: [lookup, passive-dns, infrastructure]
  api: validin
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-validin

Query **Validin** — historical passive DNS, certificate and crawl records, with pivots between them. Use it when the question is *"what did this infrastructure look like before, and what else shared that record"* rather than *"is it malicious"*.

Retrieval only: no scan, no crawl trigger, no submission.

## When to invoke

- A domain's current DNS is parked or dead and you need its earlier resolutions
- You want subdomains and certificates without touching the target
- You need pivots: other domains on the same IP, same cert, same favicon
- `/domain-investigation`, `/ip-investigation`, `/indicator-pivoting` needs history

## Prerequisites

`VALIDIN_API_KEY`, sent as a bearer token. Query cost varies by endpoint — reputation and pivot calls are cheap, large history calls are not.

## How to invoke

```bash
# Reputation/quick view (cheapest starting point)
python3 tools/clis/validin.py domain bad.example
python3 tools/clis/validin.py ip 203.0.113.10

# Historical DNS records
python3 tools/clis/validin.py domain bad.example --kind dns-history
python3 tools/clis/validin.py ip 203.0.113.10 --kind dns-history

# Subdomains, certificates
python3 tools/clis/validin.py domain bad.example --kind subdomains
python3 tools/clis/validin.py domain bad.example --kind certificates

# Registration history (registrar/WHOIS over time)
python3 tools/clis/validin.py domain bad.example --kind registration-history

# Pivot records
python3 tools/clis/validin.py domain bad.example --kind pivots
python3 tools/clis/validin.py ip 203.0.113.10 --kind pivots
python3 tools/clis/validin.py hash <sha256> --kind pivots

# Threat-group summary and indicator list
python3 tools/clis/validin.py group <group-name> --kind summary
python3 tools/clis/validin.py group <group-name> --kind indicators
```

Valid `--kind` values differ per asset type; pass an invalid one and the CLI lists the allowed set (exit **3**) rather than guessing.

`--dry-run` shows the allowlisted GET path without sending.

## Reading the response

| Field | Why it matters |
|---|---|
| `first_seen` / `last_seen` per record | When the infrastructure was actually used. This is the whole point of the source. |
| A/AAAA/MX/TXT history | Fast-flux, mail infrastructure and verification-token changes. |
| Certificate subject/issuer/SAN + serial | Certificate pivots survive IP churn far better than IPs. |
| Registration history | Registrar and registrant churn — a strong clustering signal. |
| Pivot sets | The candidate cluster; score it before believing it. |
| Crawl history | What the page actually served, with timestamps. |

## Interpretation rules

- Historical records include **parking, sinkholes and legitimately-recycled** IPs. An IP that once hosted C2 may now be a customer VPN endpoint.
- Shared certificates (Cloudflare, cPanel, Let's Encrypt default) prove nothing. Filter before clustering — see `/indicator-pivoting` for the weaken-shared-signals step.
- Registration changes are not malicious by themselves; privacy-by-default registrars churn constantly.
- A missing dimension is not evidence. Absence of a pivot means "not seen here".

## Response format

```yaml
source: validin
indicator: <value>
indicator_type: <domain|ip|hash|group>
kind: <record type>
query_time: <ISO8601>
records:
  - value: <record value>
    first_seen: <date>
    last_seen: <date>
    extra: <type-specific>
pivots: [<values>]
```

## Rate limits

Per-key credit accounting: history endpoints return many records per call. Start with `reputation`/`pivots`, and only widen to `crawl-history` or full `dns-history` when the narrow view is insufficient.

## Source reliability (Admiralty default)

**B2** for records themselves (passive observation of real traffic). Grade the *interpretation* lower — **C3** — when a claim depends on a shared certificate, a recycled IP, or a pivot set that has not been noise-filtered.

## Related skills

- `/lookup-silentpush`, `/lookup-driftnet`, `/lookup-dnsdumpster` — alternative historical/scan sources
- `/lookup-commoncrawl-wayback` — page-content history to complement DNS history
- `/indicator-pivoting` — how to score and weaken pivot signals
- `/domain-investigation`, `/ip-investigation`

## See also

- Integration setup: `tools/integrations/validin.md`
- CLI: `tools/clis/validin.py`
- Docs: https://docs.validin.com/
