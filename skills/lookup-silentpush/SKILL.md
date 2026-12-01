---
name: lookup-silentpush
description: Use when you need historical scan, passive-DNS and WHOIS enrichment for a domain, IPv4 or IPv6 — Silent Push adds lookalike hunting and infrastructure history beyond current DNS. Retrieval only; passive endpoints only.
metadata:
  version: 1.0.0
  tags: [lookup, passive-dns, infrastructure]
  api: silentpush
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-silentpush

Query **Silent Push** passive data: enrichment records, domain info (WHOIS, nameservers, first/last seen) and passive DNS lookups per record type. Useful for establishing a domain's history and for finding lookalike infrastructure.

Retrieval only: passive endpoints only. Live-scan, screenshot-on-demand, monitor creation and submission endpoints are deliberately not wired — those are active operations with their own authorisation requirements.

## When to invoke

- You need a domain's WHOIS/nameserver history rather than its current WHOIS
- You want passive-DNS records by type (A, MX, TXT, NS, PTR)
- You are hunting lookalike domains around a brand
- `/domain-investigation`, `/indicator-pivoting` needs an independent history source

## Prerequisites

`SILENT_PUSH_API_KEY`, sent in the `X-API-KEY` header. Free tier is limited; enrichment calls are the cheapest useful verb.

## How to invoke

```bash
# Enrichment record
python3 tools/clis/silentpush.py enrich domain bad.example
python3 tools/clis/silentpush.py enrich ipv4 203.0.113.10
python3 tools/clis/silentpush.py enrich ipv6 2001:db8::1

# Domain info: WHOIS, NS, first/last seen
python3 tools/clis/silentpush.py domaininfo bad.example

# Passive DNS by record type
python3 tools/clis/silentpush.py padns a bad.example
python3 tools/clis/silentpush.py padns mx bad.example
python3 tools/clis/silentpush.py padns any bad.example

# Domain search
python3 tools/clis/silentpush.py search 'bad.example' --limit 25
```

`--dry-run` shows the request and redacted header without sending.

## Reading the response

| Field | Why it matters |
|---|---|
| `first_seen` / `last_seen` | The timeline. Most of the source's value is here. |
| `whois` / `registrar` / `nameservers` | Registration and hosting churn. |
| `a`/`aaaa`/`mx`/`ns`/`txt` records | Resolution and mail history; TXT often reveals verification tokens. |
| `ip` / `asn` / `organization` | Hosting context. |
| Response `_rate_limits` | Remaining quota — the CLI surfaces provider rate headers when present. |

## Interpretation rules

- Historical records include parked, sinkholed and legitimately recycled infrastructure. Never date an incident from a `first_seen` alone.
- A lookalike domain is not malicious until it resolves to attacker infrastructure or shows a lure; name similarity is a lead, not a finding.
- Passive DNS cannot see behind a CDN; a shared Cloudflare edge IP tells you nothing about the origin.
- Absence of records means "not observed by this source".

## Response format

```yaml
source: silentpush
indicator: <domain|ipv4|ipv6>
query_time: <ISO8601>
first_seen: <date>
last_seen: <date>
registrar: <name or null>
nameservers: [<list>]
records:
  - type: <A|MX|TXT|NS|PTR>
    value: <record>
    first_seen: <date>
    last_seen: <date>
```

## Rate limits

Free tier has a modest daily credit allowance; `search` and repeated `padns any` calls burn it fastest. Start with `enrich`, widen to `padns` for specific record types.

## Source reliability (Admiralty default)

**B2** for historical observation records. **C3** when the claim depends on registration churn or name similarity alone.

## Related skills

- `/lookup-validin`, `/lookup-driftnet`, `/lookup-dnsdumpster` — alternative history/DNS sources
- `/lookup-commoncrawl-wayback` — content history
- `/indicator-pivoting` — cluster scoring after the pivots are collected
- `/domain-investigation`

## See also

- Integration setup: `tools/integrations/silentpush.md`
- CLI: `tools/clis/silentpush.py`
- Docs: https://docs.silentpush.com/
