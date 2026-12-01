---
name: lookup-threatcluster
description: Use when you need to know whether an indicator is already contextualised in reporting — ThreatCluster reverse lookup returns the clusters and campaigns that mention an IP, domain, hash or URL. Retrieval only; costs 1 credit per lookup.
metadata:
  version: 1.0.0
  tags: [lookup, threat-intel, clustering]
  api: threatcluster
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-threatcluster

Query **ThreatCluster** reverse lookups. The question it answers is narrower than a reputation service and often more useful: *has anyone already written about this indicator, and in which campaign context?*

Retrieval only: read endpoints only.

## When to invoke

- An IOC looks interesting and you want existing context before writing anything
- You need to link an indicator to a named cluster/campaign
- You are triaging a batch and want a cheap "is this already known" gate
- `/indicator-pivoting`, `/campaign-tracking` needs cluster references

## Prerequisites

`THREATCLUSTER_API_KEY` (`X-API-Key` header). Two budget facts that change how you use it:

- **1 credit per lookup**; Free plans get ~100 credits/day.
- Free keys see a **7-day window**. Older records return HTTP 403 `lookback_exceeded` — that is an entitlement message, not an error in your query.

Run `me` first if you are about to loop.

## How to invoke

```bash
# Plan, scopes, remaining credits — costs no credit
python3 tools/clis/threatcluster.py me

# Reverse lookup (1 credit). Type is inferred; override with --type
python3 tools/clis/threatcluster.py lookup bad.example
python3 tools/clis/threatcluster.py lookup 203.0.113.10 --type ip
python3 tools/clis/threatcluster.py lookup <sha256> --type hash
python3 tools/clis/threatcluster.py lookup 'http://bad.example/a.exe' --type url
```

`--dry-run` shows the request without spending a credit.

## Reading the response

| Field | Why it matters |
|---|---|
| `clusters[]` | The campaigns/reporting groups that mention the indicator. |
| `cluster.title` / `summary` | Human-readable context — often the fastest route to a citation. |
| `cluster.entities` | Other indicators in the same cluster → immediate pivot set. |
| `first_seen` / `last_seen` | Whether the context is current. |
| `credits_remaining` (from `me`) | Budget check before a batch. |

## Interpretation rules

- A cluster link means **co-reporting**, not proven common control. Two indicators in one cluster may simply have appeared in the same article.
- `lookback_exceeded` (403) means the record is outside your plan's window. Report it as an entitlement limit; do not retry in a loop.
- Absence of a cluster is common for fresh infrastructure and says nothing about maliciousness.
- Entity lists are a starting pivot set, not a verified cluster — run them through `/indicator-pivoting` scoring.

## Response format

```yaml
source: threatcluster
indicator: <value>
query_time: <ISO8601>
found: <true|false>
clusters:
  - id: <id>
    title: <text>
    summary: <text>
    first_seen: <date>
    last_seen: <date>
    entities: [<indicators>]
credits_remaining: <n>
```

## Rate limits

Credit-metered (see `me`). Free tier: ~100 credits/day and a 7-day lookback window. Never loop `lookup` over a large list without checking the budget first.

## Source reliability (Admiralty default)

**B2** that reporting exists and mentions the indicator; **C3** for any inference that the indicators in one cluster share an operator.

## Related skills

- `/lookup-pulsedive` — indicator-to-threat association from a different corpus
- `/lookup-otx` — community pulses
- `/campaign-tracking`, `/indicator-pivoting` — use clusters as pivot seeds
- `/ip-investigation`, `/domain-investigation`, `/hash-investigation`

## See also

- Integration setup: `tools/integrations/threatcluster.md`
- CLI: `tools/clis/threatcluster.py`
- Site: https://threatcluster.io/
