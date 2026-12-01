---
name: lookup-pulsedive
description: Use when you need a risk-scored indicator view that links indicators to threats, feeds and other indicators — Pulsedive's risk score, contributing attributes and threat associations in one call. Retrieval only.
metadata:
  version: 1.0.0
  tags: [lookup, threat-intel, reputation]
  api: pulsedive
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-pulsedive

Query **Pulsedive** — an indicator-centric platform that scores risk from attributes and links each indicator to threats, feeds and related indicators. Useful as a cheap, quota-friendly first look before spending VirusTotal calls.

Retrieval only. The CLI exposes read endpoints only; Pulsedive's analyze/submit paths are not wired.

## When to invoke

- You need a risk score plus the **reasons** behind it, not just a detection count
- You want threat associations (which campaigns/threats an indicator belongs to)
- You are enriching a batch and want low-cost coverage
- `/ip-investigation`, `/domain-investigation`, `/url-investigation` needs a quick first pass

## Prerequisites

`PULSEDIVE_API_KEY` (optional on the free tier, strongly recommended — anonymous calls are heavily throttled).

## How to invoke

```bash
# Risk score, attributes, threats, feeds
python3 tools/clis/pulsedive.py indicator 203.0.113.10
python3 tools/clis/pulsedive.py indicator bad.example

# Cached appraisal only — cheapest; use inside loops
python3 tools/clis/pulsedive.py indicator 203.0.113.10 --lazy

# Drop verbose fields for a compact view
python3 tools/clis/pulsedive.py indicator bad.example --summary

# Search indicators/threats
python3 tools/clis/pulsedive.py explore 'threat=Cobalt Strike' --limit 25
python3 tools/clis/pulsedive.py explore 'risk=high and type=domain' --limit 25

# Threat profile
python3 tools/clis/pulsedive.py threat "Cobalt Strike"
```

`--dry-run` shows the composed query string with the key redacted.

## Reading the response

| Field | Why it matters |
|---|---|
| `risk` | `high` / `medium` / `low` / `none` — a summary of attributes, not a verdict. |
| `riskfactors[]` | **The important field.** Each factor is a named reason (`recently observed`, `c2`, `phishing`, …). |
| `threats[]` | Named threats/campaigns the indicator is linked to. |
| `feeds[]` | Which feeds listed it — provenance for the claim. |
| `attributes` | Passive-DNS-like context: ports, protocols, certs. |
| `properties.references` | Links to reporting. |
| `retired` | Indicator considered no longer active. Useful for closing leads. |

## Interpretation rules

- Risk factors are **aggregated from feeds**, so a single feed listing produces `high`. Check `feeds[]` for breadth before treating the score as strong.
- `threats[]` associations are clusters, not attribution. Never write "attributed to X" because Pulsedive links an indicator to a threat.
- `retired: true` is a useful negative result — record it, and note the date.
- Pulsedive is a secondary aggregator: prefer the underlying feed or vendor for the primary citation when one is named.

## Response format

```yaml
source: pulsedive
indicator: <value>
query_time: <ISO8601>
risk: <high|medium|low|none>
riskfactors: [<factor names>]
threats: [<names>]
feeds: [<names>]
attributes:
  ports: [<list>]
  protocols: [<list>]
retired: <true|false>
related: [<indicators>]
```

## Rate limits

Anonymous calls are throttled hard and risk-tiered; with a key, per-day limits apply and `--lazy` avoids queueing a fresh appraisal. Use `--lazy` in any loop over more than a handful of indicators.

## Source reliability (Admiralty default)

**B2** for the feed provenance, **C2/C3** for the risk score itself — it is an aggregate, and aggregates inherit the weakest feed. Always cite the named feed, not "Pulsedive says high".

## Related skills

- `/lookup-virustotal`, `/lookup-otx` — vendor and community corroboration
- `/lookup-threatfox`, `/lookup-urlhaus` — infrastructure provenance for the same indicator
- `/multi-provider-indicator-enrichment` — where this fits in a parallel batch
- `/ip-investigation`, `/domain-investigation`, `/url-investigation`

## See also

- Integration setup: `tools/integrations/pulsedive.md`
- CLI: `tools/clis/pulsedive.py`
- API docs: https://pulsedive.com/api/
