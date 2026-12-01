---
name: lookup-triage
description: Use when you need sandbox behaviour for a known sample — Hatching Triage reports with process trees, network callbacks, MITRE mapping and config extraction by sample id or hash. Retrieval only; never submits a sample.
metadata:
  version: 1.0.0
  tags: [lookup, sandbox, malware]
  api: triage
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-triage

Query **Hatching Triage**, a sandbox with a large public report corpus. Retrieval only: this skill reads existing reports and never submits, re-runs or detonates anything.

## When to invoke

- You have a hash and need behavioural evidence (callbacks, dropped files, persistence)
- You need the family config extracted by Triage (`family`, `C2`, keys)
- You want a second sandbox opinion alongside `/lookup-hybrid-analysis`
- `/malware-analysis` or `/hash-investigation` needs behaviour, not just metadata

## Prerequisites

`TRIAGE_API_KEY`, sent as a bearer token. Free accounts see public reports; some reports require a paid tier. Missing key → exit **2**.

## How to invoke

```bash
# Behavioural overview for a Triage sample id (e.g. 240101-abc1234)
python3 tools/clis/triage.py report 240101-abc1234

# Static profile for the same sample
python3 tools/clis/triage.py profile 240101-abc1234

# Find public reports for a hash
python3 tools/clis/triage.py search <md5|sha1|sha256>
```

`search` maps hash length to the right algorithm (`md5:` / `sha1:` / `sha256:`) automatically.

`--dry-run` shows the request and redacted headers without sending.

## Reading the response

| Field | Why it matters |
|---|---|
| `analysis.score` | Triage's own severity score. A prioritisation hint, not a verdict. |
| `targets[].score` / `signatures` | Which behaviours fired, with severity. |
| `analysis.network` | Callbacks — the C2 candidates. Feed to `/indicator-classification`, then `/lookup-threatfox`. |
| `analysis.extracted` / config | Family config, keys, campaign ids. Highest-value field when present. |
| `analysis.family` / `analysis.tags` | Family label as Triage named it. |
| `analysis.processes` | Execution chain — parent/child, injected processes, LOLBins. |
| `reports[]` (search verb) | Which sample ids exist; pick the newest complete one. |

## Interpretation rules

- A sandbox report describes **one run in one environment**. Evasive samples return a near-empty report; absence of behaviour is not absence of capability.
- Triage scores track the sandbox's signature set, not the actor's intent.
- Extracted C2 endpoints are the strongest pivot in the report. Confirm them against a second source before publishing infrastructure claims.
- Reports can be old. Check the report's own timestamp before calling activity current.

## Response format

```yaml
source: triage
indicator: <sample-id|hash>
query_time: <ISO8601>
sample_id: <id>
sha256: <hash>
score: <0-10>
family: <name or null>
tags: [<list>]
signatures: [<list>]
network:
  domains: [<list>]
  ips: [<list>]
  urls: [<list>]
processes: [<truncated tree>]
extracted_config: <object or null>
```

## Rate limits

Triage applies per-account quotas and some report sections are tier-gated. `search` before `report` if you are unsure the sample exists.

## Source reliability (Admiralty default)

**B2** — empirical observation, usually reliable. Downgrade to **C3** for evasive samples with thin reports, and when the report is older than the infrastructure it describes.

## Related skills

- `/lookup-hybrid-analysis` — second sandbox opinion
- `/lookup-malwarebazaar`, `/lookup-yaraify` — metadata and detection coverage for the same hash
- `/lookup-threatfox` — family C2 context for extracted endpoints
- `/malware-analysis`, `/hash-investigation`

## See also

- Integration setup: `tools/integrations/triage.md`
- CLI: `tools/clis/triage.py`
- API docs: https://tria.ge/docs/
