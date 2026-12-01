---
name: lookup-hybrid-analysis
description: Use when you need a free multi-engine sandbox report for a hash, domain, IP or URL — Hybrid Analysis signatures, MITRE ATT&CK mapping, contacted hosts and extracted strings. Retrieval only; no submission or quick-scan.
metadata:
  version: 1.0.0
  tags: [lookup, sandbox, malware]
  api: hybrid-analysis
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-hybrid-analysis

Query **Hybrid Analysis** (Falcon Sandbox) — a public multi-engine corpus with signature hits, ATT&CK mapping and network indicators. The free tier is unusually good for hash lookups, which makes it the default second sandbox opinion next to `/lookup-triage`.

Retrieval only: no submission, no quick-scan, no re-analysis.

## When to invoke

- A hash needs behaviour and ATT&CK mapping without a paid sandbox
- You need to know which samples contacted a given domain/IP/URL
- `/malware-analysis` needs corroboration for a Triage report
- You want ATT&CK techniques derived from observed behaviour rather than marketing pages

## Prerequisites

`HYBRID_ANALYSIS_API_KEY`. The API requires both the `api-key` header **and** `User-Agent: Falcon Sandbox` — the CLI sets both; requests without the User-Agent are rejected.

## How to invoke

```bash
# Report summary — needs a SHA-256 (md5/sha1 fall back to search)
python3 tools/clis/hybrid-analysis.py hash <sha256>

# Free-text search
python3 tools/clis/hybrid-analysis.py search "<query>"

# Samples that mention an indicator
python3 tools/clis/hybrid-analysis.py domain bad.example --limit 25
python3 tools/clis/hybrid-analysis.py ip 203.0.113.10 --limit 25
python3 tools/clis/hybrid-analysis.py url 'http://bad.example/a.exe' --limit 25
```

`--dry-run` shows the request without sending.

## Reading the response

| Field | Why it matters |
|---|---|
| `threat_score` / `threat_level` | Falcon's severity. Prioritisation hint only. |
| `verdict` | `malicious`, `suspicious`, `no specific threat`. Coarse but useful. |
| `av_detect` | How many engines flagged it. Low counts on fresh samples are normal. |
| `signatures[]` | Behavioural signatures with `threat_level` — the substance of the report. |
| `mitre_attcks[]` | `technique`, `att_id`, `tactic` — usable directly in reporting. |
| `hosts[]`, `domains[]` | Callbacks; the pivot set. |
| `extracted_urls` | URLs fetched during detonation, including second-stage payloads. |
| `type` / `size` / `analysis_start_time` | Shape and recency. |

## Interpretation rules

- Hybrid Analysis mixes **public submissions from many submitters**, so family labels and threat scores vary in quality. Prefer signatures over labels.
- `no specific threat` from a sandbox is not a clean verdict; it means this run showed nothing.
- ATT&CK mappings come from behavioural signatures. They describe what happened in the run, not the actor's full tradecraft — do not attribute on them.
- Some reports are years old. Check `analysis_start_time` before treating network indicators as live.

## Response format

```yaml
source: hybrid-analysis
indicator: <hash|domain|ip|url>
query_time: <ISO8601>
sha256: <hash>
verdict: <malicious|suspicious|no specific threat>
threat_score: <0-100>
av_detect: <n>
family: <name or null>
signatures: [{name, threat_level, description}]
mitre_attcks: [{tactic, technique, att_id}]
network:
  domains: [<list>]
  hosts: [<list>]
  urls: [<list>]
analysis_start_time: <date>
```

## Rate limits

The public API is rate limited per key (roughly a few requests per minute on the free tier). Batch `search` results are paginated; `--limit` keeps output usable.

## Source reliability (Admiralty default)

**B2** — empirical observation. Downgrade to **C3** for very small submissions, thin reports, or any claim that depends on a submitter-supplied family label.

## Related skills

- `/lookup-triage` — primary sandbox correlation
- `/lookup-malwarebazaar`, `/lookup-yaraify` — metadata and rules for the same hash
- `/mitre-attack` — map observed techniques to a tactic narrative
- `/malware-analysis`, `/hash-investigation`

## See also

- Integration setup: `tools/integrations/hybrid-analysis.md`
- CLI: `tools/clis/hybrid-analysis.py`
- API docs: https://www.hybrid-analysis.com/docs/api/v2
