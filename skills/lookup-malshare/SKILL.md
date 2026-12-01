---
name: lookup-malshare
description: Use when you need to know whether a sample hash is downloadable from a free repository and what metadata comes with it — MalShare details, search and recent-additions feed. Retrieval only; never downloads the sample.
metadata:
  version: 1.0.0
  tags: [lookup, malware, sample-repository]
  api: malshare
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-malshare

Query **MalShare** — a free malware repository. Answers "is this hash available here, what is it called, what type is it" before you decide whether a sample is worth acquiring in a controlled environment.

Retrieval only. The CLI has **no download, upload or URL-submission verb**: acquisition of live malware does not belong in an analyst's shell.

## When to invoke

- You need a second repository opinion after `/lookup-malwarebazaar`
- A hash is not in abuse.ch and you want to know if it exists elsewhere
- You want the recent-additions feed to spot emerging samples
- `/hash-investigation`, `/malware-analysis` needs availability confirmation

## Prerequisites

`MALSHARE_API_KEY` — free registration. Missing key → exit **2** (MalShare has no anonymous details endpoint).

## How to invoke

```bash
python3 tools/clis/malshare.py details <hash>
python3 tools/clis/malshare.py search '<query>'
python3 tools/clis/malshare.py types
python3 tools/clis/malshare.py feed
```

`--dry-run` shows the request with the key redacted.

## Reading the response

| Field | Why it matters |
|---|---|
| `md5` / `sha1` / `sha256` | Identity confirmation across algorithms. |
| `type` | File type as stored. |
| `first_seen` | Earliest availability — a rough dating primitive. |
| `yara` matches | Detection coverage if returned. |
| `feed` list | Recent SHA-256 additions — useful for daily triage. |

## Interpretation rules

- MalShare is a **free community repository with slower ingestion** than commercial sources; a missing hash means "not here", not "not malware".
- File type and naming come from uploaders — treat names as untrusted strings.
- Do not assume a MalShare hit implies detection coverage.
- Never download the sample from an analysis host; if acquisition is genuinely required, route it to an isolated detonation environment.

## Response format

```yaml
source: malshare
indicator: <hash|query>
query_time: <ISO8601>
found: <true|false>
sample:
  md5: <hash>
  sha1: <hash>
  sha256: <hash>
  type: <type>
  first_seen: <date>
  yara: [<rule names>]
```

## Rate limits

Free-tier keys are rate limited (order of a few requests per minute) and the recent feed is regenerated periodically. Cache results locally; do not poll the feed in a tight loop.

## Source reliability (Admiralty default)

**B2** for existence and file identity, **C3** for anything derived from uploader-supplied metadata.

## Related skills

- `/lookup-malwarebazaar`, `/lookup-yaraify` — abuse.ch equivalents
- `/lookup-triage`, `/lookup-hybrid-analysis` — behaviour for the same hash
- `/lookup-virustotal` — detection coverage
- `/hash-investigation`, `/malware-analysis`

## See also

- Integration setup: `tools/integrations/malshare.md`
- CLI: `tools/clis/malshare.py`
- Site / API: https://malshare.com/doc.php
