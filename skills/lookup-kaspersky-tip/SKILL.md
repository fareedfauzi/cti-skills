---
name: lookup-kaspersky-tip
description: Use when you need Kaspersky's independent verdict on a hash, IP, domain or URL, plus related objects, TTPs, actors and contacted URLs — especially strong on non-Western and Russian-language malware families. Retrieval only.
metadata:
  version: 1.0.0
  tags: [lookup, threat-intel, reputation]
  api: kaspersky-tip
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-kaspersky-tip

Query the **Kaspersky Threat Intelligence Portal** (OpenTIP). Distinct value over VirusTotal-style aggregators: Kaspersky's own telemetry, `RelatedObjects` pivots, TTP and actor associations, and strong coverage of families that Western vendors under-report.

Retrieval only: no file submission, no sandbox detonation.

## When to invoke

- You want a second vendor verdict that does not simply echo VirusTotal
- The target is likely Russian/CIS/Chinese malware (Kaspersky coverage is strongest there)
- You need `RelatedObjects` — Kaspersky's own pivot set for an indicator
- `/ip-investigation`, `/domain-investigation`, `/hash-investigation` needs a corroborating verdict

## Prerequisites

`KASPERSKY_TIP_API_KEY`, sent as a bearer token. OpenTIP access is free for registered researchers; the CLI requests a bounded section set to keep responses small.

## How to invoke

```bash
# Type is inferred (hash / ip / domain / url)
python3 tools/clis/kaspersky-tip.py lookup bad.example
python3 tools/clis/kaspersky-tip.py lookup 203.0.113.10 --count 20
python3 tools/clis/kaspersky-tip.py lookup <sha256>

# Force the type when inference would be ambiguous
python3 tools/clis/kaspersky-tip.py lookup 'http://bad.example/a.exe' --type url

# TIP reporting search
python3 tools/clis/kaspersky-tip.py search "Cobalt Strike" --count 20
```

`--dry-run` prints the URL (with quoted sections) without sending.

## Reading the response

| Field | Why it matters |
|---|---|
| `Zone` | Kaspersky's verdict and category. `Red` / `Orange` / `Grey` / `Green`. |
| `RelatedObjects` | Kaspersky's own pivots — often infrastructure you would not find yourself. |
| `DetectionsInfo` (hash) | Which Kaspersky detections fire and when first seen. |
| `FileDownloadedFromUrls` / `FileAccessedUrls` | Delivery and post-infection URLs. |
| `TTPs` | Technique associations, mapped by Kaspersky. |
| `Actors` | Named actor association — the main reason to use this source. |
| `Whois`, `IpGeneralInfo`, `DomainGeneralInfo` | Registration and hosting context. |

## Interpretation rules

- `Grey Zone` / no verdict means **Kaspersky has no opinion**, not that the indicator is benign.
- `Actors` associations are Kaspersky's analytical judgement, not raw telemetry. Treat as assessed attribution and label it as such.
- Related-object lists can include benign shared infrastructure (CDNs, parking pages). Filter shared infrastructure before reporting a cluster.
- Cross-check any actor link against one other source before it enters a report.

## Response format

```yaml
source: kaspersky-tip
indicator: <value>
indicator_type: <hash|ip|domain|url>
query_time: <ISO8601>
verdict: <Red|Orange|Grey|Green|unknown>
detections: [<names>]
related_objects: [<values>]
ttps: [<technique names>]
actors: [<names>]
download_urls: [<urls>]
accessed_urls: [<urls>]
```

## Rate limits

OpenTIP enforces per-key request quotas and section limits (`--count` caps records per section, default 20). Asking for every section on every indicator is wasteful — start with `Zone` and `RelatedObjects`.

## Source reliability (Admiralty default)

**B2** — usually reliable, probably true. Actor and TTP associations are analytical judgement: grade **C3** unless corroborated by a second vendor.

## Related skills

- `/lookup-virustotal`, `/lookup-reversinglabs` — independent verdicts
- `/lookup-threatbook` — complementary strength on CN-hosted infrastructure
- `/lookup-validin` — history for the related domains/IPs this returns
- `/indicator-classification` — validate inputs before spending quota
- `/ip-investigation`, `/domain-investigation`, `/hash-investigation`

## See also

- Integration setup: `tools/integrations/kaspersky-tip.md`
- CLI: `tools/clis/kaspersky-tip.py`
- Portal: https://opentip.kaspersky.com/
