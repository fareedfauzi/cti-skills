---
name: lookup-threatbook
description: Use when you need a Chinese-vendor judgement on an IP or domain — ThreatBook community API gives verdicts, tags, ports/banners, certificates and ASN context with strong CN-hosted-infrastructure coverage. Retrieval only.
metadata:
  version: 1.0.0
  tags: [lookup, threat-intel, reputation]
  api: threatbook
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-threatbook

Query **ThreatBook (微步在线)** community endpoints. The distinct value is CN-language reporting and CN-hosted infrastructure, which Western aggregators systematically under-cover; it also returns banner/port data alongside the judgement.

Retrieval only: community lookup endpoints only. No scene/sample submission.

## When to invoke

- The target is hosted in, or reported on, Chinese-language sources
- You want a vendor verdict independent of VirusTotal/OTX lineage
- You need ports/banners/certificates plus a judgement in one call
- `/ip-investigation`, `/domain-investigation` needs corroboration on APAC infrastructure

## Prerequisites

`THREATBOOK_API_KEY` (community key). Queries are `apikey` + `resource` parameters — the CLI sends them as query parameters and redacts the key in output.

## How to invoke

```bash
python3 tools/clis/threatbook.py ip 203.0.113.10
python3 tools/clis/threatbook.py domain bad.example
```

`--dry-run` shows the request with the key redacted.

## Reading the response

| Field | Why it matters |
|---|---|
| `data.judgments` | `malicious` / `suspicious` / `unknown` / `benign` — the coarse verdict. |
| `data.tags_classes` / `tags` | Family, actor and behaviour tags in ThreatBook's taxonomy. |
| `data.intelligences` | Source citations behind the judgement. |
| `data.ports` / `data.whois` / `data.cert` | Infrastructure context in the same response. |
| `data.permalink` | Canonical citation link. |
| `data.update_time` | Recency of the assessment. |

## Interpretation rules

- `unknown` is the common answer for anything not in ThreatBook's corpus — it is not a benign verdict.
- ThreatBook tags sometimes use CN naming conventions; map them to your report's taxonomy rather than pasting them raw.
- Sources behind `intelligences` matter more than the label — cite them where possible.
- Community-tier limits mean the response can be thinner than the commercial product.

## Response format

```yaml
source: threatbook
indicator: <ip|domain>
query_time: <ISO8601>
judgment: <malicious|suspicious|unknown|benign>
confidence: <level>
tags: [<list>]
ports: [<list>]
cert: <subject or null>
asn: <number or null>
country: <country>
sources: [<citation>]
update_time: <date>
```

## Rate limits

Community keys get a small daily allowance (low tens of requests). Do not use this in a loop; it is a corroboration source, not a batch enricher.

## Source reliability (Admiralty default)

**B2** for verdicts on well-covered indicators, **C3** when the record rests on a single source or the indicator is thin on context.

## Related skills

- `/lookup-kaspersky-tip` — another non-Western vendor view
- `/lookup-virustotal`, `/lookup-otx` — Western aggregators for contrast
- `/lookup-validin` — history for the same infrastructure
- `/ip-investigation`, `/domain-investigation`

## See also

- Integration setup: `tools/integrations/threatbook.md`
- CLI: `tools/clis/threatbook.py`
- Portal: https://x.threatbook.com/
