---
name: lookup-urlhaus
description: Use when you need to check whether a URL or host is a known malware-distribution endpoint — URLhaus tracks delivery URLs, payload hosts, their online/offline status and payload hashes. Retrieval only; never downloads samples.
metadata:
  version: 1.0.0
  tags: [lookup, threat-intel, abuse-ch]
  api: urlhaus
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-urlhaus

Query abuse.ch **URLhaus** — a catalogue of URLs used to distribute malware, with the hosting infrastructure, current status and payload hashes. Where ThreatFox answers "which family", URLhaus answers "is this URL serving a payload, and since when".

Retrieval only: no URL submission, no takedown request, no sample download.

## When to invoke

- A URL is suspected of delivering a payload (phishing landing page, drive-by, malspam link)
- A host or IP needs checking for hosting malware URLs
- You have a payload SHA-256 and want the URLs that served it
- `/url-investigation` or `/domain-investigation` needs delivery context

## Prerequisites

`ABUSECH_AUTH_KEY` — shared across ThreatFox, URLhaus, MalwareBazaar and YARAify. Missing key → exit **2**.

## How to invoke

```bash
# One URL — status, threat type, tags, payloads served
python3 tools/clis/urlhaus.py url 'http://bad.example/install.exe'

# Every URL this host or IP serves
python3 tools/clis/urlhaus.py host bad.example --limit 50
python3 tools/clis/urlhaus.py host 203.0.113.10 --limit 50

# Which URLs served this payload
python3 tools/clis/urlhaus.py payload <sha256>

# URLs carrying a tag
python3 tools/clis/urlhaus.py tag emotet --limit 50
```

`--dry-run` prints the form body and redacted headers without sending.

## Reading the response

| Field | Why it matters |
|---|---|
| `url_status` | `online` means abuse.ch recently observed the payload still served. `offline` means it is not. This is the single most useful field for prioritisation. |
| `threat` | `malware_download` vs `botnet_cc`. Delivery and C2 are different claims. |
| `tags` | Family/actor hints (`emotet`, `cobalt-strike`, `icedid`). |
| `date_added` / `last_online` | Recency. An `offline` URL last online months ago is historical, not an active incident. |
| `payloads[]` | SHA-256, signature, file type. Feed these to `/lookup-malwarebazaar` and `/lookup-yaraify`. |
| `urlhaus_link` | Canonical URL for citation. |

Important distinction: a **host hit** means the host is used for malware distribution — not necessarily every URL on it, and not that the host is exclusively malicious. Shared hosting and compromised legitimate sites both appear.

## Interpretation rules

- `online` is a point-in-time observation. Recheck before writing "currently serving".
- A `malware_download` hit on a **compromised legitimate site** is common — attribution belongs to the payload, not the site owner.
- CDN/cloud hosts (Cloudflare, AWS, Azure, OVH) show up constantly; an IP hit there means "some tenant abused this edge", not "the provider is malicious".
- Never fetch the URL from a production host. This skill reports; it does not visit.

## Response format

```yaml
source: urlhaus
indicator: <url|host|ip|sha256>
query_time: <ISO8601>
url_status: <online|offline|unknown>
threat: <malware_download|botnet_cc>
tags: [<list>]
date_added: <date>
last_online: <date>
reporter: <name>
payloads:
  - sha256: <hash>
    signature: <family>
    file_type: <type>
references: [<urlhaus_link>]
```

## Rate limits

Shared abuse.ch Auth-Key quota. `host` and `tag` return lists — use `--limit`.

## Source reliability (Admiralty default)

**B2** — usually reliable, probably true. Downgrade to **C3** for `offline` records older than 30 days, and for host-level hits on shared/CDN infrastructure where the observation may describe one tenant.

## Related skills

- `/lookup-threatfox` — family and C2 context for the same infrastructure
- `/lookup-malwarebazaar` — metadata for the payload hashes this returns
- `/lookup-yaraify` — detection rules for those payloads
- `/lookup-commoncrawl-wayback` — what the page served before it was taken down
- `/url-investigation`, `/domain-investigation`

## See also

- Integration setup: `tools/integrations/urlhaus.md`
- CLI: `tools/clis/urlhaus.py`
- API docs: https://urlhaus-api.abuse.ch/
