---
name: lookup-threatfox
description: Use when you need to check whether an IP, domain, URL or hash is a known malware IOC — specifically C2 addresses, payload-delivery URLs and their malware family labels from abuse.ch ThreatFox. Retrieval only; no submission.
metadata:
  version: 1.0.0
  tags: [lookup, threat-intel, abuse-ch]
  api: threatfox
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-threatfox

Query abuse.ch **ThreatFox** — an IOC-sharing platform that publishes malware C2 URLs, C2 domains/IPs, payload-delivery URLs and the malware family behind each one. This is the fastest way to go from "what is this domain" to "which family uses it".

Retrieval only: this skill never submits, uploads or reports an IOC.

## When to invoke

- An IP, domain or URL needs a malware-family association (not just a verdict)
- You want the C2 family label to pick follow-up pivots (`Cobalt Strike`, `Sliver`, `AsyncRAT`…)
- `/ip-investigation`, `/domain-investigation`, `/url-investigation` need a cheap family-attribution source before spending VirusTotal quota
- You are building a hunting query and need to know which families are currently active

## Prerequisites

`ABUSECH_AUTH_KEY` — one abuse.ch Auth-Key works for all four abuse.ch services (ThreatFox, URLhaus, MalwareBazaar, YARAify). Get it from your abuse.ch account (see `tools/integrations/threatfox.md`). If the key is missing the CLI exits **2**; report that, do not fabricate a result.

## How to invoke

```bash
# One IOC — IP, domain, URL, or hash
python3 tools/clis/threatfox.py ioc <value>

# Everything ThreatFox has for a malware family
python3 tools/clis/threatfox.py malware "Cobalt Strike" --limit 50

# IOCs carrying a tag
python3 tools/clis/threatfox.py tag <tag>

# What was added in the last N days (1–365)
python3 tools/clis/threatfox.py recent --days 7 --limit 100

# Which families the platform tracks at all
python3 tools/clis/threatfox.py malware-list
```

Add `--dry-run` to see the exact POST body and redacted headers without spending a request. Use it when a query is malformed or a key is suspect.

## Reading the response

Fields that matter, in order:

| Field | Why it matters |
|---|---|
| `malware` | The family label. This drives every follow-up pivot. |
| `threat_type` | `botnet_cc`, `payload_delivery`, `payload` — separates C2 from staging. |
| `confidence_level` | Reporter confidence. Below 50, treat as a lead, not a fact. |
| `first_seen` / `last_seen` | Whether the infrastructure is current. `last_seen` older than ~30 days means the IP may be reallocated. |
| `ioc_type` | `ip:port`, `domain`, `url`, `md5_hash` — `ip:port` is a stronger pivot than a bare IP. |
| `reporter` | Who submitted it. `abuse_ch` and vendor reporters carry more weight than one-off submitters. |

`query_status: no_result` is a normal answer — the IOC is simply not in ThreatFox. It is **not** evidence of benignity.

## Interpretation rules

- ThreatFox is **community-submitted**. A hit is strong corroboration; a miss proves nothing.
- An `ip:port` IOC means the *port* matters. Do not report the IP alone as C2 if the port is part of the IOC.
- `last_seen` is not "still active" — abuse.ch tracks sightings, not liveness. Verify with a scan source (`/lookup-shodan`, `/lookup-censys`, `/lookup-fofa`) before calling infrastructure live.
- Do not copy a family label into a report without checking the same hash/URL against a second source; family labels are frequently mis-assigned by submitters.

## Response format

```yaml
source: threatfox
query: <ioc|malware|tag|recent>
indicator: <value>
query_time: <ISO8601>
hits: <n>
records:
  - ioc: <value>
    ioc_type: <type>
    threat_type: <botnet_cc|payload_delivery|payload>
    malware: <family>
    malware_alias: [<aliases>]
    confidence_level: <0-100>
    first_seen: <date>
    last_seen: <date>
    tags: [<list>]
    reporter: <name>
```

## Rate limits

abuse.ch applies a shared quota per Auth-Key across its services (currently generous for interactive use, but a `recent --days 365` call returns a lot). Prefer the narrowest query — `ioc` before `malware`, `--limit` before unbounded.

## Source reliability (Admiralty default)

**B2** — usually reliable, probably true. Community-submitted with a confidence field; grade down to **C3** when `confidence_level < 50`, when the record is a single submission, or when `last_seen` is older than 30 days.

## Related skills

- `/lookup-urlhaus` — the same abuse.ch key; URLhaus covers delivery URLs and payload hosts
- `/lookup-malwarebazaar` — hash-level sample metadata for the same family label
- `/lookup-yaraify` — which YARA rules catch the hashes ThreatFox names
- `/indicator-classification` — decide whether an input is even routable before querying
- `/ip-investigation`, `/domain-investigation`, `/url-investigation`

## See also

- Integration setup: `tools/integrations/threatfox.md`
- CLI: `tools/clis/threatfox.py`
- API docs: https://threatfox.abuse.ch/api/
