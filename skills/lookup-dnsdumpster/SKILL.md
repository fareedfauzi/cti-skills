---
name: lookup-dnsdumpster
description: Use when you need a domain's DNS footprint fast — DNSDumpster returns the record set, network map and banner data for resolved hosts, useful as the first enumeration step before pivoting. Retrieval only.
metadata:
  version: 1.0.0
  tags: [lookup, dns, reconnaissance]
  api: dnsdumpster
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-dnsdumpster

Query **DNSDumpster** for a domain's stored DNS dataset and network map. A cheap, quick way to see subdomains, MX/NS/TXT records and the hosting neighbourhood before spending passive-DNS credits elsewhere.

Retrieval only: read endpoints (`/domain/`, `/banners/`) only — no enumeration triggers, no scanner control.

## When to invoke

- First pass on a domain: what records and hosts are known
- You want MX/NS/TXT and the associated network block in one call
- You need banner data for a CIDR (`banners`)
- `/domain-investigation` needs a baseline before historical sources

## Prerequisites

`DNSDUMPSTER_API_KEY` (`X-API-Key` header). The documented rate limit is **1 request per 2 seconds**; the CLI enforces a 2-second minimum interval process-wide, so a loop will take time by design.

## How to invoke

```bash
python3 tools/clis/dnsdumpster.py domain bad.example
python3 tools/clis/dnsdumpster.py banners 203.0.113.0/24
```

`--dry-run` shows the request and redacted header without sending (no throttle applied in dry-run).

## Reading the response

| Field | Why it matters |
|---|---|
| `a[]` / `cname[]` / `mx[]` / `ns[]` / `txt[]` | The record set; `txt` often reveals verification tokens and SPF paths. |
| `network` / `asn` | The hosting block — hand this to `/lookup-shodan` for a range sweep. |
| `banners` | HTTP/TLS banners for resolved hosts. |
| Record counts | A domain with 40 A records and 15 NS is either a CDN or something odd — worth a look. |

## Interpretation rules

- DNSDumpster's dataset can be a snapshot, not live DNS. Confirm time-sensitive claims with a live resolution or a passive-DNS source.
- Subdomains found here may include historic or decommissioned hosts; a dead host can still be a useful pivot if it shared infrastructure.
- MX and TXT records belong to the mail/verification provider as often as the domain owner — do not attribute them to the target.
- No key, no call: this source has no meaningful anonymous tier.

## Response format

```yaml
source: dnsdumpster
indicator: <domain|cidr>
query_time: <ISO8601>
a: [<ip>]
cname: [<host>]
mx: [<host>]
ns: [<host>]
txt: [<record>]
network: <cidr>
asn: <number>
banners: [{ip, port, banner}]
```

## Rate limits

1 request per 2 seconds (enforced by the CLI). A 24-second loop for 12 domains is normal — do not raise concurrency.

## Source reliability (Admiralty default)

**B2** for the record set; **C3** if you rely on it for "current" resolution without a live check.

## Related skills

- `/lookup-validin`, `/lookup-silentpush`, `/lookup-driftnet` — historical passive DNS
- `/lookup-shodan`, `/lookup-censys` — sweep the resolved network block
- `/lookup-netlas` or `/lookup-validin` for the certificate side of the same domain
- `/domain-investigation`, `/indicator-pivoting`

## See also

- Integration setup: `tools/integrations/dnsdumpster.md`
- CLI: `tools/clis/dnsdumpster.py`
- Site: https://dnsdumpster.com/
