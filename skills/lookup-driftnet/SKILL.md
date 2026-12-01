---
name: lookup-driftnet
description: Use when you need internet-wide fingerprint pivots — Driftnet exposes historical protocol banners, favicons, JARM, JA4/JA4T, certificates, reverse DNS and WHOIS datasets for finding infrastructure that shares a fingerprint. Retrieval only; passive datasets only.
metadata:
  version: 1.0.0
  tags: [lookup, attack-surface, pivoting]
  api: driftnet
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-driftnet

Query **Driftnet** fingerprint datasets. This is a pivoting engine, not a reputation service: hand it a favicon hash, JARM, JA4 or banner fragment and it returns the hosts that share it.

Retrieval only: historical dataset reads. On-demand scan, monitor, and mutation endpoints are not wired.

## When to invoke

- You have a favicon hash / JARM / JA4 / TLS certificate and want every host that shares it
- You need historical banners for a host (what it served months ago)
- You need reverse-WHOIS or reverse-DNS by phrase
- `/indicator-pivoting`, `/ip-investigation`, `/domain-investigation` needs fingerprint fan-out

## Prerequisites

`DRIFTNET_API_TOKEN`, sent as a bearer token.

## How to invoke

```bash
# Favicon pivot (md5/sha1/sha256/murmur3)
python3 tools/clis/driftnet.py query favicons <murmur3> --type murmur3

# TLS fingerprint pivots
python3 tools/clis/driftnet.py query jarm <jarm> --type jarm
python3 tools/clis/driftnet.py query ja4 <ja4> --type ja4

# Protocol banner / body
python3 tools/clis/driftnet.py query protocols 'Server: Cobalt Strike' --page 0
python3 tools/clis/driftnet.py query protocol_body '/submit.php'

# Domain / IP history
python3 tools/clis/driftnet.py query domains bad.example --type domain
python3 tools/clis/driftnet.py query fdns bad.example --type domain
python3 tools/clis/driftnet.py query domain_whois bad.example --type domain
python3 tools/clis/driftnet.py query ip_whois 203.0.113.10 --type ip

# Phrase search across reverse records
python3 tools/clis/driftnet.py query domain_reverse 'acme corp' --type domain
```

Datasets: `protocols`, `protocol_body`, `ports`, `ipports`, `domains`, `fdns`, `mx`, `txt`, `rdns`, `domain_whois`, `domain_reverse`, `ip_whois`, `ip_pwhois`, `rwhois`, `routes`, `ip_rdns`, `ip_reverse`, `ct`, `favicons`, `ja4`, `ja4t`, `jarm`.

`--dry-run` shows the composed request without spending a query.

## Reading the response

| Field | Why it matters |
|---|---|
| `ips[]` / `hostnames[]` | The shared-fingerprint population. |
| `banners` (protocols) | Raw evidence — default panel text, framework headers. |
| `jarm` / `ja4` / `ja4t` | TLS client/server fingerprint values. |
| `first_seen` / `last_seen` | Whether the fingerprint is current or historical. |
| `whois` fields | Registration clustering for reverse-WHOIS pivots. |
| `page` counter | Pagination; datasets are paged 0–99. |

## Interpretation rules

- A shared fingerprint proves **shared software**, not shared actor. An entire product line shares a JARM and a favicon.
- Require at least two independent dimensions (fingerprint + certificate + ASN, or fingerprint + unique banner string) before calling something a cluster.
- Reverse-WHOIS hits on privacy-protected registrations collapse to the registrar — filter those out.
- Historical datasets contain dead hosts. Check `last_seen` before reporting infrastructure as active.
- Query expressions leave your environment; do not include customer data.

## Response format

```yaml
source: driftnet
dataset: <dataset name>
query: <value or expression>
query_time: <ISO8601>
total: <n>
records:
  - ip: <ip>
    host: <hostname>
    port: <port>
    banner: <truncated>
    jarm: <hash>
    ja4: <hash>
    first_seen: <date>
    last_seen: <date>
```

## Rate limits

Credit-based per query; history datasets (WHOIS/routes/reverse) are heavier than fingerprint lookups. Paging beyond page 3 is rarely useful and costs more.

## Source reliability (Admiralty default)

**B2** for "these hosts share this fingerprint" (empirical). **C3** for any cluster-attribution claim — fingerprint sharing is necessary but not sufficient evidence of common control.

## Related skills

- `/lookup-shodan`, `/lookup-censys`, `/lookup-fofa`, `/lookup-netlas`, `/lookup-zoomeye` — scan engines for corroboration
- `/lookup-validin`, `/lookup-silentpush` — passive-DNS history
- `/indicator-pivoting` — the scoring model these pivots feed
- `/ip-investigation`, `/domain-investigation`

## See also

- Integration setup: `tools/integrations/driftnet.md`
- CLI: `tools/clis/driftnet.py`
- Docs: https://driftnet.io/
