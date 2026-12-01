---
name: lookup-netlas
description: Use when you need scan/DNS/certificate search with a generous free tier — Netlas queries responses, DNS records and certificates, good for certificate, favicon and JARM pivots when other engines are quota-exhausted. Retrieval only.
metadata:
  version: 1.0.0
  tags: [lookup, attack-surface, reconnaissance]
  api: netlas
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-netlas

Run **Netlas.io** queries. Netlas splits its corpus by response / DNS / certificate records, which makes it convenient for certificate-SAN and JARM pivots, and its free tier is more usable than most for iterative hunting.

Retrieval only: no scanning, host refresh or submission.

## When to invoke

- Shodan/FOFA quota is exhausted and you still need a scan engine
- You need certificate-field pivots (`certificate.subject.common_name`, SAN)
- You want DNS-record search independent of a passive-DNS vendor
- `/ip-investigation`, `/domain-investigation`, `/indicator-pivoting` needs a fourth engine

## Prerequisites

`NETLAS_API_KEY`, sent as a bearer token.

## How to invoke

```bash
# Raw Netlas query
python3 tools/clis/netlas.py search 'uri:"/submit.php"'
python3 tools/clis/netlas.py search 'jarm:"29d29d00029d29d00041d41d000000..."'

# Wrappers
python3 tools/clis/netlas.py ip 203.0.113.10
python3 tools/clis/netlas.py domain bad.example
python3 tools/clis/netlas.py cert <sha256>

# Paging
python3 tools/clis/netlas.py search 'port:8443' --size 20 --start 20
```

`--start` offsets pagination (Netlas pages by record offset, not page number).

`--dry-run` shows the request without spending quota.

## Reading the response

| Field | Why it matters |
|---|---|
| `items[]` | One record per observation. |
| `data.http.title` / `data.http.body` | Banner evidence for framework detection. |
| `data.certificate.subject` / `issuer` / `san` | Certificate clustering keys. |
| `data.jarm` / `ja4` | TLS fingerprints — the strongest infrastructure pivot after favicon. |
| `data.ip` / `data.host` | The asset. |
| `last_seen` | Recency. |

## Interpretation rules

- Observation, not verdict. Same shared-infrastructure caveats as every scan engine.
- JARM/JA4 fingerprints group **software**, not actors — an entire product line shares one. Require a second dimension (cert, favicon, ASN) before claiming a cluster.
- Netlas indexes by dataset; a "no results" on the responses dataset does not mean no certificate record exists. Change the query target before concluding absence.
- Free tier caps result counts; treat `total` as indicative.

## Response format

```yaml
source: netlas
query: <expression>
query_time: <ISO8601>
total: <n>
returned: <n>
items:
  - ip: <ip>
    host: <hostname>
    port: <port>
    title: <text>
    jarm: <hash>
    cert_subject: <text>
    cert_san: [<domains>]
    last_seen: <date>
```

## Rate limits

Free tier: limited daily queries and a result cap per query; paid tiers raise both. Netlas counts each page request, so start with `--size 20`.

## Source reliability (Admiralty default)

**B2** for the observation; **C3** for attribution inferences. Two independent engines agreeing on a rare fingerprint is what upgrades the claim.

## Related skills

- `/lookup-shodan`, `/lookup-censys`, `/lookup-fofa`, `/lookup-zoomeye` — parallel engines
- `/lookup-driftnet` — deeper fingerprint datasets
- `/indicator-pivoting` — how to score the resulting cluster
- `/ip-investigation`, `/domain-investigation`

## See also

- Integration setup: `tools/integrations/netlas.md`
- CLI: `tools/clis/netlas.py`
- Docs: https://docs.netlas.io/
