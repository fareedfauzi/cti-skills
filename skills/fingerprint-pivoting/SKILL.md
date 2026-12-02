---
name: fingerprint-pivoting
description: "Use when pivoting on technical fingerprints rather than indicators: \"pivot on the favicon\", \"same JARM\", \"find other hosts with this certificate\", \"JA4 pivot\", \"what else is this kit serving\", \"find the next C2 before it rotates\". Covers JARM, JA3S/JA4/JA4X, certificate SHA-256 and issuer/subject, favicon MurmurHash3, HTTP body and header hashes, banner and port profiles — how to obtain each, how to express it in Shodan, Censys, FOFA, Netlas, urlscan and SilentPush, which are safe to cluster on, and which only ever narrow a hunt."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, pivoting, fingerprints, infrastructure, c2]
  tradecraft: true
---

# Fingerprint pivoting

Indicators die with the campaign. Fingerprints outlive them: a Cobalt Strike team server rebuilds on a new domain and a new IP with the same JARM, the same certificate template and often the same favicon. Pivoting on fingerprints is how you find the next stage of a campaign before it is used, and how you find the siblings that are already up but not yet indexed under any domain you know.

The discipline is knowing which fingerprints describe an *instance* and which describe *software*. A certificate SHA-256 or a JA4X describes an instance. A JARM or a favicon describes a build, which dozens of unrelated operators also use.

Full per-fingerprint reference — definitions, computation, per-engine syntax, durability: `references/fingerprints.md`.

## When to invoke

- "pivot on the favicon", "same JARM", "find other hosts with this certificate"
- after `/c2-hunting-queries` identifies a framework and you want the operator's other servers
- hunting dormant infrastructure after a takedown or a domain rotation
- confirming that two suspected hosts are the same deployment
- building a watch that must survive rotation (`/infrastructure-drift-monitoring`)

Not here: whether a host is malicious (`/ip-investigation`, `/domain-investigation`), whether nodes cluster (`/infrastructure-clustering`), or ranking the results (`/infrastructure-hunt-scoring`).

## The fingerprint set

| Fingerprint | Length / form | Describes | Cluster-safe |
|---|---|---|---|
| Certificate SHA-256 | 64 hex | instance | **yes, with corroboration** |
| JA4X | structured | certificate template | **yes, with corroboration** |
| HTTP body hash | 32–64 hex | deployment | **yes, with corroboration** |
| HTTP headers hash | 32–64 hex | server config | with corroboration |
| JA4 | `t13d1516h2_...` | client stack | with corroboration |
| Favicon MMH3 | signed int | kit / framework | hunt, corroborate |
| JARM | exactly 62 hex | TLS stack build | **no** — hunt only |
| JA3S | 32 hex | server stack | hunt only |
| Certificate subject/issuer | CN/O strings | kit default or CA | no |
| Banner, title, port profile | free text / list | software | no — qualifier only |

Coequal rule: **anything that describes software rather than an instance is a hunting instrument, not a cluster criterion.**

## Procedure

1. **Screen the seed** with `/pivot-noise-suppression`. A truncated JARM or a CDN certificate makes every later step waste.
2. **Extract what you have.** Certificate SHA-256 first, then JA4X, then body/header hash, then favicon, then JARM. Stop collecting when you have two independent categories.
3. **Pivot one fingerprint at a time**, recording provider and timestamp for each hit.
4. **Compose the second query** — fingerprint plus one qualifier from a different category (`http.title`, `port`, certificate subject fragment, ASN exclusion).
5. **Score the result set** with `/infrastructure-hunt-scoring`, then check roles with `/node-role-hypothesis`.
6. **Report the pivot chain**, not just the hits: seed → fingerprint → engine → hits → what was excluded and why.

## Query patterns

```
# Shodan
ssl.cert.fingerprint:<sha256>
ssl.jarm:<62-hex>
http.favicon.hash:<signed-int>
ssl.jarm:<jarm> http.title:"<title>"          # composite

# Censys
services.tls.certificates.leaf_data.fingerprint_sha256=<sha256>
services.tls.jarm.fingerprint=<jarm>
services.http.response.favicons.md5_hash=<md5>

# FOFA
cert="<sha256-or-domain>" && icon_hash="<int>"
body_hash="<hash>"

# Netlas
certificate.fingerprint_sha256="<sha256>" && jarm="<jarm>"

# urlscan
page.domain:"<domain>" && page.url.path:"<path>"
```

Engine-specific field names and their caveats are in the reference file. Coverage differs: FOFA is strongest on Chinese-facing hosts, SilentPush and Validin on newly registered and passive-DNS-linked infrastructure, urlscan on page-level content.

## Reading the output

| Observation | Reading |
|---|---|
| JARM matches but content differs | same framework, different operator — the common case |
| Certificate SHA-256 matches | same host or a redeployment of the same certificate: strong |
| JA4X matches across unrelated domains | same tooling, likely same operator: strong supporting |
| Favicon matches on hundreds of hosts | default kit favicon: they are unconfigured servers, not one actor |
| Body hash matches on ten domains | a cloned phishing kit, one operator or one kit vendor |
| No hits for a valid fingerprint | provider coverage, not absence — state which engine you asked |

## Rules that outrank the patterns

1. **Never block on a fingerprint.** JARM and favicon hashes are shared by design; a block rule keyed on either takes out unrelated infrastructure.
2. **Never cluster on a single fingerprint**, however rare it looks in one dataset. Rarity in a vendor index is not rarity on the internet.
3. **A pivot hit is a lead**, not a finding. Every hit needs its own verdict.
4. **Date every hit.** A 2023 certificate match describes a tenant that may have moved.
5. **Do not connect to hosts to test a fingerprint** without authorisation; use indexes. Active probing is a different activity with different rules.

## Failure modes

- **JARM-first hunting.** The highest-volume beginner error: JARM matches every server of the same build and produces enormous false clusters.
- **Favicon as identity.** Cobalt Strike's default favicon is on thousands of hosts worldwide, most unconfigured and unrelated.
- **Truncated fingerprints.** A 12-character prefix from a UI pivots on nothing; re-query the API for the full value.
- **Ignoring JA4X.** The most underused fingerprint in the set: stable across re-hosting and rare across operators.
- **Single-engine conclusions.** "No results" in one engine is a coverage statement. Cross-check at least two.
- **Pivoting on a certificate that belongs to a CDN.** Shared certificates produce thousands of tenant hits. Screen first.

## Related skills

| Need | Skill |
|---|---|
| Clean the seed before pivoting | `/pivot-noise-suppression` |
| Per-framework passive queries | `/c2-hunting-queries` |
| Rank what came back | `/infrastructure-hunt-scoring` |
| Are the hits one cluster | `/infrastructure-clustering` |
| Roles for each hit | `/node-role-hypothesis` |
| Engines | `/lookup-shodan`, `/lookup-censys`, `/lookup-fofa`, `/lookup-netlas`, `/lookup-zoomeye`, `/lookup-urlscan`, `/lookup-silentpush`, `/lookup-validin` |
| Generic indicator pivoting | `/indicator-pivoting` |
