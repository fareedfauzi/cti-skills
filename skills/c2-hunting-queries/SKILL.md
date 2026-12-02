---
name: c2-hunting-queries
description: "Use when hunting for command-and-control infrastructure or asking how to search for a framework: \"find Cobalt Strike servers\", \"hunt Sliver\", \"write me a Shodan query\", \"passive C2 hunting\", \"find exposed panel\", \"hunt Mythic or Havoc\", \"what query do I run for this beacon\". Gives the method for turning a framework or a confirmed instance into a passive query across Shodan, Censys, FOFA, ZoomEye, Netlas, urlscan, SilentPush and Validin: which fingerprints to compose, how to avoid the default-port trap, and how to score what comes back."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, hunting, c2, infrastructure, queries]
  tradecraft: true
---

# C2 hunting queries

A C2 hunt is not a port scan and not one magic string from a blog post. It is a chain: identify the framework, choose a fingerprint that describes *this deployment* rather than the product, compose it with a second category, exclude your own space, then score and validate the survivors.

Most published queries are the first step of that chain presented as the whole method — `port:50050` for Cobalt Strike, `product:"GoPhish"` for a phishing kit. They return thousands of unrelated hosts, and an analyst who validates them one by one gives up before finding anything.

Per-framework starting points and engine syntax: `references/query-patterns.md`.

## When to invoke

- "find Cobalt Strike servers", "hunt Sliver", "passive C2 hunting", "write me a Shodan query"
- after `/node-role-hypothesis` labels a node `c2-candidate` and you want its siblings
- turning a beacon config or a sandbox report into infrastructure leads
- building a monitor that must keep working after rotation (`/infrastructure-drift-monitoring`)

Not here: whether a specific host is malicious (`/ip-investigation`), fingerprint mechanics (`/fingerprint-pivoting`), or scoring the result set (`/infrastructure-hunt-scoring`).

## The hunt chain

| Step | Action | Guard |
|---|---|---|
| 1 | Identify the framework, from a sample config, a sandbox report, a certificate or a JARM | "looks like Cobalt Strike" is a hypothesis; say what it is based on |
| 2 | Choose the fingerprint class — certificate, JA4X, body hash, favicon, JARM | instance-describing beats product-describing |
| 3 | Compose across two categories | one category twice is not corroboration |
| 4 | Exclude your own and customer space | `-asn`, `-country`, `-org` |
| 5 | Score the results | `/infrastructure-hunt-scoring` |
| 6 | Validate actively in a sandbox | never by fetching the payload yourself |
| 7 | Convert survivors into a rule or a watch | `/infrastructure-drift-monitoring`, `/sigma-writing` |

## Choosing the fingerprint

| You have | Pivot | Do not |
|---|---|---|
| the certificate from a confirmed instance | certificate SHA-256, then subject/issuer pair | pivot on the issuer alone |
| the JARM only | JARM **plus** a content or certificate clause | treat JARM hits as one actor |
| the favicon | MMH3 hash, computed from the instance | trust a hash copied from a writeup |
| a captured request | URI path, User-Agent, response-header hash, body hash | use the User-Agent alone |
| a framework name only | default port + title, then escalate to an instance fingerprint | publish the default-port result as a finding |
| a sandbox report | C2 extraction, then the certificate or JARM from the report | assume the report's infrastructure is current |

## Query patterns

```
# Shodan — instance first
ssl.cert.fingerprint:<sha256>
ssl.jarm:"<62-hex>" http.title:"<title>"
http.favicon.hash:<signed-int> -asn:AS13335

# Censys — precise TLS structure
services.tls.certificates.leaf_data.fingerprint_sha256=<sha256>
services.tls.jarm.fingerprint=<jarm> and services.http.response.html_title="<title>"

# FOFA — CN-facing and fresh registrations
cert="<sha256>" && icon_hash="<int>"
body_hash="<hash>" && port="443"

# Netlas — JARM and body hash together
jarm="<jarm>" && http.body_hash="<hash>"

# urlscan — page-level, post-infection
page.domain:"<domain>" && page.url.path:"<path>"

# SilentPush / Validin — infrastructure that is new, not yet indexed
<registered-domain-clause> AND <nameserver-or-cert-clause>
```

Field names, port coverage and per-engine caveats are in the reference file. Cross-check across at least two engines before concluding anything is absent.

## Worked example

A sandbox report shows a beacon calling `update[.]example[.]com` over HTTPS with a self-signed certificate.

1. Certificate SHA-256 from the report → Shodan shows 3 hosts, one with a different domain.
2. JARM from the same host → 400+ hits; discarded as a pivot, kept as a qualifier.
3. JA4X of the certificate → 9 hosts across 4 domains, all with the same certificate template.
4. Compose: `cert fingerprint OR JA4X` + `port:443` − customer ASNs → 6 candidates after de-duplication.
5. Score: two High, three Medium, one Insufficient (`/infrastructure-hunt-scoring`).
6. Roles: two `c2-candidate`, one `payload-host`, three shared hosting (`/node-role-hypothesis`).
7. Validate the two High candidates in a sandbox, then convert to a JARM+cert watch.

Note what did not happen: no default-port query, no favicon hash from a blog, and JARM was never allowed to define the set.

## Reading results

| Observation | Reading |
|---|---|
| default port or product string only | the internet's population of that software, not a campaign |
| JARM cluster spanning unrelated orgs | one framework build, many operators |
| certificate match with different content | same host or certificate, redeployed |
| favicon match with hundreds of hits | default kit favicon: unconfigured servers |
| one hit with a matching body hash | strongest lead in the set — validate it first |
| zero hits | engine coverage; test the same value in a second engine |

## Rules that outrank any query

1. **Never publish a default-port sweep as a finding.** It is a census, not intelligence.
2. **Never block from a hunt.** Hunting is discovery; blocking needs the playbook's rails (`/defensive-playbook-generation`).
3. **Never fetch a payload.** Use sandbox extraction; downloading it yourself is sample handling, with sample-handling rules.
4. **Do not probe hosts actively** without authorisation. Query the indexes instead.
5. **Record the query, engine and date** for every hit. An unreproducible hunt is an anecdote.

## Failure modes

- **Copied hashes.** Favicon and JARM values in writeups are frequently for a version that no longer exists, or were computed differently.
- **Single-engine absence.** FOFA's silence about an EU host is not evidence of absence.
- **Category doubling.** `port:8443 http.server:"nginx"` is not corroboration.
- **Ignoring your own estate.** Hunts that include the customer's own scanners produce instant false positives and destroy trust in the rule.
- **Hunts that never become monitors.** A one-off query expires in a week; the campaign does not.
- **Mixing discovery with attribution.** Finding a Cobalt Strike server says nothing about who runs it (`/rarity-weighted-attribution`).

## Related skills

| Need | Skill |
|---|---|
| Fingerprint mechanics and durability | `/fingerprint-pivoting` |
| Rank the survivors | `/infrastructure-hunt-scoring` |
| Roles for each hit | `/node-role-hypothesis` |
| Screen query values first | `/pivot-noise-suppression` |
| Keep the hunt running | `/infrastructure-drift-monitoring` |
| Engine access | `/lookup-shodan`, `/lookup-censys`, `/lookup-fofa`, `/lookup-zoomeye`, `/lookup-netlas`, `/lookup-urlscan`, `/lookup-silentpush`, `/lookup-validin` |
| Exposed security and AI tooling | `/c2-tool-exposure-check` |
| What to do with the findings | `/defensive-playbook-generation` |
