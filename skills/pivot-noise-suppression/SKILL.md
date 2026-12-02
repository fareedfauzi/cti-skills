---
name: pivot-noise-suppression
description: "Use when results look implausibly large, the same hosts keep reappearing, or before pivoting or publishing a block list or the same hosts keep reappearing: \"thousands of results\", \"why do all my pivots lead here\", \"is this a real pivot\", \"clean this indicator list\", \"why is Cloudflare in every result\". Screens values for public resolvers, CA/OCSP plumbing, sandbox and reporting platforms, CDN and shared-platform apexes, URL shorteners, truncated placeholders, private address space and generic search terms — and names the pivot that would work instead."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, pivoting, hygiene, infrastructure, guardrails]
  tradecraft: true
---

# Pivot noise suppression

Most bad hunts are not bad queries. They are good queries against the wrong value: a public resolver, a certificate authority's OCSP host, a sandbox URL, a CDN apex, or a truncated field that a provider returned with an ellipsis.

Each of these has a signature in the result set — implausibly many hits, results that cluster around one platform, the same three hosts appearing for every seed — and each has a correct pivot that the analyst usually did not know to use.

This is the hygiene pass that runs before `/infrastructure-hunt-scoring`, `/infrastructure-clustering` and anything that ends in a block list.

Method implemented in `scripts/pivot_check.py`. Standard library, no network, no key.

## When to invoke

- before any pivot run, on the seed and on every value you intend to reuse
- "thousands of results", "why do all my pivots lead here"
- cleaning an indicator list received from a feed, a partner or a customer
- reviewing a block list whose blast radius is unknown
- as part of a hunt template's step zero

Not here: for ranking candidates (`/infrastructure-hunt-scoring`), roles (`/node-role-hypothesis`) or actor attribution (`/rarity-weighted-attribution`).

## What gets filtered, and why

| Class | Examples | Why it cannot be a pivot |
|---|---|---|
| Public resolvers | 8.8.8.8, 1.1.1.1, 9.9.9.9, 208.67.222.222 | they appear as the *resolver* in every log line, never as the destination |
| CA and certificate plumbing | `ocsp.digicert.com`, `crl.sectigo.com`, `*.usertrust.com` | present with every certificate ever issued; pivoting on them returns the internet |
| Reporting and sandbox platforms | virustotal, urlscan, any.run, tria.ge, ThreatFox, crt.sh, Censys, Shodan | these are where evidence is *published*, not where activity happens |
| Shared platforms and CDN edges | Cloudflare, Akamai, Fastly, CloudFront, GitHub Pages, ngrok, `*.workers.dev` | one address or apex serves thousands of unrelated tenants |
| URL shorteners | bit.ly, t.co, tinyurl, cutt.ly | the redirect target is the indicator; the shortener is transport |
| Placeholders and truncation | `n/a`, `-`, `unknown`, `0.0.0.0`, `127.0.0.1`, `t13d1516h2_8dae...`, `{{value}}` | the provider returned nothing, or truncated a field — re-query, do not pivot on a prefix |
| Private and reserved space | 10/8, 172.16/12, 192.168/16, 127/8, link-local, multicast | internal topology, not campaign infrastructure |
| Generic search terms | `login`, `admin`, `index`, `Apache`, `nginx`, `cpanel`, `IIS Windows Server` | matches millions of hosts: needs a second, distinctive signal |

## The correct pivot in each case

| Instead of | Use |
|---|---|
| a public resolver | the queried FQDN and its resolution history |
| an OCSP/CRL host | the certificate's **issuer + subject** pair, or its SHA-256 |
| a shared platform apex | the tenant-specific hostname or the URI path |
| a truncated hash or JARM | re-query the provider for the full field; never pivot on a 12-character prefix |
| a certificate alone | certificate + favicon + body hash as separate signals, scored (`/infrastructure-hunt-scoring`) |
| `AS13335` | the certificate or content served from that address |
| a search term | term + product banner + port + a content hash |

## Running it

```bash
python3 skills/pivot-noise-suppression/scripts/pivot_check.py 8.8.8.8 evil-c2.example ocsp.digicert.com crt.sh
python3 skills/pivot-noise-suppression/scripts/pivot_check.py --input values.json --json
cat indicators.txt | python3 skills/pivot-noise-suppression/scripts/pivot_check.py --fail-on-noise
```

Verdicts: `PIVOT` (usable), `REVIEW` (usable with a caveat — CDN hostname, JARM, IPv6), `SKIP` (noise, with the alternative named). `--fail-on-noise` exits 1, so it can gate a pipeline or a pre-publication check.

Example:

```
SKIP    8.8.8.8  (ip)
        public resolver or multicast address
        -> resolvers appear as the resolver, not the destination: use the queried FQDN
REVIEW  abc123.cloudfront.net  (domain)
        shared platform or CDN edge (cloudfront.net)
        -> hunt at the specific hostname or URI path; do not block or cluster at the platform apex
SKIP    t13d1516h2_8dae...  (truncated)
        value is visibly truncated
        -> re-query for the full field before pivoting on a prefix
```

## Rules that outrank the filter

1. **A shared marker changes what you may do, not what you may know.** A CDN address can still be the delivery path for one tenant. Record it, hunt the hostname, never block the address.
2. **Placeholders are a provider bug, not an indicator.** `0.0.0.0` and `n/a` in a feed mean that field failed. Quarantine the field, not the record.
3. **Truncation is silent data loss.** A JARM displayed as `29d29d...` in a UI is complete in the API. Re-query before concluding the fingerprint is short or malformed.
4. **Private space in external intelligence is a red flag about the source.** Internal ranges cannot be campaign infrastructure; if a feed gives you one, the feed is reporting a scan artefact or an internal leak.
5. **Noise filtering is not evidence filtering.** A value that passes this check is *pivotable*, not *malicious*. Nothing here changes a verdict.

## Six-result test

Before trusting any pivot run, apply this test to the output:

| Observation | Likely cause |
|---|---|
| thousands of hits, all different | the value is generic (port, ASN, banner) |
| hits cluster on one platform | shared infrastructure; you have found the host, not the actor |
| the same three hosts for every seed | reporting/sandbox platform in the loop |
| results in a single /16 you do not own | resolver or internal enumeration |
| a partial hash matches everything | truncation |
| zero hits | the value may be fine; the provider may not cover it — say which, do not conclude absence |

## Failure modes

- **Filtering at the end.** Noise removed after ranking means the ranking was wrong; filter first.
- **Blanket-blocking shared platforms.** The most damaging version of this skill's own advice: never "just exclude Cloudflare" from a dataset that might contain the tenant's hostname.
- **Treating an empty result as a negative.** Absence of pivots is a coverage statement, not a fact about the indicator.
- **Silent truncation in exports.** When you export an indicator list, export full values and mark truncation explicitly.
- **Filter drift.** Provider lists change; the built-in lists are a floor, not a census. Add your own recurring noise hosts as you find them.

## Related skills

| Need | Skill |
|---|---|
| Rank what survives the filter | `/infrastructure-hunt-scoring` |
| Cluster the survivors | `/infrastructure-clustering` |
| Fingerprint keys worth pivoting on | `/fingerprint-pivoting` |
| Roles for the resulting hosts | `/node-role-hypothesis` |
| Block/no-block decisions | `/defensive-playbook-generation` |
| Indicator hygiene in a product | `/indicator-classification`, `/ioc-export` |
