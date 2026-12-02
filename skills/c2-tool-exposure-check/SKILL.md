---
name: c2-tool-exposure-check
description: "Use when checking whether a C2, phishing, RAT or AI-agent tool is exposed on the internet, or when a query for one keeps matching the wrong things: \"is this Cobalt Strike exposed\", \"find exposed GoPhish panels\", \"scan for Havoc servers\", \"is that a real team server\", \"exposed Nessus\", \"is this AI agent console hostile\". Gives per-tool passive query shapes, the verification ladder that separates a deployment from a documentation page, and the reporting language for exposure versus attribution."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, exposure, c2, verification, hunting]
  tradecraft: true
---

# Tool exposure check

Somebody, somewhere, has exposed a Cobalt Strike team server, a GoPhish panel, a Nessus scanner or an AI agent console to the internet. A passive query will find it in seconds. The hard part is the next three minutes: deciding whether the hit is a real deployment, a vendor demo, a training lab, a customer, a honeypot, or a blog post whose title says the tool's name.

Curated fingerprints per tool and per engine: `references/profiles.md`.

This skill covers **exposure** — is the thing there, whose is it, is it supposed to be. It does not attribute the operator; an exposed panel is a misconfiguration finding until the ownership check says otherwise.

## When to invoke

- "is this Cobalt Strike exposed", "find exposed GoPhish panels", "scan for Havoc servers"
- a hunt result that matches a tool's name and needs verification before it goes in a product
- an exposure-monitoring run reporting a "new host" for a tool you track
- "is this AI agent console hostile" — increasingly common, and the usual answer is "no, it is a researcher's"
- pre-publication review of a claim that something is attacker infrastructure

Not here: hunting a specific campaign (`/c2-hunting-queries`), producing infrastructure leads from a fingerprint (`/fingerprint-pivoting`), or ranking candidates (`/infrastructure-hunt-scoring`).

## Tool classes and what a match means

| Class | Examples | A match means |
|---|---|---|
| C2 framework (commercial/red team) | Cobalt Strike, Sliver, Mythic, Havoc, Covenant, SuperShell, VSHELL, PandaC2, Hak5 Cloud C2, Geacon Pro | a deployment exists; authorised testing is the most common explanation |
| Phishing framework | GoPhish, Evilginx | a phishing or simulation panel; GoPhish's `X-Gophish-*` headers are near-unique |
| RAT / stealer panel | AsyncRAT, Quasar, RisePro, Shadow C2, Amadey, Laplac, Immortal Dropper | a malware control panel — higher prior for hostile use, still needs verification |
| Security scanner | Nessus, Acunetix, OpenVAS, Nexpose, Burp Enterprise, Locust, PiKVM | **exposure, not C2** — a scanner on the internet is a target, not an attack |
| AI red-team / agent console | ARTEX family, CyberStrikeAI, CyberStrike, PentAGI, Strix, ScopeWeaver, Agent Zero, RedAmon, Cairn, Xalgorix, Decepticon, redcell | authorised research deployment is the default hypothesis |

The AI-console class is where overclaiming is now most common. These tools are new, poorly fingerprinted, actively renamed, and frequently self-hosted by security teams.

## Verification ladder

Run every rung before writing anything. Stop at the first rung that fails.

| Rung | Check | Failure means |
|---|---|---|
| 1 | page title or path matches the tool | marketing page, docs, tutorial, fork — or nothing |
| 2 | certificate (issuer/subject or SHA-256) matches a default build | renamed build, different product, TLS termination proxy |
| 3 | body hash or response-header hash matches | a look-alike; do not escalate |
| 4 | ownership: WHOIS/ASN/org, certificate org, reverse DNS | unattributed — say so, do not assume hostile |
| 5 | intent: vendor demo, training lab, customer, honeypot, research | an authorised deployment is **not a finding** |

A title match alone is a candidate. It is never a finding, and never "attacker infrastructure".

## Query shapes

```
# Cobalt Strike — certificate first, product string second
services.tls.certificates.leaf_data.issuer.common_name="Major Cobalt Strike"   # Censys
product:"Cobalt Strike Beacon"                                                 # Shodan
app="Cobalt Strike"                                                            # FOFA

# Sliver — subject/issuer pair, then content
services.tls.certificates.leaf_data.subject.common_name:multiplayer
  and services.tls.certificates.leaf_data.issuer.common_name:operators         # Censys
http.title:"Index of" http.html:"sliver-c2"                                    # Shodan

# GoPhish — response headers beat titles
services.http.response.headers.key="X-Gophish-Id"                              # Censys
http.html:"gophish" -title:"Gophish"                                           # Shodan
```

Full table for all 40 profiles: `references/profiles.md`. Always exclude your own and customer space (`-asn`, `-org`, `-country`) before reading results.

## Snapshot discipline

`/infrastructure-drift-monitoring` or any exposure-monitor run needs two extra fields per host, or it will report churn as news:

- `first_checked` — the first time your monitor saw this host for this tool.
- `last_checked` — the last confirmation.

A host observed today that was observed last month is not a new exposure. A host that disappeared and returned is a re-deployment. Report deltas, not censuses.

## Reporting language

| Certainty | Sentence |
|---|---|
| title only | "a host whose page title matches <tool>; unverified" |
| certificate or header confirmed, owner unknown | "an exposed <tool> deployment, consistent with a default build" |
| owner identified, authorised | "an authorised deployment belonging to <org>; no finding" |
| owner identified, unauthorised | "an internet-exposed <tool> console belonging to <org>" |
| family-level fidelity | "consistent with the ARTEX family; the specific fork cannot be determined" |

Never write "attacker infrastructure" for an exposed scanner, a misconfigured lab, or a console whose owner you have not identified.

## Rules that outrank the query

1. **Do not log in, submit to, or scan the panel.** A page fetch to confirm a title is the limit; anything more is unauthorised access.
2. **Do not publish a customer's or a partner's exposure without their knowledge.** Coordinate first; the finding is theirs.
3. **A honeypot is a legitimate answer.** If a "team server" offers a free shell, stop.
4. **Renamed builds break titles, not certificates or hashes.** Prefer the artefact that survives a rebrand.
5. **Exposure is not compromise.** Nothing here says the owner was attacked, or that they attacked anyone.

## Failure modes

- **Name collision.** "Cobalt Strike" the product, the blog, the course, the YouTube mirror.
- **Vendor demos.** Security vendors host live instances to demo their own detection. They match perfectly.
- **Forks.** ARTEX derivatives share icons and titles; Sliver forks change strings; Quasar clones keep the name.
- **Stale index.** Providers return a cached banner from years ago; the host now runs something else.
- **Monitor churn as news.** Reporting every scan as a new exposure destroys the monitor's credibility in a week.
- **Attribution creep.** "Exposed and default-configured" drifting into "the actor's server" in the third revision of the deck.

## Related skills

| Need | Skill |
|---|---|
| Full hunt chain for a framework | `/c2-hunting-queries` |
| Fingerprint durability | `/fingerprint-pivoting` |
| Rank and expand the hit set | `/infrastructure-hunt-scoring` |
| Roles for confirmed nodes | `/node-role-hypothesis` |
| Attacker or authorised: the argument | `/rarity-weighted-attribution`, `/ach` |
| Keep the check running over time | `/infrastructure-drift-monitoring` |
| Exposure wording in a product | `/quality-control`, `/attribution-language-guardrails` |
| Engine access | `/lookup-shodan`, `/lookup-censys`, `/lookup-fofa`, `/lookup-zoomeye`, `/lookup-netlas` |
