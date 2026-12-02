---
name: node-role-hypothesis
description: "Use when you have a set of related hosts, domains or URLs and need to say what each one is for: \"which of these is the C2\", \"what is this node doing\", \"is this the payload host\", \"is this shared hosting or theirs\", \"why does this domain rotate IPs\". Assigns explainable functional roles — c2-candidate, payload-host, phishing-host, shared-infrastructure, fast-flux-dns, shared-certificate — from graph position and explicit classifications, with per-role evidence and a confidence that is capped at Moderate because passive data never shows the packet."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, infrastructure, roles, pivoting, enrichment]
  tradecraft: true
---

# Node role hypothesis

A list of related infrastructure is not yet intelligence. The useful question is what each node *does*: which one the malware talks to, which one serves the payload, which one is a CDN edge that belongs to nobody, which one is a registrar's parking page. Role assignment is what turns a graph into a targeting picture — and into a blocking recommendation that will not take out a customer's CDN.

Every role here is a **hypothesis with evidence**, not a verdict. Passive data shows certificates, DNS history, banners and archive records. It does not show the packet. So no role from this skill exceeds Moderate confidence, and each one says why it was assigned.

## When to invoke

- "which of these is the C2", "what is this host doing", "is this the payload host"
- after `/indicator-pivoting` or `/infrastructure-hunt-scoring` produced a candidate set and the question shifts from *related?* to *what role?*
- before writing blocking guidance, so `/defensive-playbook-generation` has something to work from
- when a hunt produces fifty hosts and someone has to say which three matter

Not here: whether two nodes belong to the same cluster (`/infrastructure-clustering`), how much a candidate scores (`/infrastructure-hunt-scoring`), or who operates it (`/rarity-weighted-attribution`).

## The six roles

| Role | What it means operationally | Typical evidence |
|---|---|---|
| `c2-candidate` | malware connects to it for tasking | explicit C2 classification, samples observed communicating, C2 tool exposure match, sandbox-extracted config |
| `payload-host` | serves or stages the next stage | explicit malware-download classification, samples downloaded from it, URLhaus distribution record |
| `phishing-host` | hosts the lure or credential page | phishing intel listing, lure URL pattern, credential-page fingerprint |
| `shared-infrastructure` | belongs to a platform, not the actor | CDN/cloud marker, GreyNoise RIOT benign-service, hosts many unrelated domains |
| `fast-flux-dns` | name resolves across many addresses, or sits under a DDNS provider | ≥5 distinct resolved IPs, DDNS suffix |
| `shared-certificate` | certificate links many hosts; useful as a pivot, dangerous as a block | certificate or JARM node covering ≥2 assets |

### Evidence rules

**Explicit classification beats inference.** Read role cues only from structured fields — provider classifications (`botnet_cc`, `malware_download`), role tags, ThreatFox/URLhaus threat types. Never infer "this is C2" from a tag called "apt" or from free-text commentary.

**Graph position beats prose.** A node with `communicates_with` edges to three samples is a C2 candidate whatever its reputation score says. A node with `downloaded_from` edges is a payload host.

**Shared markers win ties.** If any shared-infrastructure evidence exists, report the shared role *first*: it changes what may be blocked, and it explains why the other roles are weaker (a CDN edge can be a delivery path for one customer and a nuisance for the rest).

### Thresholds

| Signal | Threshold | Note |
|---|---|---|
| domains served by one IP | ≥30 | shared hosting / CDN edge |
| distinct IPs a name resolves to | ≥5 | rotation; fast-flux claims need flux behaviour, not just rotation |
| assets linked by one certificate | ≥2 | pivot-worthy |
| assets linked by one certificate | ≥25 | multi-tenant; do not cluster on it |
| communicating samples | ≥1 | any is meaningful; state the sample count |
| evidence items for Moderate | ≥2 per role | one item is Low |

## Confidence, and why it stops at Moderate

| Confidence | Required |
|---|---|
| Moderate | ≥2 independent evidence items for the role, and no shared-infrastructure contradiction |
| Low | one item, or a contradiction present |
| not assigned | no structured evidence — say so rather than guessing from a hostname |

The ceiling is deliberate. Anything above Moderate would claim knowledge of behaviour, and behaviour comes from a sandbox report (`/lookup-triage`, `/lookup-hybrid-analysis`) or from your own telemetry (`/lookup-sentinel`), not from passive pivoting. If a sandbox confirms beaconing, say "Moderate (passive), corroborated by sandbox behaviour" and cite the report — the ceiling applies to *this* method, not to the combined evidence.

## Procedure

1. **Collect the graph.** Nodes as `{asset_id, type (ip|domain|url|hash|certificate|fingerprint), value, shared_flags}`; edges with a relationship type (`resolves_to`, `communicates_with`, `downloaded_from`, `co_occurs`, `shares_certificate`, `listed_in_phishing`).
2. **Attach structured facts** per node: provider classifications, C2-tool exposure matches, sandbox extractions, phishing sources, DNS history counts. Keep free text out of this step.
3. **Assign roles in this order** — shared first, then C2, payload, phishing, DNS behaviour, certificate. Order matters: a shared role reframes the rest.
4. **Count evidence per role** and set confidence from the table above.
5. **Report the graph as a role table**, not as prose, so a reader can disagree with a specific row.
6. **State the contradictions** — a node classified both C2 and `shared-infrastructure` is the interesting case, not one to average away.

## Worked example

Input: four nodes, edges from a hash.

| Node | Evidence | Roles |
|---|---|---|
| `198.51.100.9` | 3 `communicates_with` edges, ThreatFox type `botnet_cc`, C2 exposure match on "Havoc" | `c2-candidate` Moderate (3 items) |
| `cdn.example.net` | Cloudflare marker, serves 41 domains | `shared-infrastructure` Moderate; do not block |
| `files.bad.example` | 2 `downloaded_from` edges, URLhaus `malware_download` | `payload-host` Moderate |
| `login.bad.example` | phishing listing, credential-page fingerprint, lure URL | `phishing-host` Moderate |

Blocking guidance that follows: block `files.bad.example` and `login.bad.example` on DNS and proxy; hunt `198.51.100.9` on egress but do not block until verified, because a C2 candidate from passive data can be a compromised legitimate host; never block `cdn.example.net`, and do not cluster on its certificate.

That last point is the whole value of the exercise: without roles, a team blocks the CDN.

## Failure modes

- **Role from a hostname.** `c2-update.example.com` is a naming convention, not evidence. Attackers read the same tutorials.
- **Reputation as role.** "Malicious" is not a role. A malicious IP that serves nothing is a nuisance; a clean domain that beacons is a C2.
- **Shared infrastructure reported as actor infrastructure.** CDN edges, public resolvers and CA plumbing appear in every hunt. Assign shared first.
- **Rotation described as fast-flux.** Rotation is normal for failover. Fast-flux requires fast TTL changes and continuously changing A records; check the TTL history before using the term.
- **Certificate clusters treated as actor clusters.** Shared certificates link hosting neighbours far more often than campaigns. See `/infrastructure-clustering`.
- **Over-trusting the graph.** Edges inherited from a provider's "related" field are that provider's inference. Keep edge provenance, and mark inherited edges.

## Response format

```yaml
nodes:
  - value: 198.51.100.9
    type: ip
    roles:
      - role: c2-candidate
        confidence: Moderate
        evidence:
          - "3 malware samples communicate with this node"
          - "ThreatFox classification: botnet_cc"
          - "C2 exposure index match: Havoc"
        contradicts: []
    do_not_block: false
    block_confidence: hunt-only
```

Then a short prose block: what the graph appears to be, which node to act on first, and what evidence would promote a role from Low to Moderate.

## Related skills

| Need | Skill |
|---|---|
| Build the candidate set | `/infrastructure-hunt-scoring`, `/indicator-pivoting` |
| Decide whether nodes are one cluster | `/infrastructure-clustering` |
| Live behaviour, not inference | `/lookup-triage`, `/lookup-hybrid-analysis` |
| Block, hunt or watch per role | `/defensive-playbook-generation` |
| Operator behind it | `/rarity-weighted-attribution` |
| Fingerprint pivots that produced the edges | `/fingerprint-pivoting` |
