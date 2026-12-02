---
name: defensive-playbook-generation
description: "Use when asked what to do about a set of indicators or an infrastructure cluster: \"what should the SOC do\", \"write the playbook\", \"can we block this\", \"what do we block\", \"actions for this campaign\", \"containment plan\". Derives prioritised SOC actions from node roles — investigate C2, hunt payload downloads, pin DNS on rotating hosts — and hard-codes the guard rails that prevent self-inflicted outages: never block shared/CDN addresses by IP, never action weakly linked nodes, never block on a fingerprint alone."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, soc, playbook, containment, guardrails]
  tradecraft: true
---

# Defensive playbook generation

A playbook is not a list of every IOC a feed returned. It is a short, ordered set of actions, each justified by a node's role, each with an explicit statement of what evidence authorises it and what it must not be applied to.

The failure mode this skill exists to prevent is the collateral outage: a team blocks a CDN address, a mail provider's sending IP, or a certificate fingerprint's host and takes out a business service. The second failure is the opposite: nothing gets actioned because everything is "malicious" with no priority.

## When to invoke

- "what should the SOC do", "write the playbook", "containment plan", "response actions"
- after `/node-role-hypothesis` has assigned roles and someone has to act on them
- when a customer asks "can we block this" and the answer needs to be nuanced per node
- when an existing block list is being reviewed and the blast radius is unknown

Not here: which nodes to hunt (`/infrastructure-hunt-scoring`, `/c2-hunting-queries`), whether an indicator is malicious (`/ip-investigation` and friends), or the long-form written product (`/intelligence-writing`).

## Action tiers

Order matters. A playbook that leads with blocking teaches the reader to block first.

| Tier | Meaning | Typical role | Authorised by |
|---|---|---|---|
| **CRITICAL GUARD RAIL** | what must *not* be done | `shared-infrastructure`, multi-tenant cert | any shared marker present |
| **REVIEW** | investigate before containing | `c2-candidate`, `payload-host`, seed with malicious telemetry | ≥2 evidence items or confirmed malicious telemetry |
| **MEDIUM** | hunt and instrument | certificates, JARM/JA3/favicon fingerprints, DDNS domains | pivot artefacts that survive rotation |
| **LOW / GUARD RAIL** | leads only, never actioned | weakly linked nodes (<45% relationship confidence) | graph position alone |
| **INFO** | baseline monitoring | no role assigned | insufficient evidence |

### The three hard guard rails

1. **Never block shared or CDN infrastructure by IP.** Enforce at the FQDN, URL path or certificate layer instead. An address that serves thirty unrelated domains is not the actor's; it is a platform the actor rented.
2. **Never auto-action weakly linked nodes.** A node reached by a 30%-confidence pivot is a correlation lead. Put it in passive SIEM correlation, not in a block list.
3. **Never block on a fingerprint alone.** JARM, JA3S, favicon hashes and certificate subjects are shared by design. They are hunting instruments — the thing that finds *dormant* siblings after a domain rotates — not block criteria.

## Procedure

1. **Start from roles.** No role, no action. If the input is a bare indicator list, run `/node-role-hypothesis` first; otherwise you are guessing at purpose from reputation.
2. **Emit the shared-infrastructure rail first**, even if it applies to one node. It changes how every later action is read.
3. **One action per role per tier**, with the indicators listed and defanged.
4. **Give each action an authorising sentence.** "3 samples communicate with this node" — not "suspicious".
5. **Name the verification step** for every REVIEW item. Investigation without an exit condition becomes permanent.
6. **Add the coverage action** when an attribution hypothesis exists: validate detection coverage for the techniques that carried the hypothesis — and label it as a hypothesis.
7. **If no role is assignable**, say so and ask for the evidence that would change it. Baseline monitoring is a legitimate output; a fabricated action is not.

## Template

```yaml
playbook:
  - priority: CRITICAL GUARD RAIL
    category: Do Not Block by IP
    title: Avoid IP-level blocking on shared / CDN infrastructure
    indicators: [hxxps://cdn[.]example[.]net, 198[.]51[.]100[.]9]
    guidance: >-
      Do not block these addresses at the IP layer; they serve unrelated legitimate
      services. Enforce blocks at the FQDN, URL path or TLS certificate layer.
    authorises: "cloud-provider marker; one address serves 41 domains"
    verify: "confirm the tenant-specific hostname before any block"

  - priority: REVIEW
    category: C2 Investigation
    title: Investigate 2 possible C2 node(s)
    indicators: [evil[.]example, 203[.]0[.]113[.]42]
    guidance: >-
      Hunt DNS, proxy and EDR telemetry for repeated outbound connections with regular
      intervals or jitter. Confirm C2 behaviour and check for shared hosting before
      deciding whether to contain the destination.
    authorises: "3 samples communicate with this node; ThreatFox botnet_cc"
    verify: "beacon pattern in proxy logs over >=24h, or sandbox rerun"
    exit: "if no beaconing in 7 days of telemetry, downgrade to hunting lead"
```

## Role → action reference

| Role | Action | Do not |
|---|---|---|
| `c2-candidate` | hunt egress, confirm beaconing, then block destination at FQDN | block by IP; block before beacon confirmation |
| `payload-host` | hunt proxy/EDR file downloads; block the exact URL or file | block the whole host when only one path is malicious |
| `phishing-host` | submit for takedown, block URL and add lookalike monitoring | block the hosting platform |
| `shared-infrastructure` | allow-list the platform, monitor for actor-specific hostnames | block by IP or ASN |
| `fast-flux-dns` | alert on parent FQDN queries, monitor resolution churn | rely on static IP firewall rules |
| `shared-certificate` | hunt the fingerprint across Zeek/Suricata/CT logs | block hosts presenting a shared certificate |
| sample hash | EDR process/file hunt, add to detonation queue | hash-block alone as the only control |
| weakly linked node | passive SIEM correlation only | auto-block, or promote into a product |
| no role | baseline monitoring, request more evidence | invent an action |

## Proportionality check

Before a playbook ships, answer these four questions in one line each:

1. **Blast radius** — how many unrelated services share this address, certificate or platform?
2. **Reversibility** — can this block be lifted within minutes, and who has the authority?
3. **Evidence strength** — does the action need Moderate or is it justified by confirmed telemetry?
4. **Coverage gain** — does this action catch the next stage, or only the snapshot in hand?

An action that cannot answer (1) is not ready. DNS-layer blocking is usually preferable to IP-layer for exactly this reason: it is narrower, and it fails visibly rather than silently.

## Sequencing for a live intrusion

When the playbook is for an active incident rather than a research handover, swap the tiers for time order:

1. **Contain what is confirmed** — only what your own telemetry shows (EDR isolation, credential reset, session revocation).
2. **Hunt in parallel** — the REVIEW items, running while containment is in place.
3. **Instrument for the next move** — fingerprint hunting, DDNS monitoring, CT monitoring for re-registration.
4. **Only then publish blocks** — with blast radius stated, owner named and expiry date set.

Every block gets an expiry. Permanent blocks accumulate into an untested, unowned list that eventually breaks something.

## Failure modes

- **Block-list as playbook.** Twenty indicators with no roles, no priority, no verification step.
- **Shared node blocked as actor infrastructure.** The classic self-inflicted outage; the guard rail exists for this.
- **Attribution used as an authorising basis.** "We blocked it because we think it is APT29" — attribute to prioritise, never to justify a block.
- **No exit condition.** Every REVIEW item needs a downgrade path, or the SOC carries it forever.
- **Defanged lists that leak.** Defang in the playbook, block with real values, and keep the two apart.
- **Playbook with no owner.** Each action needs the team that executes it (SOC, network, endpoint, IR).

## Related skills

| Need | Skill |
|---|---|
| Roles for the nodes | `/node-role-hypothesis` |
| Which candidates are worth hunting | `/infrastructure-hunt-scoring` |
| Queries to hunt with | `/c2-hunting-queries` |
| Detection coverage for the hypothesis | `/control-coverage-mapping` (and the org's rule corpus) |
| Long-form campaign assessment | `/intelligence-writing` |
| Wording that survives review | `/attribution-language-guardrails` |
