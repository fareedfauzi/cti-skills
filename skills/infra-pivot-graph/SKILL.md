---
name: infra-pivot-graph
description: "Use when an investigation is expanding beyond a handful of indicators and needs structure: \"map this infrastructure\", \"build a pivot graph\", \"how deep should I pivot\", \"this is getting too big\", \"how do I record what I found\", \"export the graph\". Covers seed → pivot → evidence → graph discipline: depth and node budgets, provenance on every edge, when to stop, how to make the graph reproducible, and what the graph must never be used to claim."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, infrastructure, pivoting, graph, method]
  tradecraft: true
---

# Infrastructure pivot graph

Pivoting has a natural failure point, and it is not technical. Somewhere around the fourth hop the analyst stops being able to say which host came from which query, starts treating provider "related" fields as edges, and ends up with a diagram that looks like a campaign and cannot be defended line by line.

A pivot graph is a record of reasoning, not a picture of the internet. This skill is the discipline that keeps it defensible: bounded depth, budgeted nodes, provenance on every edge, and a stated stopping condition.

## When to invoke

- "map this infrastructure", "build a pivot graph", "how deep should I pivot"
- the investigation has grown past about ten nodes and queries are no longer reproducible
- handing a graph to a colleague, a customer or a court
- deciding whether a saved investigation is worth re-running (`/infrastructure-drift-monitoring`)

Not here: the mechanics of a specific pivot (`/fingerprint-pivoting`, `/indicator-pivoting`), ranking (`/infrastructure-hunt-scoring`), clustering (`/infrastructure-clustering`).

## The four layers

Keep them separate in the record, or the graph becomes unfalsifiable.

| Layer | Content | Must carry |
|---|---|---|
| Seed | the indicator under investigation | source, time received, why it is in scope |
| Capability | what you asked the pivots about (certificate, JARM, favicon, PDNS, body hash) | the exact query string, engine, date |
| Evidence | each hit | engine, timestamp, `first_seen`/`last_seen`, raw fields kept |
| Graph | nodes and edges | edge type, confidence, whether the edge is *observed* or *provider-inferred* |

An edge that came from a provider's "related" field is **provider-inferred**. Mark it. Half of all over-claimed infrastructure graphs are provider inferences presented as observations.

## Depth and budget

| Setting | Default | Rationale |
|---|---|---|
| Max depth | 2 hops | beyond that, precision collapses and every graph converges on Cloudflare |
| Node budget | 50 per investigation | forces ranking (`/infrastructure-hunt-scoring`) instead of enumeration |
| Query budget | 20 per investigation | each query is a paid call and a decision |
| Minimum relationship confidence to expand | 0.45 | weaker hops are recorded, not expanded |
| Fan-out limit per node | 8 | a node returning 400 hits is a pivot error, not a lead |

When the budget is hit, **stop and rank**. Expanding further is almost always cheaper than analysing what you already have — which is why it gets done instead.

## Procedure

1. **Write the seed record** before the first query: value, type, source, time, question being asked.
2. **Run one pivot at a time** and record the query verbatim. A graph you cannot reproduce is an anecdote.
3. **Screen every pivot value** with `/pivot-noise-suppression` first; shared platforms and resolvers destroy depth budgets instantly.
4. **Record hits with their raw fields**, not with your summary of them. Summaries lose the `last_seen` you will need in three weeks.
5. **Score before expanding** (`/infrastructure-hunt-scoring`); expand only Medium and above.
6. **Assign roles as you go** (`/node-role-hypothesis`) — role tells you which node deserves the next hop.
7. **Stop at the budget or at diminishing returns**, whichever comes first, and write the stopping condition into the record.
8. **Export the whole thing**, queries included, so the graph can be re-run and diffed.

## Graph record format

```yaml
investigation:
  id: inv-2026-12-001
  seed: {value: "update[.]example[.]com", type: domain, source: "sandbox report 2026-11-30"}
  budgets: {depth: 2, nodes: 50, queries: 20}
  stopped_because: "node budget reached; 6 nodes scored Medium or above"
queries:
  - {id: q1, engine: censys, capability: certificate_sha256, query: "services.tls...=<sha>", at: 2026-12-01T09:12Z}
nodes:
  - {id: n1, value: "203.0.113.42", type: ip, first_seen: 2024-06-01, last_seen: 2026-11-29,
     roles: [c2-candidate], score: 69, source_query: q1}
edges:
  - {from: n1, to: n2, type: shares_certificate, confidence: 0.8, observed: true, source_query: q1}
  - {from: n2, to: n3, type: provider_related, confidence: 0.3, observed: false, source_query: q2}
```

## Stopping conditions

Say which one applied. "I stopped looking" is not a finding.

- **Budget** — depth, node or query limit reached.
- **Diminishing returns** — three consecutive pivots produced no node scoring Medium or above.
- **Boundary** — the next hop leaves the actor's infrastructure (shared platform, CA plumbing, resolver).
- **Contradiction** — the graph's own evidence says the cluster is not one (`/infrastructure-clustering`).
- **Scope** — the question has been answered; further pivoting is research, not this case.

## What a graph may and may not claim

| Legitimate | Not legitimate |
|---|---|
| "these nodes share a certificate issued from the same template" | "these nodes belong to one actor" |
| "the seed resolved to these addresses in this period" | "the actor owns this infrastructure" |
| "six nodes scored Medium or above" | "a campaign of six servers" |
| "provider X infers a relationship between A and B" | "A and B are related" |

The graph is a technical artefact. Attribution, intent and campaign status are arguments made elsewhere (`/rarity-weighted-attribution`, `/ach`).

## Failure modes

- **Unlabelled inference.** Provider "related" edges drawn the same as observed ones.
- **Depth without scoring.** Two hops on weak signals produce a graph of the internet.
- **Undated everything.** Provider indexes return years-old fields; a node without `last_seen` invites a present-tense claim.
- **Lossy summaries.** Storing your paraphrase instead of the provider's fields, then needing the field.
- **One-directional records.** Recording what you found but not what you asked and did not find. Absence of results is part of the case, with its coverage limits.
- **Graph as product.** Shipping the diagram because it is impressive, without the role table, scoring or attribution reasoning that make it mean something.

## Related skills

| Need | Skill |
|---|---|
| Pivot mechanics | `/indicator-pivoting`, `/fingerprint-pivoting` |
| Noise screening | `/pivot-noise-suppression` |
| Ranking and expansion decisions | `/infrastructure-hunt-scoring` |
| Cluster vs lead | `/infrastructure-clustering` |
| Node roles | `/node-role-hypothesis` |
| Re-running the graph over time | `/infrastructure-drift-monitoring` |
| Case record-keeping | `/campaign-tracking` |
| Actions for the confirmed nodes | `/defensive-playbook-generation` |
