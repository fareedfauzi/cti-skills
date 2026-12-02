---
name: infrastructure-clustering
description: "Use when deciding whether hosts, samples or domains actually belong together: \"are these the same operator\", \"cluster these indicators\", \"is this one campaign\", \"do these share infrastructure\", \"can we link these samples\". Grades each shared feature by strength — config, code and protocol artefacts are strong, shared certificates, favicons and JARMs are not — then requires category diversity before calling a relationship strong. Returns a verdict per pair, the evidence behind it, and what was excluded as a lead."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, infrastructure, clustering, pivoting, correlation]
  tradecraft: true
---

# Infrastructure clustering

Everything on the internet shares something with something. A cluster is not a set of hosts with overlaps; it is a set of hosts whose overlaps are the kind that only the same operator produces.

The failure is usually the same: three hosts share a Cloudflare nameserver pair, a Let's Encrypt issuer and the same ASN, someone draws a circle, and a campaign is invented. Meanwhile a shared unique config key — the strongest evidence available short of code — sits unremarked in the same dataset.

This skill grades features by category and strength, and requires diversity before it will call a relationship strong.

Method implemented in `scripts/cluster_strength.py`. Standard library, no network.

## When to invoke

- "are these the same operator", "cluster these", "is this one campaign"
- before publishing a cluster in a product, or before a hunt is narrowed to "the actor's infrastructure"
- reviewing a vendor's cluster diagram and asking what is actually load-bearing
- linking samples, not just hosts

Not here: ranking candidates for investigation (`/infrastructure-hunt-scoring`), roles (`/node-role-hypothesis`), or deciding whether to pivot on a value (`/pivot-noise-suppression`).

## Feature strength

| Strength | Categories and kinds | What it means |
|---|---|---|
| **STRONG** | `config` / `config_key` / `campaign` (CONFIGURATION), `protocol` (PROTOCOL), `pdb` (DEVELOPER_ARTIFACT), exact `hash` (MALWARE) | the artefact is an output of the same build process or configuration |
| **SUPPORTING** | `certificate`, `pdns`, `favicon_hash`, `domain`, `ip`, `url` (INFRASTRUCTURE); `jarm`, `ja3(s)`, `ja4(x)`, `user_agent`, `uri_path` (PROTOCOL); `mutex`, `pipe` (BEHAVIOR); `tlsh`, `ssdeep`, `imphash`, `yara`, `rich_hash` (MALWARE); `cti_reference` | consistent with one operator, also consistent with shared hosting, a shared kit or a shared builder |
| **WEAK** | `asn`, `registrar` (INFRASTRUCTURE); `attack` (TTP); `malware_family` (MALWARE); `country` (VICTIMOLOGY) | background: needs other evidence to mean anything |
| **CONTRADICTING** | `protocol` mismatch, `architecture`, `config_schema`, `victimology`, `code_lineage` | positive evidence *against* the same operator |

Values in `COMMON_VALUES` — `Mozilla/5.0`, `cloudflare`, `Let's Encrypt`, `nginx`, `Cobalt Strike`, `T1059` — are dropped before scoring. They appear in every hunt and therefore discriminate nothing.

## Decisive rules

Applied in order; the first match wins. `categories` counts distinct categories among strong and supporting features.

| Verdict | Rule |
|---|---|
| `CONTRADICTORY` | contradicting ≥ strong + supporting |
| `STRONG_RELATIONSHIP` | ≥2 strong from ≥2 categories |
| `STRONG_RELATIONSHIP` | ≥1 strong + ≥3 supporting across ≥3 categories |
| `MODERATE_RELATIONSHIP` | ≥1 strong + ≥1 supporting |
| `MODERATE_RELATIONSHIP` | ≥3 supporting across ≥2 categories |
| `MODERATE_RELATIONSHIP` | exactly one strong, nothing else — verify it is not a reused template |
| `WEAK_RELATIONSHIP` | only supporting or weak overlaps: a lead |
| `INSUFFICIENT_EVIDENCE` | nothing usable |

A cluster is suggested only when at least one pair reaches STRONG or MODERATE with corroboration. Weak pairs are reported as leads and excluded from membership. Contradicted pairs are reported separately and never silently dropped.

## Running it

```bash
cat > features.json <<'JSON'
{"shared_features": [
   {"kind": "certificate_sha256", "value": "a1b2c3d4e5", "entities": ["hostA", "hostB"]},
   {"kind": "config_key", "value": "Gq7x9ZpLmW", "entities": ["hostC", "hostD"]},
   {"kind": "pdb", "value": "C:\\Users\\dev\\proj\\loader.pdb", "entities": ["hostD", "hostE"]}
 ],
 "contradictions": [
   {"kind": "protocol", "value": "tls13 vs plain-http", "entities": ["hostA", "hostB"]}
 ]}
JSON
python3 skills/infrastructure-clustering/scripts/cluster_strength.py --input features.json
python3 skills/infrastructure-clustering/scripts/cluster_strength.py --input features.json --json
```

Output per pair:

```
MODERATE_RELATIONSHIP  hostD ~ hostE
  strong 1 · supporting 0 · weak 0 · contradicting 0 · categories 1
  One strong overlap without corroboration: confirm it is not a shared template or reused builder.
```

## Analyst overrides

Two overrides are legitimate, and both must be documented in the product:

1. **Promote** — a single strong overlap the analyst knows is unique (a bespoke loader's PDB path with a named developer, an internal campaign identifier) may be raised to STRONG_RELATIONSHIP with the reason stated.
2. **Demote** — a shared certificate that resolves to a hosting provider's default, or a config key that turns out to be a kit default, drops out entirely.

Overrides belong in the record, not in a private spreadsheet. A cluster whose only support is an override is a hypothesis.

## What clustering cannot settle

- **Same operator, different campaigns.** Strong overlap proves shared tooling, not shared tasking. Two clusters can share a builder and belong to different customers of the same loader.
- **Different operators, same kit.** Commodity kits are sold to many. A shared config *schema* is not a shared config *value*.
- **Time.** Infrastructure clusters are snapshots. Two hosts that shared an address six months apart may share nothing but an ISP.
- **Attribution.** A cluster is a technical object; the actor behind it is a separate argument (`/rarity-weighted-attribution`).

## Failure modes

- **Certificate-first clustering.** Certificates and JARM group hosting neighbours. They are pivot keys, not cluster criteria.
- **Transitive closure.** A~B by certificate and B~C by favicon does not make A~C a cluster; score each pair and let the weak links stay weak.
- **Counting providers as corroboration.** Five services echoing one certificate is one feature.
- **Dropping contradictions.** A protocol mismatch between two hosts sharing a certificate is the most informative line in the dataset.
- **Cluster without a boundary test.** State what would falsify the cluster: a contradictory config schema, a different builder, a victimology that does not fit.

## Related skills

| Need | Skill |
|---|---|
| Screen values first | `/pivot-noise-suppression` |
| Fingerprint pivot keys | `/fingerprint-pivoting` |
| Rank the members | `/infrastructure-hunt-scoring` |
| Roles inside the cluster | `/node-role-hypothesis` |
| Competing hypotheses | `/ach`, `/key-assumptions-check` |
| Sample-level similarity | `/malware-analysis`, `/yara-writing` |
| Operator behind the cluster | `/rarity-weighted-attribution` |
