---
name: rarity-weighted-attribution
description: "Use when asked to attribute activity to a threat group, or to say how much a piece of technical evidence actually narrows the field: \"who is behind this\", \"does this look like APT29\", \"score these candidates\", \"is Cobalt Strike enough to attribute\", \"how strong is this attribution\". Weights each indicator by how rare its associated tooling and techniques are across the ATT&CK corpus, then applies hard caps so commodity tooling, technique overlap or a single family can never carry a high-confidence attribution. Returns ranked candidates with per-evidence weights, the cap that applied and why."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, attribution, scoring, apt, guardrails]
  tradecraft: true
---

# Rarity-weighted attribution

Attribution arguments usually fail in one of two directions: a shared tool is treated as a fingerprint ("Cobalt Strike, therefore APT29"), or a pile of weak overlaps is summed until the number looks convincing. Both produce a name with no basis.

This skill scores candidates on *how much each piece of evidence narrows the field*. A malware family used by one group carries almost all of the discrimination available; a family used by thirty groups carries almost none. The score is then capped by four guard rails so that no combination of common observations can reach High confidence.

Method implemented in `scripts/rarity_score.py` over the local ATT&CK dataset. No network, no key.

## When to invoke

- "who is behind this", "does this look like APT29", "attribute this"
- "is this enough to name a group", "how strong is this attribution"
- a group of indicators already enriched, where the question is *which actor* rather than *is it malicious*
- reviewing someone else's attribution claim and needing its evidence weight

Not here: a single indicator's reputation (`/ip-investigation` and friends), or grading the *reporting* that names an actor (`/quality-of-information-check`). Those feed this skill; they do not replace it.

## Evidence dimensions

Four dimensions count, and independent corroboration across them is what lifts a candidate:

| Dimension | Comes from | Example |
|---|---|---|
| `reported` | an explicit actor field on the seed indicator | a provider's `threat_actor: APT29` on the seed |
| `infrastructure` | an actor field on a *linked* asset, not the seed | the same name on a host that shares the certificate |
| `malware` | malware/tool family names, rarity-weighted | `Industroyer`, `Cobalt Strike` |
| `ttp` | ATT&CK technique IDs | `T1566.001`, `T1055` |

Victimology and operational tempo are **not assessed** by this skill. They are the dimensions that most often decide a real attribution, and they need sector knowledge and a time series, not a score.

## The model

Each evidence item gets a weight:

```
mention      = 30 × scale            (×1.25 when it is an explicit actor field, not a tag)
software     = 14 × rarity × 2 × scale
technique    =  2 × rarity × 2 × scale
```

`rarity` is an inverse document frequency over the ATT&CK group corpus:

```
rarity = ln(1 + N/df) / ln(1 + N)      N = groups with a software profile, df = groups using this item
```

`scale` is the confidence of the link that carried the evidence (0.15–1.0). A tag lifted from a weakly-linked node contributes little; a direct classification on the seed contributes fully.

Raw score → confidence saturates:

```
confidence = round(100 × (1 - e^(-raw / 55)))
```

Saturation matters: the first strong piece of evidence moves the number a lot, the tenth moves it barely. Twenty overlaps do not make 100%.

## The four guard rails

These are the reason to use this skill rather than a spreadsheet.

| Rail | Rule | Effect |
|---|---|---|
| Commodity ceiling | tools on the commodity list are capped at rarity 0.28 | Cobalt Strike, Mimikatz, AsyncRAT, Sliver, Mimikatz, Impacket, ngrok and ~60 others can never be distinctive |
| Technique cap | technique evidence is capped at 16 points per candidate, and **never creates a candidate** | ATT&CK overlap alone cannot invent an actor |
| One rare family | a single distinctive family with no direct mention | capped at **49%** (Moderate) |
| Commodity only | evidence is commodity tooling or weak hops | capped at **20%** (Low) |
| Single dimension | confidence ≥55% with fewer than two independent dimensions | capped at **54%** (Moderate) |

Consequences worth internalising:

- **A hash matching one group's unique loader is still not High.** One rare family = 49, always. You need a second independent dimension or a direct reported mention.
- **A provider tag alone is Moderate.** Mention is the strongest single item, and it is capped by what else corroborates it.
- **Techniques are support, not evidence of identity.** Groups share ATT&CK profiles by construction.

## Worked examples

**Commodity only.** Seed with `malware: ["Cobalt Strike", "Mimikatz"]`, `techniques: ["T1055"]`, no actor field:

```
APT32         20%   cap: commodity or shared tooling only
APT41         20%   cap: commodity or shared tooling only
BlackByte     20%   cap: commodity or shared tooling only
```

Correct answer: **no attribution**, and the list of candidates is not evidence of anything. Two dozen groups produce the same row.

**One rare family.** `malware: ["Industroyer"]` plus seven techniques:

```
Sandworm Team 45%   rarity 1.00 (1 ATT&CK group), raw 33.2
```

45% is below the 49 cap only because the raw score did not reach it. Add a second rare family or an actor field and it moves; add only techniques and it does not.

**Reported mention with corroboration.** Seed with `actors: ["APT29"]`, `malware: ["Cobalt Strike"]`, `T1566.001`, scale 0.9:

```
APT29  53%   dimensions: malware, reported, ttp
  mention   w=33.8  "APT29" matched in seed indicator intel
  software  w= 7.1  Cobalt Strike (commodity, 30 groups)
  technique w= 0.8  T1566.001
APT19  13%   software + technique only
```

Two dimensions, so the single-dimension rail does not fire; still Moderate, because the only strong item is a claim, not an observation. That is the honest reading: **reported association with supporting technical context**.

## Running it

```bash
cat > evidence.json <<'JSON'
{"items": [
  {"ioc": "203.0.113.42", "is_seed": true, "scale": 0.9,
   "actors": ["APT29"], "tags": ["Cobalt Strike"], "malware": ["Cobalt Strike"],
   "techniques": ["T1566.001"]}
]}
JSON

python3 skills/rarity-weighted-attribution/scripts/rarity_score.py --input evidence.json
python3 skills/rarity-weighted-attribution/scripts/rarity_score.py --input evidence.json --json --top 10
```

The dataset is not in the repo (about 45 MB). If the script exits 3, run `./scripts/download-mitre.sh` as described in `/mitre-attack`, or pass `--kb` to a bundle you already have.

Field meanings:

- `is_seed` — true for the indicator under investigation, false for nodes reached by pivoting.
- `scale` — the confidence of the relationship that produced the node. Keep it honest; 0.35 and below cannot lift the rails.
- `actors` — only explicit actor fields. Tags go in `tags`.
- `malware` — family/tool names as the provider writes them; the script canonicalises.
- `techniques` — ATT&CK IDs, `T####` or `T####.###`.

## Interpreting the output

Match the number to the statement you are allowed to make:

| Confidence | Statement | Required basis |
|---|---|---|
| 70–100 | "assessed with high confidence to be the work of X" | a reported mention or ≥2 rare families, **plus** two independent dimensions and no competing candidate above half the score |
| 55–69 | "likely X" | two dimensions, at least one rare or reported |
| 40–54 | "consistent with X" | one strong dimension only |
| 20–39 | "cannot be attributed; the tooling is consistent with many actors" | commodity |
| no candidates | "malicious, unattributed" | — |

Always report: the winning candidate, the margin over the runner-up, which rails fired, and what would change the answer. A 53% first place with a 49% second place is not an attribution; it is a coin toss with extra steps.

## Failure modes

- **False flags.** Rival services plant other groups' tooling deliberately. If the activity's timing or targeting contradicts the candidate, say so and let the score stand as one input.
- **Provider mirroring.** Three feeds citing one vendor's attribution is one `reported` item, not three. De-duplicate before scoring.
- **Scale inflation.** Leaving `scale` at 1.0 for nodes reached by weak pivots inflates everything. The rails exist because analysts do this.
- **Name drift.** Alias matching is regex over ATT&CK names and aliases; a vendor's private cluster name will not match. Resolve aliases first (`/quality-of-information-check`'s alias file or the Threat Library).
- **Temporal blindness.** The corpus is a snapshot. A group that adopted a tool last month still looks rare.

## Response format

1. **Verdict** — attributed / consistent with / unattributed, with the confidence band.
2. **Score table** — the top three candidates with confidence, raw score and dimensions.
3. **Rails that fired** — which cap applied and to whom; this is often the most informative line.
4. **What would change it** — one piece of evidence per candidate that would move it a band.
5. **What this cannot tell you** — victimology, tempo, intent.

Grade the evidence behind the verdict with `/quality-of-information-check` before it appears in a product, and lint the wording with `/attribution-language-guardrails`.

## Related skills

| Need | Skill |
|---|---|
| What the indicators are | `/indicator-classification`, `/multi-provider-indicator-enrichment` |
| Whether nodes belong to one cluster at all | `/infrastructure-clustering` |
| What role each node plays | `/node-role-hypothesis` |
| Competing hypotheses over the same evidence | `/ach` |
| Keeping the sentence honest | `/attribution-language-guardrails` |
| ATT&CK group and software context | `/mitre-attack` |
