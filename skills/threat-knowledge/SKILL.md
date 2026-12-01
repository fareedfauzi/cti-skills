---
name: threat-knowledge
description: "Use when the question is about the knowledge itself rather than a threat: \"is this cell stale\", \"should we refresh the China cell\", \"build a knowledge cell for X\", \"retire this actor cell\", \"how current is our baseline\", \"who maintains this\", \"why is this cell wrong\". Governs the pack's knowledge cells as a product line — anatomy, refresh cadence per section, confidence decay, staleness states, the source ladder for what may enter a cell, how to build, refresh, merge and retire one, and the checks that catch a cell that reads well and is out of date."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, knowledge, maintenance, governance, knowledge-cell]
  tradecraft: true
---

# threat-knowledge

The pack's knowledge cells — `/china-cyber-espionage`, `/russia-cyber-espionage`, `/iran-cyber-espionage`, `/dprk-cyber-espionage`, `/ransomware-ecosystem`, `/infostealers`, `/initial-access-brokers`, `/supply-chain-threats`, `/hacktivism`, `/carding-financial-fraud`, `/phishing-social-engineering` — are standing baselines. They are not products and not evidence. They answer "what is generally true about this subject" so that an investigation can start from a position instead of a blank page.

A baseline that was right eighteen months ago is worse than no baseline, because it is quoted with the authority of a document. This skill is the maintenance layer: what a cell must contain, when it must be refreshed, how its confidence degrades, what may be put into it, and how to take one out of service.

`/cti-hyperloop` covers the doctrine that makes cells worth having. This skill covers the work that keeps them true.

## When to invoke

- "is this cell stale", "how current is our baseline", "when was this last updated"
- "refresh the ransomware cell", "the China cell is wrong about X"
- "build a knowledge cell for <actor/sector/ecosystem>"
- "should this be a cell or a product"
- "retire this cell", "this actor got renamed, what happens to the cell"
- "who owns these", "how often should we review this"

Not here: a question about an actor ("tell me about APT28") loads the cell itself; a question about a delivery ("produce a report") is `/intelligence-production`; a question about a source's reliability is `/source-assessment`.

## Cell or product? Cell or lookup?

Get this wrong and the cell rots. The test:

| Content | Lives in | Decays in |
|---|---|---|
| Attribution, aliases, sponsorship, actor relationships | cell | years |
| Targeting patterns, sectors, geography, victimology | cell | 6–12 months |
| TTP baseline (ATT&CK techniques, tradecraft signatures) | cell | 3 months |
| Tooling families, loaders, frameworks in use | cell | 3 months |
| Detection hooks, log sources that would show it | cell | 3 months, or a rule release |
| **Specific IPs, domains, hashes, URLs** | **never a cell** | days to weeks |
| A judgement about a live event | product | hours |

Indicators belong in feeds and lookups (`/indicator-pivoting`, the `lookup-*` skills, `/ioc-export`). A cell that lists current C2 addresses is a cell that will be wrong by Friday and that no one will trust by next month. Cells hold patterns and named examples with dates, marked as historical.

## Cell anatomy

A cell is a `SKILL.md` whose frontmatter carries `category: knowledge-cell` and whose body has a fixed shape. The shape matters because it is what makes a cell checkable.

```yaml
---
name: china-cyber-espionage
description: Use when the user asks about Chinese state-sponsored cyber operations or specific PRC-aligned actors …
user-invocable: true
metadata:
  category: knowledge-cell
  created: 2026-04-05
  last_updated: 2026-09-29     # date of the last substantive review, not the last typo fix
  update_count: 1               # increments on every substantive review
  confidence: moderate          # one of low | moderate | high
  refresh_days: 90              # optional per-cell override of the default cadence
---
```

Body sections, in this order. Every cell carries all of the first six; the rest are conditional.

| Section | Contains | Audience |
|---|---|---|
| Scope and boundaries | what the cell covers, what it deliberately excludes, where a neighbouring cell takes over | everyone, first |
| Attribution and aliases | how the actor is named, which vendor calls it what, sponsorship basis and how firm it is | analysts, planners |
| Targeting | sectors, geography, victimology, seasonality | risk, sector teams |
| TTP baseline | techniques by ATT&CK ID, with tradecraft description and which are distinguishing | detection, hunting |
| Tooling | families, loaders, frameworks, and their lifecycle stage | malware analysts, detection |
| Detection hooks | log sources and artefacts that would reveal the activity; what would *not* be visible | detection engineering |
| Confidence and caveats | what in the cell is contested, what is inference, what changed recently | reviewers |
| Change log | date, what changed, why, source | maintainers |
| Sources | the citable base, graded | reviewers |

**Aliases are a lookup problem, not prose.** Every name a vendor uses must appear in the cell so that a user asking about "Volt Typhoon" and a user asking about "Vanguard Panda" reach the same baseline. Cross-vendor alias resolution otherwise falls to `/quality-of-information-check`'s alias file or the Liberty91 Threat Library.

## Refresh cadence

Different sections decay at different rates, so a single "review date" on the whole cell is the wrong instrument. Default cadences — override per cell with `refresh_days` when the subject moves faster:

| Section | Cadence | Trigger that forces an early review |
|---|---|---|
| Attribution, aliases, sponsorship | 12 months | a government attribution, a vendor reattribution, an actor rebrand |
| Targeting | 6 months | a new sector campaign, a public victim disclosure |
| TTP baseline | 3 months | a notable technique shift, a new technique in the wild |
| Tooling | 3 months | a framework release, a takedown, a loader swap |
| Detection hooks | 3 months | a rule release, a log-source change in the environment |
| Confidence and caveats | 12 months, and on every substantive change | any contested claim resolving or breaking |

The cell's `last_updated` is the date of the last **substantive** review — a sweep where each section was checked against the source ladder, even where nothing changed. Editing a typo does not reset the clock; pretending it does is how cells look maintained while going stale.

Run the checker rather than trusting memory:

```bash
python3 skills/threat-knowledge/scripts/cell_health.py
python3 skills/threat-knowledge/scripts/cell_health.py --json --today 2026-12-01
python3 skills/threat-knowledge/scripts/cell_health.py --fail-on-stale --cadence-days 90
```

It reads the frontmatter of every cell, prints age against cadence, and classifies each as `current`, `aging`, `stale` or `undated`. Exits 1 under `--fail-on-stale`, so it can gate a release or a scheduled run. No network, no keys.

## Confidence decay and staleness

Cell confidence is a word: `low`, `moderate` or `high`. It is set by the weakest load-bearing section, not by how authoritative the cell reads.

- **A cell is `high`** only when attribution, targeting and TTP baseline all rest on citable primary reporting or first-party observation, and nothing load-bearing is contested.
- **A cell is `moderate`** when the baseline is sound but at least one load-bearing area leans on single-source or aggregated reporting, or is inference stated as such.
- **A cell is `low`** when attribution is contested, the subject is thinly reported, or the cell exists mainly to define boundaries.

Decay, applied by the checker:

| State | Age | What it means | What the citing skill must do |
|---|---|---|---|
| `current` | within cadence | baseline holds | cite normally |
| `aging` | 1–2× cadence | baseline probably holds, drift unmeasured | cite with the last-updated date |
| `stale` | beyond 2× cadence | unverified | cite with the date **and** a staleness warning, and never as a load-bearing input to a product without re-checking |
| `undated` | no `last_updated` | unmaintained | treat as stale; add the field |

Confidence also drops a notch per full cadence period past expiry — the checker prints the decayed value as `moderate -> low`. The frontmatter value is what the cell claims; the decayed value is what a consumer should assume. When they differ, `/intelligence-production` stage 3 caps the product accordingly.

## The source ladder

What may enter a cell, in descending order of weight. A cell claim without a rung is not a claim.

1. **First-party observation** — our telemetry, our IR cases, our analysis of a sample. Highest, and the only rung that can carry `high` on its own for a TTP claim.
2. **Government attribution and advisories** — CISA, NCSC, national CERTs, indictments. Authoritative for sponsorship and naming; slow, and political.
3. **Vendor primary research** — the report where the vendor shows its work: samples, infrastructure, telemetry.
4. **Vendor aggregated reporting** — threat-landscape summaries. Fine for context; weakly specific.
5. **Press and secondary reporting** — only when it points at rungs 1–4, and never as the sole basis for an attribution claim.

Rules that follow:

- **Never launder one vendor into "widely reported".** If three outlets cite one report, the cell has one source, and says so.
- **Preserve disputes.** Where vendors disagree on attribution or naming, the cell records the disagreement. A cell that picks a winner silently is a cell that will mislead the reader about how firm the ground is.
- **Date every claim.** "Currently uses" without a date is the most common defect in a cell; it converts a 2023 observation into a 2026 assertion.
- **No claim without a named source in the Sources section.** Anonymous "reporting suggests" is not a rung.

## Building a cell

1. **Scope test.** Is this a cell or a section? Cells earn their place by having a stable boundary and a distinct audience. A new cell for every actor produces fragments; a single "threat actors" cell produces an unmaintainable document. If the subject is one actor inside an existing family, extend that cell.
2. **Skeleton.** Create the sections from the anatomy table with headings and empty content. Do not start with prose.
3. **Source sweep**, per section, against the ladder. Record the sources as you go — reconstructing them later is where unsourced claims come from.
4. **Fill with graded claims.** Attribution separately from targeting separately from TTPs; each section states its own basis.
5. **Adversarial pass.** `/devils-advocacy` on the attribution and the "distinguishing" TTP claims. Anything that survives is safe to keep; anything that does not is either removed or caveated explicitly.
6. **Set confidence** to the weakest load-bearing section, then `created`, `last_updated`, `update_count: 1`.
7. **Register it.** Add the row to `VERSIONS.md` under Knowledge cells and to the orchestrator's routing table, or no one will find it.

## Refreshing a cell

The loop, in order, with the artifacts each step leaves:

1. **Detect.** The checker's `aging`/`stale` list, an event trigger from the cadence table, or a correction from a user or a product review.
2. **Triage.** Stale *and* load-bearing (cited in a current product, or underpinning a PIR) goes first. Stale and unused may be frozen instead of refreshed — say which.
3. **Diff before rewrite.** Read the cell against the sweep results section by section. Most refreshes change two sections; a refresh that rewrites everything loses the change log's value.
4. **Log the change.** `last_updated`, `update_count + 1`, and a line saying what changed and what source caused it. A refresh with no logged change did not happen.
5. **Recompute confidence.** Upward only with new primary reporting; downward immediately when a load-bearing claim breaks.

**Correction path.** When a user shows the cell is wrong: fix the claim, note the correction in the change log with the date and how it was caught, and check whether any product used the wrong claim — then notify those recipients. The correction record is the cell's credibility, not an embarrassment.

## Retiring, merging, renaming

Cells are cited by old products, so removal is a tombstone, never a deletion.

- **Renamed or reattributed actor** — rename the directory, keep every former name in the aliases section, and add a line: "renamed from X on <date>, because <source>".
- **Merged clusters** — one cell absorbs the other; the absorbed directory keeps a thin SKILL.md that redirects to the survivor. Aliases and prior assessments live in the survivor.
- **Dormant actor** — keep the cell, mark it `confidence: low`, state the last observed activity date, and set `refresh_days` long. Dormant actors return.
- **Superseded framing** (an ecosystem cell replaced by two narrower ones) — redirect, do not delete; the old cell is how someone finds the new ones.

## Checks that catch a cell that reads well and is out of date

Run these before signing off any build or refresh.

1. Every load-bearing claim is dated and named.
2. No IOC list. Examples of infrastructure are marked historical with a date.
3. Aliases cover every vendor name in current use, including the ones the cell disagrees with.
4. Disagreements are preserved, not resolved silently.
5. `last_updated` is the last substantive review, and `update_count` moved with it.
6. Confidence is set by the weakest load-bearing section; no section claims more than its source rung allows.
7. The scope section names the neighbouring cells and says where they take over.
8. No claim depends on a source that has itself been superseded.
9. The checker reports `current` for the refreshed cell.
10. Routing and `VERSIONS.md` rows exist, so the cell is reachable.

## Response format

When invoked, return:

1. **Verdict** — `current`, `aging`, `stale` or `undated`, with age and the cell's stated versus decayed confidence.
2. **What must change** — section by section, with the source rung needed to fix each.
3. **Blast radius** — any product or PIR that currently leans on the affected claims.
4. **Next action** — refresh, freeze, merge, retire, or "no action, cite with date".

For a health sweep across all cells, lead with the checker's table and then the triage order.

## Related skills

| Need | Skill |
|---|---|
| The doctrine cells serve | `/cti-hyperloop` |
| Loading a cell for a live question | the cell itself, routed by `/cti-orchestrator` |
| Whether a report is any good | `/quality-of-information-check`, `/source-assessment` |
| Where products stop and baselines begin | `/intelligence-production` |
| Fresh indicators, which never live in a cell | `/indicator-pivoting`, `/ioc-export` |
| Attacking the cell's own attribution | `/devils-advocacy`, `/ach` |
