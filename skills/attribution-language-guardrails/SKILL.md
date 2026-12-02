---
name: attribution-language-guardrails
description: "Use when drafting or reviewing a sentence that names an actor, and before any attribution claim ships: \"check the wording\", \"rewrite this attribution\", \"is this overclaiming\", \"harden this sentence\", \"words for a low-confidence attribution\". Lints text for certainty words, absolute attribution verbs, anonymous authority, bare state-sponsored labels, commodity tooling called a fingerprint, undated currency, confidence without a stated basis, asserted motive and false numeric precision — and returns a rewrite for each hit. Mechanical, deterministic, no network."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, writing, attribution, guardrails, review]
  tradecraft: true
---

# Attribution language guardrails

Attribution claims are where analyst judgement leaks into prose. The evidence says "reported association"; the sentence says "is behind". Both describe the same document, and only one survives review.

This skill is the mechanical half of the check: a linter with ten rules, a rewrite for each hit, and a gate you can run in CI. It does not grade your evidence — it stops the sentence from claiming more than the evidence does.

Rule set implemented in `scripts/guardrails.py`. Standard library, no network.

## When to invoke

- before any product, flash or report that names an actor ships
- "check the wording", "is this overclaiming", "rewrite this attribution"
- reviewing a junior analyst's assessment, or a vendor's language you are quoting
- as a pre-commit or CI gate on draft directories (`--strict`)

Not here: deciding *whether* to attribute (`/rarity-weighted-attribution`), grading the sources (`/quality-of-information-check`), or structure and audience (`/intelligence-writing`). This is the sentence layer.

## The ten rules

| Rule | Severity | Catches | Rewrite |
|---|---|---|---|
| AG-01 | BLOCK | `is sponsored by`, `is behind`, `was carried out by`, `has been attributed to` | "reported association with", "assessed as", "activity consistent with" |
| AG-02 | BLOCK | clearly, obviously, undoubtedly, definitively, conclusively, proves | "assesses", "likely", "consistent with" — drop the adverb |
| AG-03 | WARN | `attributed to` with no basis in the sentence | name who attributed it and on what evidence |
| AG-04 | WARN | widely reported, industry sources, reportedly, believed to | name the primary source, or drop the claim |
| AG-05 | WARN | bare `state-sponsored` / `nation-state` adjective | which state, whose reporting, what confidence |
| AG-06 | BLOCK | commodity tool + unique, distinctive, signature, fingerprint, hallmark | rate as commodity; require a second dimension |
| AG-07 | WARN | currently, now uses, recently, at the time of writing | date the observation |
| AG-08 | WARN | "high confidence" with no stated basis | attach the basis clause, or lower the band |
| AG-09 | WARN | motivated by, intends to, aims to, for financial gain | "consistent with", plus the alternative reading |
| AG-10 | WARN | `87% confidence`, `exactly 12` | give source and denominator, or drop the precision |

A citation in the same sentence — URL, "according to", "per the", "source:", "[1]", "telem" — satisfies AG-03, AG-04 and AG-08. It does **not** satisfy AG-01, AG-02 or AG-06: citing a source does not convert "is behind" into a defensible claim.

## Rewrite ladder

Same evidence, five strengths. Pick the rung the evidence authorises, not the one that reads best.

| Evidence | Rung | Sentence |
|---|---|---|
| provider tag only | reported | "Vendor X reports an association with APT29." |
| tag plus technique overlap | consistent | "The tooling is consistent with APT29, though it is widely shared." |
| two independent dimensions | likely | "We assess it is likely APT29, based on the certificate overlap and the unique loader." |
| rare family plus beaconing plus targeting | assesses | "We assess with moderate confidence that this is APT29 infrastructure." |
| corroborated by victimology and tempo | high confidence | "We assess with high confidence, on the basis of *[named]*: …" |

Never skip a rung because the audience wants a name. If someone asks "so who is it", the correct answer at rung two is "we cannot say yet, and here is what would let us".

## Usage

```bash
python3 skills/attribution-language-guardrails/scripts/guardrails.py draft.md
python3 skills/attribution-language-guardrails/scripts/guardrails.py draft.md report.md --json
cat draft.md | python3 skills/attribution-language-guardrails/scripts/guardrails.py --strict
```

Exit 0 unless `--strict` is passed and a blocking finding exists (exit 1). Exit 3 for unreadable input.

### Example

Input:

```
APT29 is behind the intrusion at the customer, and the activity was carried out by
a state-sponsored actor. The loader used Cobalt Strike, which is a unique fingerprint
of this group. We assess with high confidence that the campaign is run by the same team.
```

Output (abridged):

```
BLOCK AG-01 line 3  'is behind'            → state the basis: 'reported association with'
BLOCK AG-02 line 4  'clearly'              → certainty is not a confidence level
BLOCK AG-06 line 6  'Cobalt Strike, which is a unique'  → commodity tooling, pivot only
BLOCK AG-01 line 7  'is run by'            → 'assessed as', or name the sponsor
warn  AG-05 line 4  'state-sponsored'      → which state, whose reporting
warn  AG-08 line 7  'high confidence'      → attach the basis, or lower the band
4 blocking · 5 warnings
```

Rewritten:

```
Vendor reporting associates this intrusion with APT29. The tooling includes Cobalt
Strike, which is used by more than thirty groups and does not discriminate between
them. We assess with low-to-moderate confidence that the activity is consistent with
APT29, on the basis of the reported association only; no independent infrastructure
or malware overlap corroborates it.
```

## Words that carry weight

Replace these without thinking. The left column is what an untrained writer reaches for; the right is what the evidence usually supports.

| Instead of | Write |
|---|---|
| is / was | assesses, reports, is consistent with |
| attributed to | reported association with; assessed as |
| state-sponsored | the state (named), on whose reporting |
| sophisticated | the specific capability observed |
| targeted | the sector or entity, named |
| campaign | activity, cluster, or the named intrusion set |
| unique / signature | rare across the ATT&CK corpus, or shared by N groups |
| confirms | supports, corroborates |
| proves | is consistent with |
| likely (with no band) | likely, with the band and its basis |

## Grading discipline

Four rules that outrank any table:

1. **Confidence cannot exceed the weakest load-bearing claim.** A chain of three inferences is as strong as its weakest link, not its average.
2. **One source is one source.** Three feeds quoting one vendor report is a single reported item. Say "one reporting stream, mirrored".
3. **Alternatives must be stated.** If the same evidence fits a second actor or a false flag, the assessment says so in the same paragraph. An unstated alternative is an undefended claim.
4. **Confidence is not probability.** Do not write "87% confidence". Write a band and a basis. Bands are comparable across analysts; invented percentages are not.

## Review checklist

Run the linter, then read for these — the linter cannot see them:

- [ ] every actor name is followed by the basis for it, in the same paragraph
- [ ] at least one alternative hypothesis is stated with its evidence
- [ ] every claim has a date or a version ("as of 2026-11", not "currently")
- [ ] confidence band matches the rung table above
- [ ] quoted vendor language is marked as quoted, not adopted
- [ ] no claim depends on the attribution being correct (blocking advice stands on roles, not names)
- [ ] anything inferred from a shared tool is labelled shared
- [ ] "we" is unambiguous — your organisation, or the community

## Failure modes

- **Linter as analyst.** Ten clean sentences do not make a supported claim. The linter removes overclaiming; it does not add evidence.
- **Hedging into meaninglessness.** "May possibly be consistent with activity potentially associated with" is not caution, it is noise. One hedge per claim, then the basis.
- **Basis laundering.** "We assess with high confidence, based on multiple sources" — name them, and count the independent ones.
- **False compliance.** Writing "consistent with APT29" while the title says "APT29 intrusion". Titles, tables and figures carry claims too; lint them.
- **Quoting without distance.** A vendor's "confirmed APT29 compromise" inside your product becomes your claim unless it is attributed inline.

## Related skills

| Need | Skill |
|---|---|
| The score behind the sentence | `/rarity-weighted-attribution` |
| Source grading | `/quality-of-information-check` |
| Product structure and audience | `/intelligence-writing` |
| Competing hypotheses | `/ach` |
| Bands and vocabulary | `/likelihood-language` |
| Confidence decay over time | `/threat-knowledge` |
