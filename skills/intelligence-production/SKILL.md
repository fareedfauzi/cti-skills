---
name: intelligence-production
description: "Use when a requirement has to become a delivered product rather than an answer: \"produce a report on X\", \"turn this into a one-pager for the board\", \"write a flash\", \"we need something by Friday\", \"set up our weekly product\", \"who signs this off\", \"what do we tell the SOC\". Runs the production cycle end to end — requirement intake, product selection by decision latency, collection sufficiency, evidence grading, drafting, review gate, dissemination, feedback — and routes each stage to the skill that does the work. It does not analyse or write prose itself; it holds the work order and the gates that stop a product shipping late, thin or mis-graded."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, production, process, dissemination, requirements, capacity]
  tradecraft: true
---

# intelligence-production

Analysis answers a question. Production delivers an artifact to someone who has to act on it, by a date, at a stated confidence, under a handling caveat, bearing a name. Those are different jobs and they fail differently. An analysis fails by being wrong. A production run fails by being late, by being scoped to whatever was finishable, by shipping a single-source claim as consensus, by raising confidence in the edit, or by being delivered to someone who cannot use it.

This skill is the runbook and the gates. It does not do the analytical work or write the product — the pack already has skills for every stage. What it adds is the order of operations, the work order that states what "done" means before anyone starts, and the exit test for each stage.

## When to invoke

Route here when the request contains a delivery obligation:

- "produce", "write up", "put together a report/brief/one-pager/deck", "package this"
- a named consumer: the board, the CISO, the SOC, a customer, a regulator, a partner
- a named date or cadence: "by Friday", "for the weekly", "before the quarter closes"
- "flash", "advisory", "bulletin", "estimate", "situational awareness", "RFI"
- "who signs this off", "what TLP", "how do we distribute this"

Do not route here when the user wants an answer and no artifact: "investigate 8.8.8.8", "profile APT28", "is this malicious". Those go to `/cti-orchestrator` or the named skill. If a product turns out to be needed later, the investigation output becomes stage 2 input.

## The production loop

Eight stages. Each has an owner skill, a required artifact, and an exit test. The gates are not advisory: a stage that cannot pass is reported as blocked, not skipped.

| # | Stage | Does the work | Artifact left behind |
|---|---|---|---|
| 0 | Requirement intake | this skill + `/pir-management`, `/stakeholder-management` | work order, or a refusal with reason |
| 1 | Product selection | this skill | product type, latency budget, confidence ceiling |
| 2 | Collection plan | `/osint-methodology`, `/darkweb-collection`, `/indicator-pivoting`, `/lookup-*` | sufficiency condition and source mix |
| 3 | Evidence and grading | `/indicator-classification`, `/multi-provider-indicator-enrichment`, `/source-provenance`, `/quality-of-information-check`, `/source-assessment` | graded claim table |
| 4 | Analysis | `/structured-analytic-techniques`, `/ach`, `/key-assumptions-check`, `/devils-advocacy`, `/threat-assessment`, `/confidence-levels`, `/likelihood-language` | judgement, confidence basis, indicators to watch |
| 5 | Drafting | `/intelligence-writing`, `/writing-assessments`, and the product-specific skills | draft with BLUF and source list |
| 6 | Review gate | `/quality-control` | pass or return, with findings |
| 7 | Dissemination | `/tlp-guide`, `/intelligence-sharing`, `/ioc-export`, `/stix-bundle` | handled product, distribution record |
| 8 | Feedback and close-out | `/feedback-loops`, `/pir-management` | satisfaction update, gap register entry, retirement decision |

Knowledge cells (`/iran-cyber-espionage`, `/dprk-cyber-espionage`, `/russia-cyber-espionage`, `/china-cyber-espionage`) and thematic skills (`/ransomware-ecosystem`, `/infostealers`, `/initial-access-brokers`, `/supply-chain-threats`, `/vulnerability-intelligence`) are loaded at stage 2 or 4 as context, never as evidence. A knowledge cell says what is generally true; only graded claims say what is true here.

## Stage 0 — Requirement intake

A work order needs six things. If two or more are missing, do not start. Ask, or record the assumption and its consequence in the work order.

1. **The decision it supports.** Not the topic — the choice someone makes differently after reading it. "Understand the ransomware landscape" is a topic. "Decide whether to fund EDR on 400 OT hosts this quarter" is a decision. `/pir-management` holds the standing version.
2. **The consumer, by role.** Their vocabulary, their time budget, their authority to act.
3. **The deadline and its reason.** A real external deadline, or an internal one. State which; they get different treatment.
4. **The handling caveat.** TLP and classification up front, not after drafting, because it decides what may be quoted.
5. **The release authority.** A named person or role who can say no.
6. **The sufficiency condition.** What has to be true for the product to be worth delivering. Without this, collection runs until the deadline instead of until the question is answered.

Also record: linked PIR, existing products on the same subject (avoid the fifth overlapping note), and any constraint on sources (no vendor naming, no attribution to a named actor, legal or contractual limits).

**Refuse or defer when:** the requirement is a PIR question already answered this quarter and nothing material changed; the deadline cannot support the evidence standard the decision needs (say what could be delivered in the time); the consumer is unknown; or the request is really a query that one lookup answers.

## Stage 1 — Product selection

Pick by decision latency, not by what is quick to write. The type sets the length, the evidence standard and the confidence ceiling before any work starts.

| Product | Latency | Length | Consumer | Confidence ceiling | Skills |
|---|---|---|---|---|---|
| Flash / immediate warning | ≤ 2 hours | 150–300 words, no appendix | Duty, SOC, ops | **Moderate** — grading rarely completes in time; say so | `/intelligence-writing`, `/ioc-export` |
| Advisory / IOC bulletin | Same day | 1 page + IOC table | SOC, vuln management | Moderate; High with graded evidence | `/ioc-enrichment-workflow`, `/indicator-classification`, `/tlp-guide` |
| Incident support brief | Within tasking | 1–2 pages | IR lead, CISO | Moderate | `/ach` for attribution only if asked, `/malware-analysis` |
| Vulnerability note | 24–72 hours | 1–2 pages | Patch owners | Moderate to High | `/vulnerability-intelligence` |
| Weekly situational awareness | 5 working days | 2–4 pages | CISO, team | Moderate | `/horizon-scanning`, `/campaign-tracking` |
| Actor profile / card | Standing, quarterly refresh | 3–6 pages | Analysts, planners | As per sourcing | `/threat-actor-profile`, knowledge cells |
| Estimate / assessment | 2–6 weeks | 5–15 pages | Executives, policy | High only on fully graded evidence | `/threat-assessment`, `/structured-analytic-techniques`, `/devils-advocacy` |
| Detection package | 1–2 weeks | Rules + rationale | Detection engineering | n/a (testable artifact) | `/sigma-writing`, `/yara-writing`, `/kql-writing`, `/control-coverage-mapping` |
| RFI answer | Scoped | Usually < 1 page | The asker | As per sourcing | routed by subject |

Two rules follow from this table and are not negotiable:

- **A short-latency product never claims a confidence level its evidence cannot support.** A flash written in ninety minutes on ungraded reporting is capped at Moderate and its header says `Evidence basis: ungraded`. That is the honest version of "we moved fast".
- **Changing the product type mid-run is a re-scope, not an edit.** An estimate that becomes a flash loses its analytical depth; say so in the delivery note rather than shipping a truncated estimate under the same title.

## Stage 2 — Collection plan

Write down, before collecting:

- **The sufficiency condition from stage 0**, restated as a test you can check: "two independent primaries, one of them first-party", "a vendor report and a second vendor agreeing on family", "our own telemetry shows the technique is observable".
- **The source mix and its single-source risk.** If the plan has one vendor and one aggregator that mirrors that vendor, it has one source. Note that now, not in review.
- **The first-party angle.** Is there anything in our own telemetry, ticket history or prior products that bears on this? A hit there is the strongest evidence available and changes the ceiling (rule R12). `/lookup-sentinel` answers it where the workspace is connected.
- **The time-box per source**, so a slow API cannot eat the drafting window.

Collection stops at sufficiency, not at the deadline. Continuing past sufficiency produces a longer product, not a better one, and it is the most common reason good analysis ships late.

## Stage 3 — Evidence and grading

Non-optional for anything above advisory level, and cheap enough to run for advisories.

- Type, validate and de-duplicate the indicator set offline first (`/indicator-classification`). This also catches the RFC1918 address and the malformed hash before they reach a provider.
- Enrich with a deliberate provider set (`/multi-provider-indicator-enrichment`), reconciling conflicts rather than averaging them.
- Resolve each source document to its originating primary (`/source-provenance`), then grade it (`/quality-of-information-check`). Five outlets citing one vendor is one source; the grade belongs to the claim, not to the outlet.

**Gate 3:** every load-bearing claim has a grade and a verbatim anchor, or the product declares itself ungraded and is capped at Moderate. Unresolvable provenance is reported as unresolved, never smoothed.

## Stage 4 — Analysis

Choose techniques from the question's shape, not from habit:

- Competing explanations for fragmentary activity, or any misattribution risk → `/ach`. Hypotheses are generated before the evidence is read, and non-diagnostic rows are removed before scoring.
- A judgement that rests on something assumed rather than observed → `/key-assumptions-check`.
- An estimate that will drive spend or policy → `/devils-advocacy` on the draft judgement, before review, so the rebuttal can be answered in the text.
- Continuity of probability language → `/likelihood-language`; confidence wording → `/confidence-levels`.

**Gate 4:** state the confidence basis, the strongest reason the judgement could be wrong, and at least one observable that would change it. A judgement with no falsifier is an opinion with citations.

## Stage 5 — Drafting

`/intelligence-writing` for form, `/writing-assessments` for judged products, plus the product-specific skill from the stage 1 table.

The draft must carry: BLUF in the first two sentences; confidence in words on each judgement; source list with grades; the handling caveat; the date of the information, not just the date of publication; and a "what would change this" line. Length follows the consumer's time budget, not the analyst's effort.

**Gate 5:** a reader who stops after the BLUF has the judgement, the confidence and the caveat. If they need the body to know how sure we are, the draft is not finished.

## Stage 6 — Review gate

`/quality-control` runs the evidence schema check, then the review checklist. It returns, it does not negotiate.

Reject and return, always:

- a load-bearing claim with no anchor or a grade above its cap
- confidence raised anywhere between analysis and draft
- corroboration asserted without independent primaries
- an IOC table with no dates, or a "last seen" that predates the incident
- handling caveat absent, or TLP lower than the source material permits
- any attribution stated more firmly than the evidence supports

**Gate 6:** the named release authority has seen the product and the review result. A product released without them is not released.

## Stage 7 — Dissemination

Match the mechanism to the consumer:

- `/tlp-guide` sets and explains the caveat; over-classification is a failure mode, not caution.
- `/intelligence-sharing` for partner, ISAC or community distribution, including what must be redacted first.
- `/ioc-export` and `/stix-bundle` for machine consumers — grades travel per claim, never per event.

Record who received what, when, under which caveat. If the product is withdrawn or corrected later, that record is how you find everyone to tell.

## Stage 8 — Feedback and close-out

- Ask the consumer one question: what did you do differently? No answer is itself a finding about the product.
- Update PIR satisfaction in `/pir-management` if the work answered a standing requirement.
- Add what could not be answered to the gap register with the collection that would close it.
- Decide the product's future: retire it, change its cadence, or promote it to standing. Products nobody reads are the most expensive thing a team makes.

## The work order

Fill this before stage 1 and keep it current. It is the artifact this skill actually produces.

```yaml
work_order: WO-2026-041
requirement: "Will the X group re-target our sector after the Y breach?"
decision_supported: "Whether to raise authentication assurance for 12k remote users this quarter"
consumer: {role: "CISO", name: "", vocabulary: "risk, cost, control"}
linked_pir: PIR-007
deadline: 2026-12-04          # external: board pack closes 2026-12-05
product: estimate              # latency budget: 4 working days
confidence_ceiling: High       # only if all load-bearing claims graded
handling: {tlp: AMBER+STRICT, classification: internal}
release_authority: "Head of CTI"
sufficiency: "two independent primaries, one first-party, plus one technical corroboration"
sources_planned: [/lookup-validin, /lookup-kaspersky-tip, /lookup-sentinel, vendor reports x2]
constraints: ["no attribution to a named actor without two primaries"]
stage: 4
gates: {0: pass, 1: pass, 2: pass, 3: pass, 4: in-progress}
risks: ["consumer may read this as a recommendation"]
```

Report it as a table when the user is tracking several products; keep it as YAML inside the product folder otherwise.

## Two clocks

Every production run has two clocks and they are not the same:

- **The decision clock** — when the consumer must act. Fixed, external, immovable.
- **The production clock** — drafting, review, release. Compressible only by cutting scope.

When they collide, cut scope: fewer questions, a narrower window, a shorter product, an explicit "not assessed". Never cut grading, never cut review, never raise confidence to fit the deadline. A product that says "Moderate confidence, three of five questions answered, review complete" is worth more than a confident one that skipped the gate.

## Capacity

Production is a queue, and an unmanaged queue silently decides what gets made.

- Limit open work orders per analyst to three, and products in drafting to one. Context switching is where quality goes.
- When demand exceeds capacity, triage in this order: flash, incident support, committed cadence, estimates, everything else. Then **tell the consumer of anything displaced** and give a new date. Silence is the failure, not lateness.
- Protect the standing cadence over ad-hoc requests. The weekly product is the one that keeps the team relevant; ad-hoc work is what erodes it.

## Failure modes

| Symptom | What actually happened | Fix |
|---|---|---|
| Product is thin but on time | scope truncated at the deadline without saying so | cut scope explicitly in the work order; state what was not assessed |
| Draft asserts consensus | one vendor and mirrors of it, treated as corroboration | independent-primary count at gate 3 |
| Confidence crept up in editing | analyst said "likely", editor wrote "assesses" | gate 6 rejects any confidence change without new evidence |
| Collection ran to the deadline | no sufficiency condition at stage 0 | stage 2 test, checked before extending |
| Fifth overlapping product on one subject | no check for existing products at intake | stage 0 duplicate scan; supersede rather than add |
| Nobody acts on it | consumer never identified, or product answers a topic not a decision | stage 0, then stage 8 feedback |
| Product withheld out of caution | default classification set by habit | `/tlp-guide`; state the reason for the caveat |
| Attribution lands in a product that was not asked for | analysis drifted into naming | stage 4 boundary: name only when the decision needs it and two primaries support it |

## What this skill does not do

- It does not analyse. No judgements are formed here; stage 4 owns them.
- It does not draft prose. Stage 5 owns voice and structure.
- It does not set requirements. Requirements come from `/pir-management` and stakeholders; this skill only refuses work orders that cannot support their decision.
- It does not grade evidence. It refuses to let a product leave stage 3 ungraded.
- It does not guarantee attribution, speed or certainty. It guarantees that what is delivered says what it knows, how it knows it, and what it does not.

## Response format

When invoked, return in this order:

1. **Work order** — filled to the stage reached, with missing fields named.
2. **Gate status** — `0 pass · 1 pass · 2 pass · 3 blocked: no graded evidence for the attribution claim`.
3. **Next action** — the single next thing to do, with the skill that does it.
4. **Risks to this product** — the two or three ways it most likely fails, from the table above.
5. **What would change the judgment** — one observable per load-bearing judgement.

Keep it under 300 words unless the user asked for the full plan. The work order is the deliverable; prose about how to run a production process is not.

## Related skills

| Need | Skill |
|---|---|
| Standing requirements, PIR lifecycle | `/pir-management` |
| Who the consumer is and what they value | `/stakeholder-management` |
| Form, structure, BLUF, voice | `/intelligence-writing` |
| Judged products with confidence | `/writing-assessments` |
| Review gate and schema enforcement | `/quality-control` |
| Handling caveats and sharing | `/tlp-guide`, `/intelligence-sharing` |
| Machine consumers | `/ioc-export`, `/stix-bundle` |
| Closing the loop | `/feedback-loops` |
| Cadence, coverage and maturity | `/horizon-scanning`, `/maturity-assessment`, `/sops` |
