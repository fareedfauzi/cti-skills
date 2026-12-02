# cti-skills

Cyber Threat Intelligence skills for Claude Code and AI agents. Threat actor profiling, IOC investigation, OSINT methodology, detection engineering (SIGMA/YARA/KQL), intelligence writing, and self-updating knowledge cells on nation-state and cybercrime threats.

Built by [Liberty91 Ltd](https://liberty91.com). MIT-licensed. Works in Claude Code, Cursor, Codex, Windsurf — any agentic IDE that supports [Agent Skills](https://agentskills.io/specification).

## What is this? (the simple version)

Imagine you're investigating something suspicious on the internet — a weird link in an email, an IP address that keeps trying to log into your server, or a hacking group you read about in the news. Normally you'd open ten different websites, copy-paste between them, write up notes, and try to remember the right way to score what you found.

This pack teaches Claude Code (an AI coding assistant) how to do all of that for you. You type a question in plain English, and Claude:

1. **Looks the thing up** in thirty-five threat-intel sources (Liberty91, VirusTotal, Shodan, AbuseIPDB, the abuse.ch family, three sandboxes, four scan engines, and others) — and, if you connect your Microsoft Sentinel, in your own logs too.
2. **Pulls together** what they all say about it.
3. **Writes you a report** in the format real threat analysts use — with confidence ratings, sources, and a clear bottom line.

You don't need to know which database to use. You don't need to know how to score a source. The pack handles the boring parts so you can focus on the thinking.

## How to use it (5 steps)

1. **Install Claude Code** if you don't have it: https://claude.com/claude-code
2. **Install this pack** in Claude Code:
   ```
   /plugin marketplace add Liberty91LTD/cti-skills
   /plugin install cti-skills
   ```
3. **Add your API keys** (free signups, all optional). Inside Claude Code, type:
   ```
   /cti-setup
   ```
   Claude will walk you through it. Or skip this and the pack still works — it just won't be able to do live lookups.
4. **Ask a question.** Examples:
   ```
   investigate 8.8.8.8
   profile the threat actor APT28
   write a flash report on this URL: http://example.com/login
   what do we know about Lazarus Group?
   ```
5. **Read the report.** Claude returns a structured analysis with confidence levels, sources, and recommended next steps.

That's it. If you get stuck, type `/cti-setup` to fix keys, or `npx github:Liberty91LTD/cti-skills list` to see every skill the pack has.

## What's in the pack

- **116 skills** covering analytical tradecraft, CTI methodology, detection engineering, intelligence production, and living knowledge cells on China, Russia, Iran, DPRK cyber espionage, ransomware, infostealers, initial access brokers, and more.
- **35 threat-intel integrations** — Liberty91, VirusTotal, URLScan.io, Shodan, AbuseIPDB, GreyNoise, AlienVault OTX, Censys, MISP, OpenCTI, Ransomware.live, ReversingLabs, CrowdStrike Falcon Intelligence, Microsoft Sentinel, the abuse.ch family (ThreatFox, URLhaus, MalwareBazaar, YARAify), the sandboxes (Triage, Hybrid Analysis), reputation and clustering (Kaspersky TIP, Pulsedive, ThreatBook, ThreatCluster), passive DNS and history (Validin, Silent Push, Driftnet, Netlas), attack surface and exposure (FOFA, ZoomEye, LeakIX, DNSDumpster), sample availability (MalShare), historic content (Common Crawl + Wayback), and leak-site tracking (RansomLook). Each exposed as a lookup skill any other skill can chain, and every new one is retrieval-only: no submit, upload, scan or download verbs.
- **Offline indicator handling** — `/indicator-classification` refangs, defangs, types, validates, de-duplicates and risk-flags indicators with no key and no network; `/multi-provider-indicator-enrichment` then plans the cheapest provider set per type and reconciles conflicting verdicts into one graded answer.
- **Infrastructure tradecraft** — `/pivot-noise-suppression` screens a value before you pivot on it; `/fingerprint-pivoting` separates instance fingerprints from software ones; `/infrastructure-hunt-scoring`, `/infrastructure-clustering` and `/node-role-hypothesis` score, cluster and role the survivors; `/defensive-playbook-generation` turns roles into actions that will not take out a CDN.
- **Attribution with rails** — `/rarity-weighted-attribution` weights evidence by how rare it is across ATT&CK and caps commodity tooling, single families and single dimensions, so the score cannot outrun the evidence. `/attribution-language-guardrails` keeps the sentence at the same strength as the score.
- **Knowledge governance** — `/threat-knowledge` holds the cells to a contract: section-level refresh cadence, confidence decay, four staleness states, the source ladder for what may enter a cell, and `scripts/cell_health.py` to measure staleness instead of remembering it.
- **Local MITRE ATT&CK dataset** — TTP mapping without network calls.
- **Tradecraft vocabularies** — TLP, NATO Admiralty Scale, MISP confidence, probability yardstick. Auto-applied by the orchestrator; also invokable directly.
- **Evidence grading by default** — provenance resolved by script or platform, claims anchored to source sentences, grades from a published rubric with hard caps. Hypothesis testing and assessments grade their evidence first, and label the result when you skip it.
- **A single orchestrator skill** that routes requests and auto-applies rigor to every output.

## Install

The recommended path for Claude Code users is the plugin. Other paths are listed below for non-Claude-Code IDEs and embedding scenarios.

### Claude Code plugin (recommended)

```bash
/plugin marketplace add Liberty91LTD/cti-skills
/plugin install cti-skills
```

Then run `/cti-setup` inside Claude Code to add API keys.

### npx (one-shot install into any project)

```bash
npx github:Liberty91LTD/cti-skills
```
Copies all 116 skills + tool integrations + plugin manifest into the current directory. Use `--target <dir>` to install elsewhere, or `npx github:Liberty91LTD/cti-skills list` to browse skills first.

### Git clone (for development or contribution)

```bash
git clone git@github.com:Liberty91LTD/cti-skills.git
cd cti-skills
./scripts/setup.sh      # prompts for optional API keys + downloads MITRE data
claude
```

`setup.sh` supports non-interactive use too:

```bash
# Pass keys as flags
./scripts/setup.sh --non-interactive --virustotal=KEY --shodan=KEY

# Pass keys as env vars
VIRUSTOTAL_API_KEY=KEY SHODAN_API_KEY=KEY ./scripts/setup.sh --non-interactive

# Verify configured keys (dry-run, no API calls)
./scripts/setup.sh --verify
```

The script merges keys into `.claude/settings.local.json` non-destructively — existing fields like `permissions` are preserved. Re-run anytime to add more keys.

### Other install paths

- **Git submodule** (embed in another repo): `git submodule add https://github.com/Liberty91LTD/cti-skills.git skills/cti`
- **Fork**: hit "Fork" on GitHub, then install via plugin or clone from your fork.
- **Direct copy**: copy the `skills/` directory into your project. Each skill is self-contained.
- **Cursor, Codex, Windsurf, other Agent-Skills-compatible IDEs**: clone the repo into your agent skills directory per your IDE's documentation. The orchestrator is itself a skill — no Claude-specific subagent required.

## Harnesses

The pack is plain Agent Skills files. Any harness that loads skills, can run a shell command and read files, and calls tools reliably will run it.

| Harness | Notes |
|---|---|
| Claude Code | Plugin install, above. Optional subagents in `.claude/agents/`. |
| Codex, Cursor, Windsurf, OpenCode, Goose | Clone into the agent's skills directory. The orchestrator is itself a skill. |
| Hermes Agent and other self-improving harnesses | Loads the pack. Enable write approval, or disable skill self-modification, for the `cti-skills` directory, so the tradecraft skills stay stable and reviewable. |
| Local models | Claude Code with `ANTHROPIC_BASE_URL` pointed at Ollama, Codex with `--oss`, and similar. See the FAQ for what to expect. |
| Headless | `claude -p` with an allowlist of tools, for scheduled or triggered runs. |

## Try it

Once installed:

```
Investigate 203.0.113.42
```
The orchestrator routes this to `/ip-investigation`, which chains `/lookup-virustotal` + `/lookup-otx` + `/lookup-shodan` + `/lookup-abuseipdb` + `/lookup-greynoise`, scores sources, applies TLP, and returns a rated investigation report.

```
Profile APT28
```
Routes to `/threat-actor-profile` — produces an actor card with aliases, targeting, TTPs, attribution confidence.

```
How reliable is this? https://example-news-site.com/2026/09/some-article
```
Routes to `/quality-of-information-check` — traces the article to its originating source, splits the report into claims, and grades each claim in words, on how the source knows and what backs the statement, with a rationale.

```
/ach
```
Direct-invoke Analysis of Competing Hypotheses. Hand it URLs or text and it grades the evidence first.

```
/iran-cyber-espionage
```
Load the Iran knowledge cell.

```
/pir-management
```
Set up Priority Intelligence Requirements.

## What's new in 2.4

**The infrastructure layer.** Nine skills for the part of CTI where the most confident work is done on the weakest evidence: a pile of passive hits, a certificate, a favicon, a JARM, and a question nobody has framed properly — *is any of this one thing, and what is it made of*.

Four errors account for most of the damage in this work, and this release is organised against them.

- **Pivoting on noise.** A hunt that returns thousands of hits is not a rich hunt, it is a wrong pivot: a public resolver, an OCSP host, a CDN apex, a sandbox URL, or a value truncated by a provider with an ellipsis. `/pivot-noise-suppression` screens values first and names the pivot that would work instead — issuer plus subject rather than the CA host, the tenant hostname rather than the platform apex. `--fail-on-noise` makes it a gate, and a six-result test diagnoses a hunt that already went wrong.
- **Clustering on artefacts that are shared by design.** Certificates, favicon hashes and JARMs group hosting neighbours at least as often as campaigns. `/infrastructure-clustering` grades features instead of counting them — config values, campaign identifiers, PDB paths and protocol behaviour are strong; certificates and favicons are supporting; ASN, registrar, ATT&CK technique and victim country are background — and it requires category diversity, keeps contradictions, and reports weak pairs as leads rather than members.
- **Treating a scan as intelligence.** `/c2-hunting-queries` gives the hunt chain (framework → instance-describing fingerprint → second category → exclusions → score → validate) rather than the first step presented as the method, so `port:50050` never ships as a finding. `/c2-tool-exposure-check` carries 40 tool profiles and a five-rung verification ladder, because the most common explanation for an exposed "team server" is an authorised test lab, and the most common answer for an exposed AI agent console is a researcher who did not mean to publish it.
- **Calling commodity tooling an attribution.** `/rarity-weighted-attribution` scores candidates by how rare their evidence is across the ATT&CK corpus, then applies four hard rails: commodity tooling capped at 20%, a single distinctive family at 49%, one evidence dimension at 54%, and technique overlap capped at 16 points and unable to create a candidate at all. Run against the live corpus, Cobalt Strike plus Mimikatz plus a technique returns **every** group at 20%. `Industroyer` alone returns Sandworm Team at 45%. A reported actor mention with corroboration returns 53% — *reported association with supporting technical context*, which is what the evidence actually supports.

The rest of the release is the connective tissue those four need. `/infrastructure-hunt-scoring` scores candidates on distinct signal kinds with a provider bonus and a shared-infrastructure penalty, so five providers echoing one certificate counts once. `/fingerprint-pivoting` explains which fingerprints describe an instance (certificate SHA-256, JA4X, body hash) and which describe software (JARM, favicon, banner) — the distinction that decides most clustering arguments. `/node-role-hypothesis` assigns roles from graph position and structured classifications only, never from a hostname, and caps them at Moderate because passive data does not show the packet. `/defensive-playbook-generation` turns roles into ordered actions with the three rails that prevent self-inflicted outages — never block shared infrastructure by IP, never action weakly linked nodes, never block on a fingerprint. `/open-directory-triage` scores a listing on its inventory and states plainly that listing time is not upload time. `/infra-pivot-graph` bounds depth and nodes and marks provider-inferred edges, so a diagram can be defended line by line. `/infrastructure-drift-monitoring` turns a hunt into a watch with delta states and `first_seen`, so a monitor does not report its own history as news.

And one skill for the sentence layer: `/attribution-language-guardrails` lints ten classes of overclaiming — absolute attribution verbs, certainty words, unattributed "attributed to", anonymous authority, bare state-sponsored labels, commodity tooling called a fingerprint, undated currency, confidence without basis, asserted motive, false numeric precision — with a rewrite for each and a five-rung ladder from "reported association" to "assessed with high confidence". Citing a source does not license "is behind".

Two scripts carry the numbers, both standard library and both deterministic: `hunt_score.py` and `rarity_score.py`, plus `cluster_strength.py`, `pivot_check.py`, `opendir_score.py` and `guardrails.py`.

## What's new in 2.3

**Threat knowledge, governed.** Eleven knowledge cells ship in this pack — the four nation-state cells, ransomware, infostealers, access brokers, supply chain, hacktivism, carding, phishing. They were built to be refreshed and nothing in the pack said when, by whom, or what a stale one obliges the reader to do. A baseline that was right eighteen months ago is worse than no baseline, because it gets quoted with the authority of a document.

`/threat-knowledge` is the maintenance layer, and it makes three arguments:

- **Sections decay at different rates, so one review date is the wrong instrument.** Attribution and aliases hold for a year; targeting for six months; the TTP baseline, the tooling list and the detection hooks for three. Each carries its own cadence and its own early-review triggers — a government attribution, a takedown, a framework release, a rule landing in production.
- **Indicators must never live in a cell.** Cells hold patterns, attribution and detection hooks. A cell that lists current C2 addresses is wrong by Friday and untrusted by next month; specific infrastructure belongs in the lookups and feeds, with historical examples date-stamped if they earn a place.
- **Confidence decays on a schedule, not on a feeling.** A cell past 1× its cadence is `aging` and must be cited with its date; past 2× it is `stale` and cannot be a load-bearing input to a product without re-checking; undated is treated as stale. Confidence drops a notch per expired period, and the citing skill reports both the claimed and the decayed value.

It also carries the parts teams skip: the five-rung source ladder that stops one vendor becoming "widely reported", rules for preserving vendor disagreement rather than silently picking a winner, the refresh loop with its change log, and tombstones for renaming and merging — cells are cited by old products, so a retired cell redirects, it does not vanish.

**`skills/threat-knowledge/scripts/cell_health.py`** turns staleness into a number: it reads every cell's frontmatter, prints age against cadence with the decayed confidence, and exits 1 under `--fail-on-stale`, so it can gate a release or a scheduled run. Standard library, no network, no keys.

```
  ransomware-ecosystem         current    63d  2026-09-29 moderate  -> moderate
  china-cyber-espionage       current    63d  2026-09-29 moderate  -> moderate

  11 cells · 11 current · 0 aging · 0 stale
```

## What's new in 2.2

**Intelligence production.** The pack could analyse a question and write it up. It could not answer the question a CTI manager actually asks on a Monday: *which of these seventeen requests becomes a product, for whom, by when, at what confidence, signed off by whom* — and *what do we cut when the deadline moves*.

`/intelligence-production` is that runbook. It does not analyse or draft; it holds the **work order** — the decision the product supports, the consumer by role, the deadline and its reason, the handling caveat, the release authority, and the sufficiency condition that says when collection is finished — then routes each of the eight stages to the skill that does the work and applies an exit test before the next one starts.

Three things it enforces that teams usually leave to judgment instead:

- **Product type sets the ceiling, not the effort.** Nine product types from flash to estimate, each with a latency budget, a length and a confidence ceiling. A flash written in ninety minutes on ungraded reporting is capped at Moderate and its header says `Evidence basis: ungraded`. Fast is fine; fast claiming High is not.
- **Two clocks, one rule.** The decision clock is external and immovable; the production clock compresses only by cutting *scope* — fewer questions, a narrower window, an explicit "not assessed". Grading and review are never what gets cut, and confidence never rises to fit a deadline.
- **Named failure modes with named fixes.** Product thin but on time, consensus that is one vendor mirrored twice, confidence that crept up in the edit, collection that ran to the deadline, the fifth overlapping product, the product nobody reads. Each is a symptom, a cause and the gate that catches it.

It also carries the unglamorous parts: capacity limits and the triage order when demand exceeds supply, who to tell when a product is displaced, dissemination records so a correction can find every recipient, and the close-out question that decides whether the product should exist at all.

## What's new in 2.1

IOC search and enrichment. The pack could already tell you what VirusTotal, Shodan or CrowdStrike thought of an indicator. It can now answer three questions it could not before: **what kind of indicator is this at all**, **what does it belong to**, and **what do I do when the sources disagree**.

### Twenty-one new lookups, grouped by the question they answer

| Question | Skills |
|---|---|
| Is this a known C2, payload host, or catalogue sample? | `/lookup-threatfox`, `/lookup-urlhaus`, `/lookup-malwarebazaar`, `/lookup-yaraify` |
| What does the sample actually do? | `/lookup-triage`, `/lookup-hybrid-analysis` |
| What reputation and cluster does it sit in? | `/lookup-kaspersky-tip`, `/lookup-pulsedive`, `/lookup-threatbook`, `/lookup-threatcluster` |
| Where was it before, and what does it share? | `/lookup-validin`, `/lookup-silentpush`, `/lookup-driftnet`, `/lookup-netlas` |
| What is exposed and answering? | `/lookup-fofa`, `/lookup-zoomeye`, `/lookup-leakix`, `/lookup-dnsdumpster` |
| Can I get the sample, and what did it look like before? | `/lookup-malshare`, `/lookup-commoncrawl-wayback` |
| Is this victim already claimed by a ransomware group? | `/lookup-ransomlook` |

Two of them need no key at all (`commoncrawl-wayback`, `ransomlook`), four share a single abuse.ch Auth-Key, and every one is documented with its free tier in [`tools/REGISTRY.md`](tools/REGISTRY.md) and [`skills/cti-setup`](skills/cti-setup/SKILL.md).

**Retrieval only, by design.** Not one of the new CLIs can submit a URL for scanning, upload a sample, trigger a crawl, report a false positive, or download malware. They read public data and nothing else. Each skill and integration doc states exactly what is withheld and why — the pack is a research tool that runs on workstations, not a scanning service.

### Indicator classification — `/indicator-classification`

**The cheapest step in any investigation is the one before the API call.** Paste a spreadsheet column, an email body, or a chat log and this skill refangs (`hxxp://evil[.]com` to the live value), defangs for safe reporting, types each value, validates it, de-duplicates it, and flags structural risk — abused TLDs, free-hosting parents, deep subdomain nesting, lure words, punycode homoglyphs, payload extensions, plaintext HTTP on odd ports.

It runs **entirely offline**. No key, no quota, no network, which also means it is safe to run on material you would not send to a third party: victim data, internal hostnames, unreleased IOCs. Its risk level is a lead, never a verdict — the output says so.

### Multi-provider enrichment — `/multi-provider-indicator-enrichment`

**One indicator, several sources, one answer.** This skill picks the cheapest sufficient provider set for the indicator type (GreyNoise before VirusTotal on an IP; search before report on a sandbox; `--lazy` in loops; credit checks before ThreatCluster), runs them in parallel, then reconciles the results instead of averaging them.

The reconciliation ladder is the point: empirical observation beats an aggregate score, a named source beats an unnamed one, recency breaks ties, shared infrastructure weakens everything, and a disagreement is reported as a disagreement. Five providers agreeing on the same abuse.ch record is one fact, not five.

### What changed for existing users

- **Composite skills pick up the new sources.** `/ip-investigation`, `/domain-investigation`, `/hash-investigation`, `/url-investigation` and `/indicator-pivoting` each gained an "Additional sources" block saying which of the new lookups apply, and when they are worth the quota.
- **`/ioc-enrichment-workflow` gains a deeper pass.** Its default routing is unchanged; a second tier of lookups is now listed for when the verdict is ambiguous or the question is "what else does this belong to".
- **`/ioc-enrichment-workflow` starts with `/indicator-classification`.** Classify and de-duplicate offline before spending quota on values that are RFC1918, opaque tokens or malformed.
- **`/cti-orchestrator`'s lookup catalog** lists all 35 integrations with their default Admiralty grades and their quota traps.
- **Setup:** `./scripts/setup.sh` gained 17 services and matching `--flag=` handlers; `--verify` dry-runs each new CLI. `ABUSECH_AUTH_KEY` covers all four abuse.ch services.
- **Pack bumped to 2.1.0**, so plugin caches rotate. Per-skill versions and the full changelog are in [VERSIONS.md](VERSIONS.md).

## What's new in 2.0

### Quality of Information Check — `/quality-of-information-check`

**Grade the evidence before you reason about it.** `/quality-of-information-check` resolves any article back to its originating source, splits the report into individual claims, and grades each claim with a stated rationale. The grade has two elements, written in words: access level (how the source knows) and claim support (what backs the statement). It is not an Admiralty rating: it rests on what the document says about how the finding was made, not on the source's track record. Five outlets citing one vendor report count as one source. Caveats the press dropped in transmission are restored. Anything that cannot be traced to a primary is capped, not guessed. `/ach` and `/threat-assessment` now grade their evidence first by default.

Works on any URL, with no API key: the skill resolves the chain for the article you gave it and tells you exactly what it could not verify. Platform-resolved provenance, where a Liberty91 key returns the chain and the count of independent sources across the whole deduplicated event, is built into the skills and switches on when the platform serves those fields.

Cross-vendor name matching (APT28 to Sednit, UNC to named group) uses your own alias file, or the Liberty91 Threat Library with an API key.

New to this? [How evidence grading works, in plain English](docs/how-evidence-grading-works.md) explains it without the jargon.

**Three skills, usable separately:**

- **`/source-provenance`** — where did this actually come from? A script follows the article's links and named attributions to the originating document and returns the chain, the primary's own access and confidence language, and every hop it could not resolve.
- **`/claim-extraction`** — what does this report actually claim? Five to twelve atomic claims, typed as observation, attribution, assessment, actor claim or victim disclosure, each anchored to the exact source sentence.
- **`/quality-of-information-check`** — the two above, plus transmission fidelity, corroboration counted by independent primaries, a fixed grading rubric, a deception screen, and machine-readable output.

**What changed for existing users.** `/ach`, `/threat-assessment` and `/writing-assessments` prefer graded evidence. Hand them a URL and they run the check first. Ask them to skip it and they still run: the output is labelled ungraded and capped at Moderate confidence. On graded evidence, an assessment's confidence can no longer exceed what its weakest load-bearing claim supports, and a hit in your own telemetry counts as the strongest evidence there is. `/red-team-analysis` is now `/devils-advocacy`, which is what it always did. STIX and MISP exports carry grades per claim. Details in [VERSIONS.md](VERSIONS.md).

Every output is labelled `platform-resolved`, `script-resolved` or `model-judged`, and the label travels into whatever is built on it.

## Earlier additions

Three additions along one arc: knowing what is coming at you, knowing whether you can stop it — and now, knowing whether it already reached you.

### 0. Microsoft Sentinel hunting — `/lookup-sentinel`

**What it is.** Every other integration in this pack asks the world about an indicator. This one asks **your own telemetry**: has this IOC been seen in our environment? Is this ATT&CK technique's behaviour in our logs? It connects to your Microsoft Sentinel workspace (read-only) and turns intelligence findings into exposure answers.

**The idea that makes it different.** No two Sentinel environments have the same tables — availability follows the connectors you've deployed. So the skill **discovers before it hunts**: it inventories which tables your workspace actually ingests, probes the candidates, and only then generates KQL, restricted to tables that verifiably exist. No queries that fail on missing tables; no hunts that silently "succeed" against telemetry you don't collect. When your environment *can't* observe a technique, it tells you that — a telemetry-gap finding is often the most valuable line in the report.

**What you get:**

- **IOC exposure sweeps** — hand it the malicious subset from an investigation or `/ioc-enrichment-workflow` and it sweeps IPs, domains, hashes, URLs, and accounts across every relevant table your workspace has, with fallback ladders when the preferred table is absent.
- **Behavioural TTP hunts** — from a MITRE ATT&CK technique to table-adapted KQL, composed with `/kql-writing`'s per-technique patterns and `/mitre-attack`'s local dataset.
- **Honest misses** — a clean sweep is reported as "not observed in collected telemetry over this window", never "not compromised", with retention and connector coverage stated.

Setup: four values from the Azure portal (app registration + a read-only role on the workspace) — the walkthrough is in [`tools/integrations/sentinel.md`](tools/integrations/sentinel.md).

### 1. Liberty91 platform integration — `/lookup-liberty91`

**What it is.** The pack's only **first-party** integration. Where VirusTotal tells you whether an indicator is bad, Liberty91 tells you *what happened, who reported it, how well corroborated it is, and which of your organizations it touches*.

**The idea that makes it different.** Everything else in the pack works on indicators. This works on **occurrences**. One breach covered by a vendor write-up, three news articles and a leak-site post is **one Threat Event and five Events**. You read the occurrence once, with the disagreement between sources still visible, instead of deduplicating five reports by hand.

**What you get:**

- **Deduplicated occurrences** with every source you are entitled to, each carrying NATO Admiralty source reliability, occurrence credibility, a verification stage, and a per-report stance (claims / corroborates / disputes). When sources disagree, the skill reports the dispute rather than averaging it away.
- **ATT&CK techniques per occurrence, with a note on how each was actually used** in that specific event, not a generic definition. This is the single most useful field for turning "an actor targets aviation" into "here is what they did".
- **Named actors, malware, vulnerabilities and victims** on every list row, keyed to a canonical cross-tenant catalog, so you can pivot straight from a result to the full entity record.
- **Two-way**: push your own finished reports back in with `ingest`, and they are enriched, entity-extracted and matched into an occurrence, private to your account.

**Why it matters for the pack.** It supplies the *Threat Capability* evidence that `/control-coverage-mapping` below needs, and it is the only source here that can say what is happening to **your** sector and region rather than the world in general.

Setup: one key, `LIBERTY91_API_KEY`. Full reference in [`tools/integrations/liberty91.md`](tools/integrations/liberty91.md).

### 2. Control coverage mapping — `/control-coverage-mapping`

**What it is.** Answers "which attacker techniques do our controls actually stop, and how well?" by joining your control baseline to **9,545 control-to-technique mappings** drawn from six public sources: MITRE ATT&CK's own mitigations, and independent CTID assessments of NIST 800-53, AWS, Azure, GCP and Microsoft 365.

**The problem it solves.** Control gap analysis is normally a negotiation. Someone asserts a coverage percentage, someone else disputes it, and neither can show their working. This replaces the negotiation with a table both sides can read, where every row cites its source and its score. A disagreement becomes a disagreement about a published assessment rather than about someone's confidence.

**What you get.** Four lists, not three:

| | |
|---|---|
| **Addressed strongly** | a control scored `significant` against the technique |
| **Addressed weakly** | reached only at `partial`, `minimal`, or relevance-asserted-without-strength |
| **Real gaps** | controls for it exist in the evidence base, yours reach none of them |
| **Nobody's controls address this** | no control anywhere maps, or ATT&CK itself says it cannot be mitigated |

That fourth list is the point. Merging it into "gaps" is the standard mistake: it pads the gap list with things no security programme could ever close, and it costs you credibility with the first competent reader.

**Honesty is enforced, not encouraged.** Effectiveness scores are never synthesized. Where no source rates a control's strength, the output says "relevance asserted, no strength claim" rather than inventing a number. A vendor-specific score is never presented as a control-class score. Controls that do not map cleanly get their own section instead of being forced to the nearest-looking identifier.

**Where it fits.** It supplies the **Resistance Strength** half of Vulnerability in a FAIR risk assessment. Pair it with `/lookup-liberty91` for Threat Capability and you have both halves: a technique list without controls tells you what is coming, a control list without techniques tells you what you bought. Joined, they tell you what to do next.

Runs offline, stdlib only, no API key. Evidence base bundled in [`data/attack-control-mapping/`](data/attack-control-mapping/).

## Pick a skill

All skills live flat under `skills/` and are user-invocable as `/<skill-name>`. Grouped here for browsing:

- **Entry point** — `/cti-orchestrator` (default routing), `/cti-setup` (configure API keys)
- **Investigation** — `/ip-investigation`, `/domain-investigation`, `/hash-investigation`, `/url-investigation`
- **Analysis** — `/threat-actor-profiling`, `/ach`, `/indicator-pivoting`, `/campaign-tracking`, `/malware-analysis`, `/threat-assessment`, `/control-coverage-mapping` (which techniques your controls actually stop, and how well), `/horizon-scanning`, `/key-assumptions-check`, `/devils-advocacy`, `/structured-analytic-techniques`
- **Tradecraft rigor** — `/quality-of-information-check` (grade every claim before you reason from it), `/source-provenance` (trace an article to its originating source), `/claim-extraction` (split a report into typed, anchored claims), `/tlp-guide`, `/source-assessment`, `/confidence-levels`, `/likelihood-language`
- **Production** — `/intelligence-production` (the production cycle, gates and work order), `/intelligence-writing`, `/writing-assessments`, `/quality-control`, `/ioc-export`, `/stix-bundle`, `/ioc-enrichment-workflow`, `/indicator-classification` (offline refang/defang/type/validate/extract), `/multi-provider-indicator-enrichment` (provider selection + verdict reconciliation)
- **Infrastructure** — `/pivot-noise-suppression` (screen a value before pivoting), `/fingerprint-pivoting`, `/infrastructure-hunt-scoring`, `/infrastructure-clustering`, `/node-role-hypothesis`, `/infra-pivot-graph`, `/c2-hunting-queries`, `/c2-tool-exposure-check`, `/open-directory-triage`, `/infrastructure-drift-monitoring`
- **Attribution** — `/rarity-weighted-attribution` (scored candidates with hard caps), `/attribution-language-guardrails` (sentence-level lint), `/defensive-playbook-generation` (roles to actions), `/threat-actor-profiling`
- **Detection engineering** — `/sigma-writing`, `/yara-writing`, `/kql-writing`
- **Knowledge cells** — `/china-cyber-espionage`, `/russia-cyber-espionage`, `/iran-cyber-espionage`, `/dprk-cyber-espionage`, `/ransomware-ecosystem`, `/infostealers`, `/initial-access-brokers`, `/phishing-social-engineering`, `/supply-chain-threats`, `/carding-financial-fraud`, `/hacktivism`
- **OSINT + collection** — `/osint-methodology`, `/darkweb-collection`, `/vulnerability-intelligence`
- **Lookups** — `/lookup-liberty91` (first-party: deduplicated occurrences, threat library, IOCs — query + write), `/lookup-virustotal`, `/lookup-otx`, `/lookup-urlscan`, `/lookup-shodan`, `/lookup-abuseipdb`, `/lookup-greynoise`, `/lookup-censys`, `/lookup-misp` (two-way: query + write), `/lookup-opencti` (two-way: knowledge-base query + write), `/lookup-ransomwarelive`, `/lookup-reversinglabs`, `/lookup-crowdstrike` (IOC reputation + threat-actor / TTP / report intelligence), `/lookup-sentinel` (hunt your own Sentinel workspace: IOC exposure sweeps + ATT&CK TTP hunts, table-adaptive KQL), `/mitre-attack`
- **Lookups added in 2.1.0** — `/lookup-threatfox`, `/lookup-urlhaus`, `/lookup-malwarebazaar`, `/lookup-yaraify`, `/lookup-triage`, `/lookup-hybrid-analysis`, `/lookup-kaspersky-tip`, `/lookup-validin`, `/lookup-pulsedive`, `/lookup-fofa`, `/lookup-zoomeye`, `/lookup-netlas`, `/lookup-leakix`, `/lookup-threatbook`, `/lookup-silentpush`, `/lookup-driftnet`, `/lookup-dnsdumpster`, `/lookup-malshare`, `/lookup-threatcluster`, `/lookup-commoncrawl-wayback`, `/lookup-ransomlook` — see [`tools/REGISTRY.md`](tools/REGISTRY.md)
- **Management** — `/pir-management`, `/stakeholder-management`, `/feedback-loops`, `/sops`, `/maturity-assessment`, `/intelligence-sharing`
- **Methodology** — `/cti-hyperloop` (optional operating doctrine)

## API keys

Optional. The pack degrades gracefully — skills skip enrichments for which no key is configured.

| Service | Env variable | Free tier |
|---|---|---|
| Liberty91 | `LIBERTY91_API_KEY` | per-key rate limit + monthly credits (your plan) |
| VirusTotal | `VIRUSTOTAL_API_KEY` | 4 req/min, 500/day |
| URLScan.io | `URLSCAN_API_KEY` | 100 scans/day |
| Shodan | `SHODAN_API_KEY` | 1 req/sec |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | 1000 checks/day |
| GreyNoise | `GREYNOISE_API_KEY` | 50 req/day |
| AlienVault OTX | `OTX_API_KEY` | 10,000 req/hour |
| Censys | `CENSYS_PAT` (legacy: `CENSYS_API_ID` + `CENSYS_API_SECRET`) | 250 queries/month |
| MISP | `MISP_URL` + `MISP_API_KEY` | host-bound (your instance) |
| OpenCTI | `OPENCTI_URL` + `OPENCTI_TOKEN` | host-bound (your instance) |
| Ransomware.live | `RANSOMWARE_LIVE` | 3,000/day (PRO) |
| ReversingLabs A1000 | `REVERSINGLABS_USER` + `REVERSINGLABS_PASSWORD` | licensed (Spectra Analyze) |
| CrowdStrike Falcon Intelligence | `CROWDSTRIKE_CLIENT_ID` + `CROWDSTRIKE_CLIENT_SECRET` | licensed (Falcon Intelligence) |
| Microsoft Sentinel | `SENTINEL_TENANT_ID` + `SENTINEL_CLIENT_ID` + `SENTINEL_CLIENT_SECRET` + `SENTINEL_WORKSPACE_ID` | your Azure tenancy (read-only app registration) |
| abuse.ch (ThreatFox, URLhaus, MalwareBazaar, YARAify) | `ABUSECH_AUTH_KEY` | shared per-key quota, free account |
| Hatching Triage | `TRIAGE_API_KEY` | free tier on the public corpus |
| Hybrid Analysis | `HYBRID_ANALYSIS_API_KEY` | a few req/min free |
| Kaspersky TIP | `KASPERSKY_TIP_API_KEY` | free for researchers |
| Validin | `VALIDIN_API_KEY` | free tier + paid credits |
| Pulsedive | `PULSEDIVE_API_KEY` | keyed daily cap |
| FOFA | `FOFA_API_KEY` | monthly credit pool |
| ZoomEye | `ZOOMEYE_API_KEY` | limited monthly quota |
| Netlas | `NETLAS_API_KEY` | limited daily queries |
| LeakIX | `LEAKIX_API_KEY` | unauthenticated reads throttled |
| ThreatBook | `THREATBOOK_API_KEY` | ~tens/day (community) |
| Silent Push | `SILENT_PUSH_API_KEY` | daily credit allowance (Community) |
| Driftnet | `DRIFTNET_API_TOKEN` | credit-based per query |
| DNSDumpster | `DNSDUMPSTER_API_KEY` | 1 request / 2 seconds |
| MalShare | `MALSHARE_API_KEY` | a few req/min free |
| ThreatCluster | `THREATCLUSTER_API_KEY` | 1 credit/lookup, ~100/day (Free) |
| RansomLook | `RANSOMLOOK_API_KEY` (optional) | public API is keyless |

Three ways to configure:

1. **Inside Claude Code** (works for all install paths): type `/cti-setup` and Claude walks you through it.
2. **Shell script** (clone install only): `./scripts/setup.sh` — interactive prompts, or use `--non-interactive --virustotal=KEY` flags for scripted setup.
3. **Environment variables**: export the variable in your shell rc; the CLIs read them at runtime. Copy [`.env.example`](.env.example) to `.env` (gitignored) as a starting point listing every supported variable, or pass them inline (`VIRUSTOTAL_API_KEY=… ./scripts/setup.sh --non-interactive`).

Keys are merged into `.claude/settings.local.json` (gitignored). The pack degrades gracefully — skills skip enrichments for which no key is configured.

To verify keys are wired up: `./scripts/setup.sh --verify` (or ask Claude to verify after `/cti-setup`).

## FAQ

**How do you keep the LLM from doing the analysis?**
Three ways. Provenance resolution is deterministic: a script (or the Liberty91 pipeline) follows the links and classifies sources from a maintained table, so the chain is data, not a model's recollection. Claims are extracted with a fixed schema and anchored to the exact source sentence, so every extraction is checkable. Grading follows a published rubric with hard caps, and `/quality-control` rejects outputs that violate the schema. What remains model judgement (fidelity, rationale, deception screen) is labelled as such in every output. ACH and threat assessments grade their evidence first by default, and a run where you skipped grading says so in its header and cannot claim High confidence.

**How do you know the skill works?**
`tests/provenance/` holds the resolver's expected chains and twenty-two rubric violations the validator must reject. They run offline in CI. The same directory records a live run on 30 URLs and what resolved. It also records a claim extraction run on five real vendor reports: 60 claims, all 60 anchors verbatim, 53 passing every review point, and what the review found missing.

**Does the source-types table rate vendors?**
No. It records what an organisation is (vendor, government, press, actor) and how it typically gets its information (telemetry, incident response, sample analysis). Reliability is computed per claim from access, corroboration and the source's own confidence language, never from a stored opinion about the organisation. PRs adding ratings are not merged.

**Does this work with local models?**
Yes. The skills are plain Agent Skills files and the harness matters more than the model. Claude Code pointed at Ollama (`ANTHROPIC_BASE_URL`), Codex with `--oss`, OpenCode, Goose and similar all load the pack. Practical floor is a 20 to 30B class model; the analytical skills degrade first as models get smaller, the lookup wrappers and knowledge cells degrade least. Note that a local model does not mean local data: the lookup skills still call external APIs. The fully offline subset is the knowledge cells, control coverage mapping, detection writing, intelligence production, and now provenance resolution and QoI on documents you already have. We have not benchmarked local models ourselves; results as issues are welcome.

**Can I use this in Hermes Agent or another self-improving harness?**
Yes, the pack loads in any Agent Skills-compatible harness. We recommend enabling write approval or disabling skill self-modification for the `cti-skills` directory. The tradecraft skills are meant to be stable and reviewable, and self-improvement loops are typically not gated on whether a run was actually correct.

## Acknowledgements

This pack codifies established Cyber Threat Intelligence tradecraft into composable agent skills. It rests on decades of public scholarship, open standards, free training material from CTI educators, and vendor research that the community publishes openly. The full per-skill credits live in **[`CREDITS.md`](CREDITS.md)**.

**If we missed you.** We've tried to credit sources where we could find them. If you've contributed to work this pack draws on and feel you haven't been properly credited, please reach out at **Contact@liberty91.com** and we'll update the credits.

## Contributing

Forks and PRs welcome from anyone. Merges reserved to Liberty91 Ltd maintainers. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Status

Version 2.3.0 — see [VERSIONS.md](VERSIONS.md) for per-skill versions and changelog.

## License

MIT — see [LICENSE](LICENSE).

## About Liberty91

[Liberty91 Ltd](https://liberty91.com) builds AI-native threat intelligence tooling. Contact: contact@liberty91.com.
