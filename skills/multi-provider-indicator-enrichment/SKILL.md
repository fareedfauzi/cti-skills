---
name: multi-provider-indicator-enrichment
description: Use when an indicator (or a list) needs corroboration across several providers at once — plans the cheapest sufficient provider set per indicator type, runs the lookups, then reconciles conflicting verdicts into one rated answer instead of five conflicting ones.
metadata:
  version: 1.0.0
  tags: [investigation, composition, enrichment]
  tradecraft: true
---

# multi-provider-indicator-enrichment

One indicator, several sources, one answer. This skill decides **which** providers are worth calling for a given type, runs them in parallel, and reconciles disagreements explicitly instead of averaging them into a number.

It composes the `lookup-*` skills. It does not call APIs itself.

## When to invoke

- A single indicator needs a defensible verdict, not one vendor's opinion
- A list of indicators needs enrichment without burning a quota on every provider
- Two providers disagree and someone has to decide what to report
- You are choosing a new provider and want to know what it adds beyond VirusTotal

## Step 1 — classify first (free)

```bash
python3 tools/clis/indicator.py classify <value> --json
```

Never enrich an unclassified value: non-routable IPs, `opaque` tokens and `unknown` shapes return misleading misses. See `/indicator-classification`.

## Step 2 — pick the provider set by type

Minimum useful set per type, cheapest first. Add providers only when the question demands it.

| Type | Tier 1 (always) | Tier 2 (when the question needs it) |
|---|---|---|
| `ip` | `/lookup-greynoise` (noise filter), `/lookup-virustotal`, `/lookup-abuseipdb` | `/lookup-shodan` (services), `/lookup-threatfox` (family), `/lookup-validin` or `/lookup-silentpush` (history), `/lookup-threatbook` (APAC), `/lookup-leakix` (exposure) |
| `domain` | `/lookup-virustotal`, `/lookup-otx` | `/lookup-threatfox` (family), `/lookup-urlhaus` (delivery), `/lookup-validin` (history + certs), `/lookup-dnsdumpster` (footprint), `/lookup-commoncrawl-wayback` (past content) |
| `url` | `/lookup-urlscan`, `/lookup-virustotal` | `/lookup-urlhaus` (payload status), `/lookup-commoncrawl-wayback` (if taken down), `/lookup-hybrid-analysis` (detonation) |
| `hash` | `/lookup-virustotal`, `/lookup-malwarebazaar` | `/lookup-triage` or `/lookup-hybrid-analysis` (behaviour), `/lookup-yaraify` (detection coverage), `/lookup-threatfox` (family), `/lookup-malshare` (availability) |
| `cert` | `/lookup-censys`, `/lookup-validin` | `/lookup-netlas`, `/lookup-driftnet` |

Budget rules that save real money and time:

- **GreyNoise first on IPs.** A known-benign scanner (`RIOT` / `benign`) closes the lead without spending VirusTotal quota.
- **`--lazy` on Pulsedive** inside any loop.
- **`me` before looping ThreatCluster** — 1 credit per lookup, ~100/day on Free.
- **Search before report** on sandboxes; `Triage` and `Hybrid Analysis` both let you check existence first.
- **Free-text engine queries last.** Scan engines (`FOFA`, `ZoomEye`, `Netlas`) are for clustering, not for single-indicator verdicts.

## Step 3 — run in parallel, not in sequence

Independent lookups should be issued together:

```
/lookup-greynoise ip <value>
/lookup-virustotal ip <value>
/lookup-abuseipdb ip <value>
/lookup-threatfox ioc <value>
```

Sequence only when one call decides whether the next is worth making (GreyNoise benign → stop; URLhaus `offline` → prioritise Wayback over live scanning).

## Step 4 — reconcile honestly

Providers disagree constantly. Resolve by evidence class, not by majority vote:

1. **Empirical observation beats aggregation.** "URLhaus saw this serving a payload on 2024-06-02" outranks "VT score 12/94".
2. **Named source beats unnamed score.** Cite the feed, the sensor or the report; a bare risk number is not evidence.
3. **Recency breaks ties.** A 2019 detection against a 2025 reallocation is not a finding.
4. **Shared infrastructure weakens everything.** CDN edges, cloud ranges, parking pages and shared certs explain most false positives.
5. **Do not average scores.** 3 detections and 60 detections are different claims; averaging hides which one you have.
6. **State the conflict.** "Vendor A says malicious, vendor B has no record; the only dated observation is A's 2024 sighting" is a better product than a blended verdict.

## Response format

```yaml
indicator: <value>
type: <type>
assessed: <ISO8601>
providers:
  - source: <provider>
    result: <one line>
    evidence_class: <observation|aggregate|assertion>
    observed_at: <date or null>
    admiralty: <grade>
agreement: <corroborated|single-source|conflicting|no-record>
assessment: <one or two sentences>
confidence: <high|moderate|low>
caveats: [<what would change the answer>]
```

Grade the *combined* answer, not the loudest source: corroborated empirical observations reach **B2/B1**; a single aggregator stays **C3**; anything resting on a criminal claim (leak-site post) stays **D**.

## Interpretation rules

- **A miss is not a negative result.** Absence from five providers means "not catalogued", not "clean".
- **Never let the tool choose the verdict.** If the reconciliation is ambiguous, say so and give the reader the two readings.
- **Keep the raw provider output** in your notes; summaries lose the detail a reviewer will ask for.
- **Attribute the claim to the source**, not to this skill.

## Related skills

- `/indicator-classification` — mandatory step 1
- `/ioc-enrichment-workflow` — the full pipeline including dissemination
- `/ip-investigation`, `/domain-investigation`, `/url-investigation`, `/hash-investigation` — type-specific deep dives
- `/indicator-pivoting` — after enrichment, expand the cluster
- `/confidence-levels`, `/source-assessment`, `/likelihood-language` — how to word the result
- Every `lookup-*` skill listed in `tools/REGISTRY.md`
