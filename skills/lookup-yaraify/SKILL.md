---
name: lookup-yaraify
description: Use when you need to know which YARA rules detect a sample, or which samples a rule or ClamAV signature matches — abuse.ch YARAify, including rule source and metadata. Retrieval only; no rule upload, no file submission, no rescan.
metadata:
  version: 1.0.0
  tags: [lookup, threat-intel, abuse-ch, yara]
  api: yaraify
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-yaraify

Query abuse.ch **YARAify** — community YARA rules matched against a large sample corpus. Answers two questions: "does an existing rule already catch this hash" and "what is in that rule".

Retrieval only: no rule upload, no file submission, no re-scan.

## When to invoke

- You have a hash and want existing detection coverage before writing a new rule
- You want a rule's actual source text to adapt rather than rewrite
- You are triaging an imphash cluster
- `/yara-writing` needs to know what already exists (avoid duplicate logic)

## Prerequisites

`ABUSECH_AUTH_KEY` — shared across the four abuse.ch services. Missing key → exit **2**.

## How to invoke

```bash
# Which YARAify rules match this hash
python3 tools/clis/yaraify.py hash <hash>

# Samples sharing an import hash
python3 tools/clis/yaraify.py imphash <imphash>

# Fetch one rule: source, author, reference, tags
python3 tools/clis/yaraify.py rule <rule-name>

# Samples matched by a ClamAV signature
python3 tools/clis/yaraify.py clamav <signature>
```

`--dry-run` prints the POST body without sending.

## Reading the response

| Field | Why it matters |
|---|---|
| `rule_name` / `rule_source` | Coverage exists — check the source before trusting the label. |
| `rule_author` / `rule_reference` | Provenance. Vendor rules carry more weight than name-only uploads. |
| `rule_description` | Usually states the family/behaviour the author intended. |
| `matched_rules[]` per sample | Which specific rules fired, not just "some rule". |
| `file_type`, `first_seen` | Same primitives as MalwareBazaar, for dating and shape. |
| Rule text (`rule` verb) | Strings, condition, and any obvious over-broad selectors. |

## Interpretation rules

- A matching community rule proves **someone wrote a rule that fires** — not that the rule is correct. Check its strings and condition.
- Generic rules (`IsPE`, `Contains_PDB`, packer stubs) fire on huge numbers of files. Discard matches from rules whose selectors are structural rather than family-specific.
- YARAify tracks the corpus it has seen. Absence means "not covered here", not "no detection exists anywhere".
- Do not lift a rule into production without testing it against a benign corpus; over-broad community rules cause false-positive floods.

## Response format

```yaml
source: yaraify
indicator: <hash|imphash|rule-name|signature>
query_time: <ISO8601>
matches:
  - rule_name: <name>
    author: <name or null>
    reference: <url or null>
    description: <text>
    tags: [<list>]
sample:
  sha256: <hash>
  file_type: <type>
  first_seen: <date>
rule_source: <text, for the rule verb>
```

## Rate limits

Shared abuse.ch Auth-Key quota. `imphash` can return many pages of samples — narrow with `rule` or `hash` first.

## Source reliability (Admiralty default)

**B2** for rule provenance, **C3** for the claim that a rule correctly identifies a family without reading its logic. Detection claims need a rule review before they enter a report.

## Related skills

- `/lookup-malwarebazaar` — metadata and family labels for the same hashes
- `/lookup-threatfox`, `/lookup-urlhaus` — infrastructure behind the samples
- `/yara-writing` — write or refine a rule once coverage gaps are known
- `/hash-investigation`, `/malware-analysis`

## See also

- Integration setup: `tools/integrations/yaraify.md`
- CLI: `tools/clis/yaraify.py`
- API docs: https://yaraify.abuse.ch/api/
