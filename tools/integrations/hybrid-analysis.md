# Hybrid Analysis (Falcon Sandbox)

**Skill:** [`/lookup-hybrid-analysis`](../../skills/lookup-hybrid-analysis/SKILL.md) · **CLI:** `tools/clis/hybrid-analysis.py` (stdlib, no install) · **Home:** https://www.hybrid-analysis.com/

## What it gives you

Free multi-engine sandbox reports with behavioural signatures, ATT&CK mapping and contacted hosts.

## Getting a key

1. Create a free account at https://www.hybrid-analysis.com/signup.
2. Open **Profile → API key** and copy it.
3. `export HYBRID_ANALYSIS_API_KEY=<your-key>`.

## Auth

Sent as `api-key: <key>` **and** `User-Agent: Falcon Sandbox` (the API rejects requests without the User-Agent; the CLI sets both). Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

hash, domain, IP, URL

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `hash <sha256>` | `GET /api/v2/report/{sha256}/summary` | report summary with signatures and ATT&CK |
| `hash <md5|sha1>` | `POST /api/v2/search/hash` | find reports by weaker hash |
| `search <query>` | `POST /api/v2/search/terms` | free-text search |
| `domain|ip|url <value>` | `POST /api/v2/search/terms` | samples that mention the indicator |

## Rate limits

Per-key rate limit (roughly a few requests/minute on the free tier). Search results are paginated — `--limit` defaults to 25.

## What is deliberately not exposed

Submission, quick-scan and re-analysis endpoints exist upstream. None is wired.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** for the behaviour observed; **C3** when the claim depends on a submitter-supplied family label or a very small sample.

## Common pitfalls

- Public submissions come from many submitters — signature hits are more trustworthy than labels.
- `no specific threat` means this run showed nothing, not that the file is clean.
- ATT&CK mappings describe the run, not the actor's tradecraft.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-hybrid-analysis/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
