# Hatching Triage

**Skill:** [`/lookup-triage`](../../skills/lookup-triage/SKILL.md) · **CLI:** `tools/clis/triage.py` (stdlib, no install) · **Home:** https://tria.ge/

## What it gives you

Sandbox reports with process trees, network callbacks, ATT&CK mapping and extracted config for known samples.

## Getting a key

1. Register at https://tria.ge/ (free accounts see the public corpus).
2. Open **Profile → API key** and copy it.
3. `export TRIAGE_API_KEY=<your-key>`, or paste it into `scripts/setup.sh` when prompted.

## Auth

Sent as `Authorization: Bearer <key>`. Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

hash, Triage sample id

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `report <sample-id>` | `GET /v0/samples/{id}/overview` | behavioural overview: processes, network, signatures, config |
| `profile <sample-id>` | `GET /v0/samples/{id}/profile` | static profile |
| `search <hash>` | `POST /v0/search` with `{"query":"sha256:<hash>"}` | find reports for a hash |

## Rate limits

Per-account quotas; some report sections are tier-gated. Search before report when unsure the sample exists.

## What is deliberately not exposed

Triage accepts sample submission (`POST /v0/samples`) and re-analysis. Neither is wired: automated detonation of attacker files is a sandbox operation with its own containment requirements.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** (empirical). Downgrade to **C3** for evasive samples with thin reports and for reports older than the infrastructure they describe.

## Common pitfalls

- One report = one run in one environment. Evasive samples return near-empty reports.
- Triage's score tracks its own signature set, not actor intent.
- Extracted C2 endpoints are the strongest pivot — but confirm them elsewhere before publishing infrastructure claims.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-triage/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
