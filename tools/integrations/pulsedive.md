# Pulsedive

**Skill:** [`/lookup-pulsedive`](../../skills/lookup-pulsedive/SKILL.md) · **CLI:** `tools/clis/pulsedive.py` (stdlib, no install) · **Home:** https://pulsedive.com/

## What it gives you

Risk-scored indicators with the named risk factors behind the score, plus threat and feed associations.

## Getting a key

1. Create a free account at https://pulsedive.com/register.
2. Copy the API key from https://pulsedive.com/api/.
3. `export PULSEDIVE_API_KEY=<your-key>` (optional on the free tier, strongly recommended).

## Auth

Sent as the `key` query parameter (the CLI redacts it in output). Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

IP, domain, URL, hash

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `indicator <value>` | `GET /api/info.php` | risk score, risk factors, threats, feeds, attributes |
| `indicator <value> --lazy` | `GET /api/info.php?lazy=1` | cached appraisal only (cheapest) |
| `explore <query>` | `GET /api/explore.php` | search indicators/threats |
| `threat <name>` | `GET /api/threat.php` | threat profile |

## Rate limits

Anonymous calls are throttled hard; keyed calls have per-day limits. Use `--lazy` inside loops.

## What is deliberately not exposed

Pulsedive supports indicator submission and forced re-appraisal. Neither is wired — an appraisal request is a public act with quota cost.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** for the feed provenance, **C2/C3** for the aggregate risk score. Cite the named feed, not "Pulsedive says high".

## Common pitfalls

- Risk factors aggregate from feeds — one listing can produce `high`.
- `threats[]` are clusters, not attribution.
- `retired: true` is a useful negative result; record it with a date.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-pulsedive/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
