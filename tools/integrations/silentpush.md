# Silent Push

**Skill:** [`/lookup-silentpush`](../../skills/lookup-silentpush/SKILL.md) · **CLI:** `tools/clis/silentpush.py` (stdlib, no install) · **Home:** https://www.silentpush.com/

## What it gives you

Historical scan, passive-DNS and WHOIS enrichment for domains and IPs, plus lookalike hunting.

## Getting a key

1. Request a free Community Edition key at https://www.silentpush.com/community-edition/.
2. `export SILENT_PUSH_API_KEY=<your-key>`.

## Auth

Sent as the `X-API-KEY` request header. Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

domain, IPv4, IPv6

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `enrich <type> <value>` | `GET /api/v1/merge-api/explore/enrich/{type}/{value}` | enrichment record |
| `domaininfo <domain>` | `GET /api/v1/merge-api/explore/domain/domaininfo/{domain}` | WHOIS, NS, first/last seen |
| `padns <type> <value>` | `GET /api/v1/merge-api/explore/padns/lookup/query/{type}/{value}` | passive DNS by record type |
| `search <query>` | `GET /api/v1/merge-api/explore/domain/search` | domain search |

## Rate limits

Free tier: modest daily credit allowance. `search` and repeated `padns any` calls burn it fastest.

## What is deliberately not exposed

Silent Push offers live scan, screenshot-on-demand, monitor creation and submission. None is wired — those are active operations requiring authorisation.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** for historical observation records; **C3** when the claim rests on registration churn or name similarity alone.

## Common pitfalls

- Parked/sinkholed/recycled infrastructure is common — never date an incident from `first_seen`.
- Name similarity is a lead, not a finding.
- Passive DNS cannot see behind a CDN.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-silentpush/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
