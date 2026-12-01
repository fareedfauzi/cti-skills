# ZoomEye

**Skill:** [`/lookup-zoomeye`](../../skills/lookup-zoomeye/SKILL.md) · **CLI:** `tools/clis/zoomeye.py` (stdlib, no install) · **Home:** https://www.zoomeye.ai/

## What it gives you

Cyberspace host/service search from a second non-Western engine, with good APAC coverage.

## Getting a key

1. Register at https://www.zoomeye.ai/ and open **Personal Center → API key**.
2. `export ZOOMEYE_API_KEY=<your-key>`.

## Auth

Sent as the `API-KEY` request header. Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

IP, domain, search query

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `search <query>` | `POST /v2/search` | cyberspace search with ZoomEye syntax |
| `ip <ip>` | `POST /v2/search` with `ip="…"` | services observed on the IP |
| `domain <domain>` | `POST /v2/search` with `site="…"` | hosts under the domain |

## Rate limits

Free tier: limited monthly result quota. Paid tiers raise result counts and rate.

## What is deliberately not exposed

ZoomEye has scan-related endpoints upstream. None is wired.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** for the observation; **C3** for attribution. Cross-engine agreement upgrades the existence claim.

## Common pitfalls

- Crawl cadence differs from Shodan's — disagreement usually means one crawled before a change.
- Honeypots are present; a suspiciously perfect C2 match deserves suspicion.
- Free-tier truncation hides the real population size.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-zoomeye/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
