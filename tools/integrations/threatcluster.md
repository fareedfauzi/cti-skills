# ThreatCluster

**Skill:** [`/lookup-threatcluster`](../../skills/lookup-threatcluster/SKILL.md) · **CLI:** `tools/clis/threatcluster.py` (stdlib, no install) · **Home:** https://threatcluster.io/

## What it gives you

Reverse lookup answering "which clusters or campaigns already mention this indicator".

## Getting a key

1. Create an account at https://threatcluster.io/api and generate a key.
2. `export THREATCLUSTER_API_KEY=<your-key>`.

## Auth

Sent as the `X-API-Key` request header. Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

IP, domain, hash, URL

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `lookup <value>` | `GET /api/public/v1/iocs/lookup` | clusters mentioning the indicator (1 credit) |
| `me` | `GET /api/public/v1/me` | plan, scopes, remaining credits (free) |

## Rate limits

1 credit per lookup; Free ≈ 100 credits/day. Free keys see a **7-day window** — older records return HTTP 403 `lookback_exceeded`.

## What is deliberately not exposed

Key management and plan changes happen in the dashboard, not here.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** that reporting exists; **C3** for any inference that indicators in one cluster share an operator.

## Common pitfalls

- Co-reporting is not common control.
- HTTP 403 `lookback_exceeded` is an entitlement message — do not retry in a loop.
- Cluster entity lists are pivot seeds, not verified infrastructure.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-threatcluster/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
