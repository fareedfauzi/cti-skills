# Netlas.io

**Skill:** [`/lookup-netlas`](../../skills/lookup-netlas/SKILL.md) · **CLI:** `tools/clis/netlas.py` (stdlib, no install) · **Home:** https://netlas.io/

## What it gives you

Response, DNS and certificate datasets with a usable free tier — good for certificate and JARM pivots.

## Getting a key

1. Register at https://app.netlas.io/ (generous free tier).
2. Open **Profile → API keys** and create one.
3. `export NETLAS_API_KEY=<your-key>`.

## Auth

Sent as `Authorization: Bearer <key>`. Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

IP, domain, certificate (SHA-256), search query

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `search <query>` | `GET /api/responses/?q=…` | response-dataset search |
| `ip <ip>` | `GET /api/responses/?q=ip:"…"` | responses for an IP |
| `domain <domain>` | `GET /api/responses/?q=domain:"…"` | responses for a domain |
| `cert <sha256>` | `GET /api/responses/?q=certificate.sha256:"…"` | hosts presenting a certificate |

## Rate limits

Free tier: limited daily queries and a per-query result cap. Each page counts as a request.

## What is deliberately not exposed

Netlas offers host refresh and scanning. Not wired.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** for the observation; **C3** for clustering inferences.

## Common pitfalls

- JARM/JA4 group software, not actors — require a second dimension.
- Datasets are separate; a response-dataset miss does not mean no certificate record exists.
- Free-tier totals are indicative only.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-netlas/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
