# FOFA

**Skill:** [`/lookup-fofa`](../../skills/lookup-fofa/SKILL.md) · **CLI:** `tools/clis/fofa.py` (stdlib, no install) · **Home:** https://fofa.info/

## What it gives you

Internet-wide asset search with favicon hashes, certificate fields, JARM/ja3s and body/header strings.

## Getting a key

1. Register at https://fofa.info/ and open **Personal → API key**.
2. Paid tiers are needed for meaningful result counts; the free tier is useful for validating a query.
3. `export FOFA_API_KEY=<your-key>` (an `email:key` credential string also works).

## Auth

Sent as the `key` query parameter (redacted in output). Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

search query (its own query language)

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `search <query>` | `GET /api/v1/search/all?qbase64=…` | asset search; queries are base64-encoded automatically |
| `my` | `GET /api/v1/info/my` | account quota and remaining credits |

## Rate limits

Credit-based per query with a monthly pool; `--size` caps results per page (max 100). Check `my` before a mining session.

## What is deliberately not exposed

FOFA has scan/refresh endpoints. None is wired — triggering a scan of third-party hosts is an active operation.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** for the observation; **C3** for infrastructure-attribution inferences until cross-engine confirmed.

## Common pitfalls

- Default panels and default certificates are shared by thousands of benign installs.
- Free-tier result truncation can look like "nothing exists".
- Queries leave your environment (base64 is encoding, not encryption) — no customer data in queries.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-fofa/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
