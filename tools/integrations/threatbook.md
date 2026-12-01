# ThreatBook (微步在线)

**Skill:** [`/lookup-threatbook`](../../skills/lookup-threatbook/SKILL.md) · **CLI:** `tools/clis/threatbook.py` (stdlib, no install) · **Home:** https://x.threatbook.com/

## What it gives you

Chinese-vendor judgement on IPs and domains with tags, ports/banners, certificates and CN-hosted coverage.

## Getting a key

1. Register at https://x.threatbook.com/ and open **个人中心 → API 管理** for a community key.
2. `export THREATBOOK_API_KEY=<your-key>`.

## Auth

Sent as the `apikey` query parameter, together with `resource` (redacted in output). Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

IP, domain

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `ip <ip>` | `POST /v1/community/ip` | judgement, tags, ports/banners, ASN |
| `domain <domain>` | `POST /v1/community/domain` | judgement, tags, resolution history |

## Rate limits

Community keys get a small daily allowance (low tens of requests). Treat as corroboration, not batch enrichment.

## What is deliberately not exposed

ThreatBook has scene/sample submission APIs. Only community read endpoints are wired.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** for well-covered indicators; **C3** on thin context or single-source records.

## Common pitfalls

- `unknown` is the usual answer for uncatalogued indicators — not a benign verdict.
- Tags use ThreatBook's taxonomy; map before pasting into a report.
- Cite the underlying sources in `intelligences` where possible.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-threatbook/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
