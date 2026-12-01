# Validin

**Skill:** [`/lookup-validin`](../../skills/lookup-validin/SKILL.md) · **CLI:** `tools/clis/validin.py` (stdlib, no install) · **Home:** https://app.validin.com/

## What it gives you

Historical DNS, certificate, WHOIS and crawl records with pivots — the timeline that current-DNS tools miss.

## Getting a key

1. Register at https://app.validin.com/ (free tier available).
2. Open **Settings → API key**.
3. `export VALIDIN_API_KEY=<your-key>`.

## Auth

Sent as `Authorization: Bearer <key>`. Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

domain, IP, hash, certificate, threat group

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `domain --kind reputation` | `GET /api/axon/domain/reputation/quick/{d}` | quick reputation view |
| `domain --kind dns-history` | `GET /api/axon/domain/dns/history/{d}` | historical DNS |
| `domain --kind subdomains` | `GET /api/axon/domain/subdomains/{d}` | known subdomains |
| `domain --kind certificates` | `GET /api/axon/domain/certificates/{d}` | certificate history |
| `domain --kind registration-history` | `GET /api/axon/domain/registration/history/{d}` | registrar/WHOIS churn |
| `domain|ip|hash --kind pivots` | `GET /api/axon/{type}/pivots/{v}` | pivot set |
| `ip --kind dns-history` | `GET /api/axon/ip/dns/history/{ip}` | IP resolution history |
| `group <name>` | `GET /api/threat/group/{name}/summary` | threat-group summary and indicators |

## Rate limits

Credit-based per endpoint. History endpoints return many records — start with `reputation` or `pivots`.

## What is deliberately not exposed

Validin can trigger crawls/scans upstream. This CLI only performs allowlisted GETs.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** for records (passive observation). **C3** when a claim rests on a shared certificate, a recycled IP, or an unfiltered pivot set.

## Common pitfalls

- Historical records include parking, sinkholes and legitimately recycled IPs.
- Shared certificates (Cloudflare, cPanel, LE defaults) prove nothing.
- Missing dimension ≠ absence of infrastructure.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-validin/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
