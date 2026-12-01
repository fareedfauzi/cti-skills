# Driftnet

**Skill:** [`/lookup-driftnet`](../../skills/lookup-driftnet/SKILL.md) · **CLI:** `tools/clis/driftnet.py` (stdlib, no install) · **Home:** https://driftnet.io/

## What it gives you

Fingerprint datasets — favicons, JARM, JA4/JA4T, banners, certificates, reverse WHOIS/DNS — for infrastructure pivoting.

## Getting a key

1. Register at https://driftnet.io/ and copy the API token from your account page.
2. `export DRIFTNET_API_TOKEN=<your-token>`.

## Auth

Sent as `Authorization: Bearer <token>`. Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

IP, domain, certificate, favicon hash, JARM, JA4, banner text

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `query protocols <expr>` | `GET /v1/scan/protocols` | protocol banners |
| `query protocol_body <expr>` | `GET /v1/scan/protocols/body` | protocol body content |
| `query favicons <hash> --type murmur3` | `GET /v1/scan/favicons` | favicon pivots |
| `query jarm|ja4|ja4t <hash>` | `GET /v1/scan/jarm`, `/scan/ja4scan`, `/scan/ja4tscan` | TLS fingerprint pivots |
| `query domains|fdns|mx|txt|rdns <value>` | `GET /v1/scan/domains`, `/v1/domain/*` | DNS datasets |
| `query domain_whois|ip_whois|ip_pwhois|routes <value>` | `GET /v1/domain/whois`, `/v1/ip/*` | WHOIS and routing history |
| `query ct <value>` | `GET /v1/ct/log` | certificate transparency |
| `query domain_reverse|ip_reverse <phrase>` | `GET /v1/domain/reverse`, `/v1/ip/reverse` | phrase search over reverse records |

## Rate limits

Credit-based per query; history datasets are heavier than fingerprint lookups. Paging beyond page 3 is rarely worth the cost.

## What is deliberately not exposed

Driftnet offers on-demand scan, monitors and mutations. Not wired.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** for "these hosts share this fingerprint"; **C3** for cluster-attribution claims.

## Common pitfalls

- A shared fingerprint proves shared software, not shared actor.
- Require two independent dimensions before calling something a cluster.
- Reverse-WHOIS hits on privacy-protected registrations collapse to the registrar — filter them.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-driftnet/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
