# DNSDumpster

**Skill:** [`/lookup-dnsdumpster`](../../skills/lookup-dnsdumpster/SKILL.md) · **CLI:** `tools/clis/dnsdumpster.py` (stdlib, no install) · **Home:** https://dnsdumpster.com/

## What it gives you

Fast domain DNS footprint: record set, network map and banner data for resolved hosts.

## Getting a key

1. Subscribe to the DNSDumpster API at https://dnsdumpster.com/ (paid, with a free trial tier).
2. `export DNSDUMPSTER_API_KEY=<your-key>`.

## Auth

Sent as the `X-API-Key` request header. Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

domain, CIDR

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `domain <domain>` | `GET /domain/{domain}` | DNS records, network map, banners |
| `banners <cidr>` | `GET /banners/{cidr}` | banner dataset for a block |

## Rate limits

**1 request per 2 seconds** — the CLI enforces a 2-second minimum interval process-wide. Do not parallelise.

## What is deliberately not exposed

DNSDumpster's enumeration triggers and scanner endpoints are not wired; this CLI reads stored datasets only.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** for the record set; **C3** if used as evidence of current resolution without a live check.

## Common pitfalls

- The dataset can be a snapshot, not live DNS.
- Historically-resolved hosts may be dead but still useful pivots.
- MX/TXT records usually belong to a mail or verification provider, not the domain owner.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-dnsdumpster/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
