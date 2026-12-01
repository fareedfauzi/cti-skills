# Kaspersky Threat Intelligence Portal (OpenTIP)

**Skill:** [`/lookup-kaspersky-tip`](../../skills/lookup-kaspersky-tip/SKILL.md) · **CLI:** `tools/clis/kaspersky-tip.py` (stdlib, no install) · **Home:** https://opentip.kaspersky.com/

## What it gives you

Kaspersky's independent verdict plus related objects, TTPs and actor associations. Strongest on Russian/CIS and non-Western families.

## Getting a key

1. Sign in to https://opentip.kaspersky.com/ with a Kaspersky account (free for researchers).
2. Open **Profile → API key** and generate one.
3. `export KASPERSKY_TIP_API_KEY=<your-key>`.

## Auth

Sent as `Authorization: Bearer <key>`. Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

hash, IP, domain, URL

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `lookup <value> --type hash` | `GET /api/hash/{hash}` | verdict, detections, related objects, TTPs, actors |
| `lookup <value> --type ip` | `GET /api/ip/{ip}` | verdict, WHOIS, files accessed, TTPs |
| `lookup <value> --type domain` | `GET /api/domain/{domain}` | verdict, WHOIS, accessed/downloaded files, TTPs |
| `lookup <value> --type url` | `GET /api/url/{quoted-url}` | verdict, files downloaded, TTPs |
| `search <keyword>` | `POST /api/search` | TIP reporting search |

## Rate limits

Per-key request quotas; each call requests a bounded `sections` list and `count` (default 20). Start with `Zone` + `RelatedObjects`.

## What is deliberately not exposed

OpenTIP exposes sample lookup/submission in the UI. Only read endpoints are wired.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2**. Actor/TTP associations are Kaspersky analytical judgement — **C3** unless a second vendor corroborates.

## Common pitfalls

- `Grey Zone` / no verdict means no opinion, not benign.
- `RelatedObjects` can include shared benign infrastructure — filter before clustering.
- Do not present an `Actors` link as attribution without corroboration.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-kaspersky-tip/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
