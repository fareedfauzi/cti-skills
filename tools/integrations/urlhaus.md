# URLhaus (abuse.ch)

**Skill:** [`/lookup-urlhaus`](../../skills/lookup-urlhaus/SKILL.md) · **CLI:** `tools/clis/urlhaus.py` (stdlib, no install) · **Home:** https://urlhaus.abuse.ch/

## What it gives you

Malware-distribution URLs with online/offline status and payload hashes. Answers "is this URL serving a payload right now".

## Getting a key

1. Use the same abuse.ch **Auth-Key** as ThreatFox (https://auth.abuse.ch/).
2. `export ABUSECH_AUTH_KEY=<your-key>` — one value for ThreatFox, URLhaus, MalwareBazaar and YARAify.

## Auth

Sent as the `Auth-Key` request header. Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

URL, host/IP, hash (payload SHA-256)

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `url <url>` | `POST /v1/url/` | status, threat type, tags, payloads |
| `host <host|ip>` | `POST /v1/host/` | every URL the host serves |
| `payload <sha256>` | `POST /v1/payload/` | URLs that delivered a payload |
| `tag <tag>` | `POST /v1/tag/` | URLs carrying a tag |

## Rate limits

Shared abuse.ch Auth-Key quota; host/tag return lists, so use `--limit`.

## What is deliberately not exposed

URL submission and takedown requests exist upstream. Neither is wired here — a takedown is a legal/operational action, not an agent step.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2**. Downgrade to **C3** for `offline` records older than 30 days and for host-level hits on shared/CDN infrastructure.

## Common pitfalls

- `url_status: online` is a point-in-time observation — recheck before writing "currently serving".
- Compromised legitimate sites appear constantly; the payload is malicious, the site owner usually is not.
- CDN/cloud IP hits mean one tenant abused an edge, not that the provider is malicious.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-urlhaus/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
