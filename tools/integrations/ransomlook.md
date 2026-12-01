# RansomLook

**Skill:** [`/lookup-ransomlook`](../../skills/lookup-ransomlook/SKILL.md) · **CLI:** `tools/clis/ransomlook.py` (stdlib, no install) · **Home:** https://www.ransomlook.io/

## What it gives you

Ransomware group profiles, leak-site posts, victims, actors and attributed crypto addresses.

## Getting a key

1. No key is needed for the public API.
2. If the maintainers issue you a key, `export RANSOMLOOK_API_KEY=<your-key>` and the CLI will send it as an `Authorization` header.

## Auth

Sent as optional `Authorization` header (only when a key is configured). Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

victim, group, actor

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `group <name>` | `GET /api/group/{name}` | group profile: description, links, victims |
| `actor <name>` | `GET /api/actor/{name}` | actor profile |
| `crypto <group>` | `GET /api/crypto/{group}` | attributed crypto addresses |
| `posts --days N` | `GET /api/posts?days=N` | recent leak-site posts |
| `search <query>` | `GET /api/search?query=…` | search groups/posts/actors |
| `export --db <table>` | `GET /api/export/{db}` | bulk reference export |

## Rate limits

Unmetered but not built for crawling. `export --db` is the right way to pull reference data; keep `posts --days` at 30 or less.

## What is deliberately not exposed

No write surface is used. Do not fetch leak-site `.onion` locations from a corporate network.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** that a post exists; **D1–D2** for the content of a victim claim — an interested party with no record of truthfulness.

## Common pitfalls

- A leak-site post is an unverified criminal claim; groups inflate and recycle victims.
- Group rebranding is constant — record aliases and the access date.
- `discovered` is when RansomLook saw the post, not when the intrusion happened.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-ransomlook/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
