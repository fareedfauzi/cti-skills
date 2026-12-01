# MalShare

**Skill:** [`/lookup-malshare`](../../skills/lookup-malshare/SKILL.md) · **CLI:** `tools/clis/malshare.py` (stdlib, no install) · **Home:** https://malshare.com/

## What it gives you

Free malware-repository availability check: does this hash exist here, and what is its metadata.

## Getting a key

1. Register at https://malshare.com/ and copy the API key from your profile.
2. `export MALSHARE_API_KEY=<your-key>`.

## Auth

Sent as the `api_key` query parameter (redacted in output). Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

hash (md5/sha1/sha256), search query

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `details <hash>` | `GET /api.php?action=details` | sample metadata |
| `search <query>` | `GET /api.php?action=search` | metadata search |
| `types` | `GET /api.php?action=gettypes` | supported file types |
| `feed` | `GET /api.php?action=getlist` | recent additions |

## Rate limits

Free-tier keys are rate limited to a few requests per minute; the recent feed regenerates periodically. Cache locally.

## What is deliberately not exposed

MalShare offers `getfile` (download), `upload` and `add_url`. **None is wired** — this is the strictest write boundary in the pack.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** for existence and file identity; **C3** for anything derived from uploader-supplied metadata.

## Common pitfalls

- Slower ingestion than commercial repositories — a miss means "not here".
- Uploader file names are untrusted strings.
- Never download a sample onto an analysis host.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-malshare/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
