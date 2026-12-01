# Common Crawl + Wayback Machine

**Skill:** [`/lookup-commoncrawl-wayback`](../../skills/lookup-commoncrawl-wayback/SKILL.md) · **CLI:** `tools/clis/commoncrawl-wayback.py` (stdlib, no install) · **Home:** https://index.commoncrawl.org/

## What it gives you

What a URL or host served in the past — Common Crawl index rows and Wayback capture history, no key needed.

## Getting a key

1. **No key required.** Both corpora are public.
2. Internet Archive asks for politeness rather than credentials — keep concurrency at one and respect 429 responses.

## Auth

Sent as a descriptive `User-Agent` (set by the CLI). Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

URL, domain

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `cc-collections` | `GET https://index.commoncrawl.org/collinfo.json` | available collections |
| `cc-index <pattern>` | `GET https://index.commoncrawl.org/{index}-index` | Common Crawl index rows |
| `wayback <url>` | `GET https://web.archive.org/cdx/search/cdx` | capture history |
| `available <url>` | `GET https://archive.org/wayback/available` | closest snapshot |

## Rate limits

No key, but Internet Archive rate limits the CDX endpoint and returns 429 under load. The CLI caps `--limit` at 500.

## What is deliberately not exposed

Wayback's **Save Page Now** and any capture trigger are not wired — making the archive fetch attacker infrastructure from your account is an active, attributable act.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** for "this content was served at this timestamp". **C3** when inferring intent, because archived copies may be the benign branch of a cloaked page.

## Common pitfalls

- Captures show what the archive saw, not what every visitor saw.
- `collapse=digest` returns one capture per unique content — not the capture count.
- Low-traffic or robots-blocked hosts often have no Common Crawl records.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-commoncrawl-wayback/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
