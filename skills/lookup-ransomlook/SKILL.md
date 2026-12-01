---
name: lookup-ransomlook
description: Use when you need ransomware-ecosystem context — RansomLook tracks group profiles, leak-site posts, victims, actors and attributed crypto addresses. Use it to check group activity or match a victim claim. Retrieval only.
metadata:
  version: 1.0.0
  tags: [lookup, ransomware, leak-site]
  api: ransomlook
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-ransomlook

Query **RansomLook** — a tracker of ransomware groups, their leak sites, posted victims, actors and cryptocurrency addresses. Keyless by default.

Retrieval only: read endpoints only.

## When to invoke

- A victim name is claimed by a group and you need to check the claim
- You need group activity (posts in the last N days) for a sector or region
- You want attributed crypto addresses for a group
- `/ransomware-ecosystem`, `/threat-actor-profiling` needs group context

## Prerequisites

None — the public API is keyless. Set `RANSOMLOOK_API_KEY` only if the maintainers issued you one; the CLI sends it as an `Authorization` header when present.

## How to invoke

```bash
# Group profile: description, links, victim list
python3 tools/clis/ransomlook.py group lockbit

# Actor profile (person/alias behind a group)
python3 tools/clis/ransomlook.py actor <actor-name>

# Attributed crypto addresses
python3 tools/clis/ransomlook.py crypto <group>

# Recent leak-site posts
python3 tools/clis/ransomlook.py posts --days 7

# Free-text search across groups, posts and actors
python3 tools/clis/ransomlook.py search 'acme corp'

# Bulk reference export (groups, posts, actors)
python3 tools/clis/ransomlook.py export --db groups
```

`--dry-run` shows the request without sending.

## Reading the response

| Field | Why it matters |
|---|---|
| `group.name` / `aliases` | Naming is fragmented across vendors — capture aliases, not just one name. |
| `group.meta` | Description, first/last seen, whether the group is active. |
| `posts[]` with `post_title`, `discovered`, `description` | The victim claims and their publication dates. |
| `locations[]` | Leak-site URLs (often `.onion`). Never fetch these from a corporate network. |
| `crypto[]` | Attributed addresses — use for payment-flow tracing, not attribution on their own. |
| `actor` links | Individuals/aliases linked to a group. |

## Interpretation rules

- **A leak-site post is an unverified claim by a criminal group.** Groups inflate, recycle and fabricate victims. Treat `posts` as allegation, and check the victim's own disclosure before repeating it.
- Group rebranding is constant (LockBit → LockBit Black → affiliates). Always record aliases and the access date.
- `discovered` is when RansomLook saw the post, not when the intrusion happened — do not date an incident from it.
- Crypto addresses link payment infrastructure, not people.
- Never open leak-site locations from a production host or a host with corporate credentials.

## Response format

```yaml
source: ransomlook
query: <group|actor|crypto|posts|search|export>
query_time: <ISO8601>
group:
  name: <name>
  aliases: [<names>]
  first_seen: <date>
  last_seen: <date>
  active: <true|false>
posts:
  - title: <victim>
    discovered: <date>
    description: <text>
    link: <url, do not fetch>
crypto: [<addresses>]
```

## Rate limits

The public site API is unmetered but not built for bulk crawling. `export --db` is the right way to pull reference data; `posts --days` at 30 or less keeps responses reasonable.

## Source reliability (Admiralty default)

**B2** that a post exists at a given time (direct observation of the leak site). **D1–D2** for the *content* of a claim — a criminal group's assertion about a victim is by definition an interested party with no track record of truthfulness.

## Related skills

- `/lookup-ransomwarelive` — independent leak-site tracker; divergence between the two is informative
- `/ransomware-ecosystem`, `/threat-actor-profiling` — context and profiling
- `/darkweb-collection` — collection discipline for leak-site material
- `/source-assessment` — grade the claim, not just the source

## See also

- Integration setup: `tools/integrations/ransomlook.md`
- CLI: `tools/clis/ransomlook.py`
- Site: https://www.ransomlook.io/
