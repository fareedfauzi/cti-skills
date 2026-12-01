---
name: lookup-commoncrawl-wayback
description: Use when you need what a URL or host served in the past — Common Crawl index records and Wayback Machine captures, to date a defacement, recover a taken-down phishing page, or find payload paths no longer live. No API key required.
metadata:
  version: 1.0.0
  tags: [lookup, web-archive, osint]
  api: commoncrawl-wayback
  default_source_reliability: B
  default_information_credibility: 2
---

# lookup-commoncrawl-wayback

Two free web-archive corpora behind one CLI, because the analyst question is the same — *what did this host serve, and when*:

- **Common Crawl** — the full crawled corpus index; good for phishing-kit fingerprints and for paths the live site no longer exposes.
- **Wayback Machine** — per-URL capture history; good for dating a change and recovering a taken-down page.

Both are public and need **no API key**. Retrieval only: no capture requests (Save Page Now), no WARC downloads.

## When to invoke

- A phishing page is down and you need its content or its payload path
- You want to date when a page changed (defacement, kit swap, takedown)
- You need a URL's capture list to cite an archived copy
- `/url-investigation`, `/domain-investigation` needs historical content evidence

## How to invoke

```bash
# Which Common Crawl collection is current
python3 tools/clis/commoncrawl-wayback.py cc-collections

# Common Crawl index lookup (latest collection resolved automatically)
python3 tools/clis/commoncrawl-wayback.py cc-index 'bad.example/*'
python3 tools/clis/commoncrawl-wayback.py cc-index '*.bad.example' --limit 100
python3 tools/clis/commoncrawl-wayback.py cc-index 'bad.example/login.php' --index CC-MAIN-2024-51

# Wayback captures for one URL, with date bounds
python3 tools/clis/commoncrawl-wayback.py wayback 'http://bad.example/login.php'
python3 tools/clis/commoncrawl-wayback.py wayback bad.example --from 20240101 --to 20240630 --limit 100

# Closest snapshot to now
python3 tools/clis/commoncrawl-wayback.py available 'http://bad.example/'
```

`--dry-run` shows the request without sending (useful to capture the exact CDX query for a citation).

## Reading the response

| Field | Why it matters |
|---|---|
| `captures[]` with `timestamp` | The capture timeline. Timestamps are UTC `YYYYMMDDhhmmss`. |
| `original` | The URL as captured (may include campaign-specific paths). |
| `statuscode` / `mimetype` | Whether the capture was a real page or an error/redirect. |
| `digest` | Content hash — two captures with the same digest are byte-identical, so a digest change marks a content change. |
| Common Crawl `url` / `filename` / `offset` / `length` | WARC coordinates if you later need the raw record. |
| `available.url` / `timestamp` | The nearest snapshot, for a quick citation. |

## Interpretation rules

- Captures prove **what the archive saw**, not what every visitor saw. Kit operators gate by user-agent, geo and referrer, so the archived copy may be the benign decoy.
- `collapse=digest` (applied by this CLI) returns one capture per unique content — do not read it as "only one capture existed".
- Absence from Common Crawl is common for low-traffic or robots-blocked hosts. Try Wayback before concluding nothing is archived.
- Do not fetch the archived payload binary; record the path and hash instead.

## Response format

```yaml
source: commoncrawl-wayback
query: <cc-index|wayback|available>
target: <url or pattern>
query_time: <ISO8601>
collection: <CC-MAIN-YYYY-WW>       # cc-index only
captures:
  - timestamp: <YYYYMMDDhhmmss>
    original: <url>
    statuscode: <code>
    mimetype: <type>
    digest: <hash>
```

## Rate limits

Neither service requires a key; both ask for politeness. Internet Archive's CDX endpoint is rate limited and will return 429 under load — back off rather than retrying immediately, and keep `--limit` modest (the CLI caps at 500).

## Source reliability (Admiralty default)

**B2** for "this content was served at this timestamp" — it is an empirical capture. Grade **C3** when inferring operator intent, since archived copies can be the benign branch of a cloaked page.

## Related skills

- `/lookup-urlhaus` — is the URL a known payload host
- `/lookup-validin`, `/lookup-silentpush` — DNS history that goes with the content history
- `/lookup-urlscan` — live DOM/screenshot capture for comparison
- `/url-investigation`, `/domain-investigation`, `/osint-methodology`

## See also

- Integration setup: `tools/integrations/commoncrawl-wayback.md`
- CLI: `tools/clis/commoncrawl-wayback.py`
- Index API: https://index.commoncrawl.org/
- CDX API: https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server
