# ThreatFox (abuse.ch)

**Skill:** [`/lookup-threatfox`](../../skills/lookup-threatfox/SKILL.md) · **CLI:** `tools/clis/threatfox.py` (stdlib, no install) · **Home:** https://threatfox.abuse.ch/

## What it gives you

C2 and payload-delivery IOCs with malware family labels. Answers "which family uses this domain" faster than any aggregator.

## Getting a key

1. Create a free account at https://auth.abuse.ch/ (one account covers ThreatFox, URLhaus, MalwareBazaar and YARAify).
2. Copy the **Auth-Key** from your profile page.
3. Export it once: `export ABUSECH_AUTH_KEY=<your-key>`. The same value serves all four abuse.ch CLIs.

## Auth

Sent as the `Auth-Key` request header (never a query string, never argv). Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

IP, domain, URL, hash (md5/sha1/sha256)

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `ioc <value>` | `POST /api/v1/` with `{"query":"search_ioc"}` | all records for one indicator |
| `malware <family>` | `{"query":"malwareinfo"}` | every IOC for a family label |
| `tag <tag>` | `{"query":"taginfo"}` | IOCs carrying a tag |
| `recent --days N` | `{"query":"get_iocs","days":N}` | recent additions (1–365 days) |
| `malware-list` | `{"query":"malware_list"}` | family catalogue |

## Rate limits

Shared per-key quota across all abuse.ch services. Narrow queries only — `ioc` before `malware`.

## What is deliberately not exposed

ThreatFox accepts IOC submissions, but this CLI has no submit/report verb. Contribution belongs in the web UI where the submitter can review the quarantine rules.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2**. Downgrade to **C3** when `confidence_level < 50`, on single-submitter records, or when `last_seen` is older than 30 days.

## Common pitfalls

- `query_status: no_result` means "not in ThreatFox", not "benign".
- `last_seen` is a sighting, not a liveness check — confirm with a scan engine.
- `ip:port` IOCs carry the port as part of the indicator; do not report the IP alone.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-threatfox/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
