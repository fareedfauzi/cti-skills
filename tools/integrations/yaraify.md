# YARAify (abuse.ch)

**Skill:** [`/lookup-yaraify`](../../skills/lookup-yaraify/SKILL.md) · **CLI:** `tools/clis/yaraify.py` (stdlib, no install) · **Home:** https://yaraify.abuse.ch/

## What it gives you

Which community YARA rules match a hash, plus the rule source — detection-coverage checking before you write a rule.

## Getting a key

1. Same abuse.ch **Auth-Key** (https://auth.abuse.ch/).
2. `export ABUSECH_AUTH_KEY=<your-key>`.

## Auth

Sent as the `Auth-Key` request header. Keys are read from the environment only — never passed as arguments, and redacted in `--dry-run` output and error text.

## Supported indicators

hash, imphash, YARA rule name, ClamAV signature

## Endpoints used

| CLI verb | Endpoint | Returns |
|---|---|---|
| `hash <hash>` | `POST /api/v1/` with `{"query":"lookup_hash"}` | rules matching a hash |
| `imphash <imphash>` | `{"query":"lookup_imphash"}` | samples sharing an imphash |
| `rule <name>` | `{"query":"get_yara_rule"}` | rule source and metadata |
| `clamav <sig>` | `{"query":"lookup_clamav"}` | samples matching a ClamAV signature |

## Rate limits

Shared abuse.ch Auth-Key quota. `imphash` can return many samples — prefer `hash` or `rule` first.

## What is deliberately not exposed

YARAify accepts rule uploads and file scans upstream. Neither is wired: rule publication is a reviewed act, and detonation belongs in a sandbox.

This pack's integration rule: a lookup CLI reads. Anything that creates, submits, scans, publishes or deletes is a human decision and stays in the vendor UI.

## Admiralty defaults

**B2** for rule provenance; **C3** for any claim that a community rule correctly identifies a family without reading its logic.

## Common pitfalls

- A matching rule proves someone wrote it, not that it is correct — read the strings and condition.
- Generic rules (`IsPE`, PDB artefacts, packer stubs) fire on huge benign populations.
- Do not promote a community rule to production without a benign-corpus test.

## See also

- `tools/REGISTRY.md` — the full integration catalogue
- `skills/lookup-yaraify/SKILL.md` — the agent-facing skill
- `scripts/setup.sh` — records the key for you
