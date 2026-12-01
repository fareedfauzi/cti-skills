---
name: indicator-classification
description: Use when a block of text, a spreadsheet column, or a pasted value needs to be turned into clean, typed indicators before any lookup — refang, defang, type, validate, de-duplicate and flag structural risk, entirely offline with no API key.
metadata:
  version: 1.0.0
  tags: [triage, indicators, normalization, offline]
  tradecraft: true
---

# indicator-classification

Turn raw, dirty indicator input into something an investigation can actually use: correct type, refanged form, defanged form for safe pasting, de-duplicated, and annotated with the structural risk signals that do not need a reputation call.

Everything here runs **offline**. No key, no network, no quota. That matters twice: it is free, and it is safe to run on material you would not send to a third party (victim data, internal hostnames, unreleased IOCs).

## When to invoke

- A user pastes a list of "IOCs" and at least half of them are not indicators
- A spreadsheet column or email body needs the indicators pulled out
- You are about to spend API quota and want to drop invalid/non-routable values first
- You need the defanged form of a value for a report or chat message
- Someone hands you a defanged value (`hxxp://evil[.]com`) and you need the real one for a lookup

## How to invoke

```bash
# Type + structural risk for each value (human-readable)
python3 tools/clis/indicator.py classify evil[.]com hxxp://bad[.]tk/login.php 1.2.3.4 <sha256>

# Machine-readable, for chaining
python3 tools/clis/indicator.py classify evil.com --json

# Extract every indicator from text (file, or stdin with - or no path)
python3 tools/clis/indicator.py extract report.txt
cat email_body.txt | python3 tools/clis/indicator.py extract --json

# De-duplicate one CSV column, refanging as it goes
python3 tools/clis/indicator.py split iocs.csv --column 2 --header --json

# Refang / defang a single value
python3 tools/clis/indicator.py refang 'hxxps://evil[.]com/a[.]exe'
python3 tools/clis/indicator.py defang 'http://evil.com/a.exe'

# Only the risk signals (no reputation, structural only)
python3 tools/clis/indicator.py risk secure-login.verify-account.tk
```

Exit codes: `0` success · `1` input error · `3` bad arguments. There is no exit `2` — nothing here needs a key.

## The type taxonomy

| Type | Shape | Notes |
|---|---|---|
| `ip` | IPv4/IPv6 literal | Validity checked with `ipaddress`; private/loopback/link-local/reserved are labelled, not rejected |
| `domain` | `label.label.tld` | Requires at least one dot; wildcard prefix recorded |
| `url` | scheme + authority | Host, port and payload extension are parsed out for you |
| `email` | `local@domain` | Pivot on the domain, not the local part |
| `hash` | 32/40/64/128 hex | Algorithm named in the output; uppercase flagged |
| `jarm` | 62 hex chars | TLS server fingerprint |
| `asn` | `AS12345` / `12345` | Number alone is ambiguous — keep the AS prefix when you can |
| `opaque` | base64-like token | Not routable: a session id, a JWT fragment, a random string |
| `unknown` | — | Explicitly *not* a recognised indicator shape |

`ip:port` is deliberately **not** a separate type: the port belongs to the indicator (`ioc_type: ip:port` in ThreatFox), so split it yourself and keep the pair together in your notes.

## Structural risk signals

The `risk` block reports signals that need no reputation lookup — and says so:

- frequently-abused TLD (`.tk .ml .ga .cf .gq .xyz .top .icu .buzz` …)
- free-hosting / dynamic-DNS parent (`duckdns.org`, `ngrok.io`, `pages.dev`, `trycloudflare.com` …)
- deep subdomain nesting (4+ labels)
- lure word in a label (`login`, `verify`, `secure`, `office365`, `docusign`, `wallet` …)
- long digit run, punycode label (homoglyph check), bare IP as host, over-long hostname
- URL-specific: plaintext `http`, non-standard port, payload extension (`.exe .hta .iso .lnk …`), over-long URL
- hash-specific: uppercase hex, md5-only identity

**These are leads, not verdicts.** `evil.tk` scoring `high` means "worth a lookup", not "malicious". A bank's `secure-login.` subdomain is legitimate. Never present a risk level as a reputation result.

## Rules of engagement

- **Classify before enriching.** Every provider you skip is quota you keep, and non-routable values (RFC1918, loopback, documentation ranges) return misleading "not found" results from reputation sources.
- **Always defang before output.** Reports, chat messages and tickets get `evil[.]com` / `http[:]//`, never a clickable link to attacker infrastructure.
- **Refang only inside the analysis.** Lookups need the live value; prose does not.
- **De-duplicate case-insensitively, but preserve the original spelling** in your notes — case often encodes a copy-paste error worth spotting.
- **Do not silently drop invalid values.** Report "n of m inputs were not indicators" and list them; a malformed IOC is often the interesting clue.
- **`extract` collapses hosts that already appear inside a captured URL** — the URL is the more specific artefact. Do not read that as data loss.

## Response format

```yaml
count: <n>
indicators:
  - input: <as given>
    refanged: <normalised, or null when unchanged>
    type: <ip|domain|url|email|hash|jarm|asn|opaque|unknown>
    defanged: <safe form>
    valid: <true|false>
    notes: [<human-readable facts>]
    risk:
      level: <none|elevated|high>
      signals: [<structural signals>]
```

## Related skills

- `/multi-provider-indicator-enrichment` — the batch that consumes this output
- `/ioc-enrichment-workflow` — the wider pipeline this is step one of
- `/confidence-levels`, `/likelihood-language` — how to state the result honestly
- `/indicator-pivoting` — where you go after classification

## See also

- CLI: `tools/clis/indicator.py`
- Skill conventions: `CONTRIBUTING.md`
