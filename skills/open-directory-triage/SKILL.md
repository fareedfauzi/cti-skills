---
name: open-directory-triage
description: "Use when an open directory listing turns up and someone has to decide whether it matters: \"is this open dir interesting\", \"found an exposed listing\", \"score this directory\", \"are these payloads\", \"is this a staging server\", \"what is in this index\". Scores a listing on what it actually contains — mixed executables and scripts, suspicious filenames, archives with binaries, recently modified inventory — and states plainly that listing time is not upload time. Passive only: nothing is ever downloaded."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, infrastructure, triage, exposure, scoring]
  tradecraft: true
---

# Open directory triage

An exposed directory is a common finding and a frequent false alarm. `/uploads/` full of JPEGs is a misconfiguration with no intelligence value. `/uploads/` with a loader, a PowerShell script and a config file is staging infrastructure, and the difference is visible in the listing itself.

This skill scores the listing on its inventory, not on its repute — and it insists on one distinction that is routinely lost: **the timestamp next to a file is when the file was last modified, not when it arrived.** A directory full of 2019 binaries is not a live operation; it is a career's worth of someone's tooling.

Scorer: `scripts/opendir_score.py`. Standard library, no network, never fetches a file.

## When to invoke

- "is this open dir interesting", "found an exposed listing", "are these payloads"
- an exposure monitor or a hunt surfaces `Index of /`
- a customer asks whether an open directory on their estate is a compromise indicator
- deciding whether a listing is worth a snapshot-and-watch commitment

Not here: fetching or analysing what is in the directory (`/malware-analysis`; sample handling rules apply), or attributing it (`/rarity-weighted-attribution`).

## Scoring rules

Each rule fires once; the total is capped at 100.

| Rule | Points | Fires when |
|---|---|---|
| `executable_and_script` | 20 | an executable **and** a script are both present — the strongest structural signal |
| `suspicious_filename` | 15 | any filename matches a loader/payload/stealer/keylogger pattern |
| `multiple_suspicious_filenames` | 15 | three or more such filenames |
| `executable_and_config` | 10 | an executable with a configuration or data file — a kit, not a tool |
| `suspicious_directory_name` | 10 | the directory itself is named for its contents |
| `archive_and_executable` | 10 | an archive alongside an executable — packaged delivery |
| `server_script_with_binaries` | 10 | a web script next to a binary — likely a dropper or upload handler |
| `recent_suspicious_inventory` | 10 | a suspicious file the server lists as modified in the last 30 days |

Thresholds: **high ≥70**, **medium ≥40**, otherwise low.

Categories: `executable` (exe/dll/sys/elf/so/bin/msi/scr), `script` (ps1/bat/cmd/vbs/jse/wsf/sh/py), `archive` (zip/rar/7z/tar/gz/tgz), `config_data` (json/xml/ini/cfg/conf/dat/db/sqlite).

**Web and static files never score.** `.php`, `.asp`, `.jsp`, `.js`, `.html`, `.css` are present in most open directories on the internet; counting them as "script" makes every webroot look like staging. This exclusion is the difference between a usable score and a permanent false positive.

## Running it

```bash
cat > listing.json <<'JSON'
{"dir_name": "uploads",
 "files": [
   {"name": "loader.exe", "size": 143360, "modified_at": "2026-11-28T10:11:12Z"},
   {"name": "build.ps1", "size": 2048},
   {"name": "config.json"},
   {"name": "webshell.php"},
   {"name": "bundle.zip", "size": 900000}
 ]}
JSON
python3 skills/open-directory-triage/scripts/opendir_score.py --input listing.json
```

```
HIGH  90/100   7 files
  +15  suspicious_filename            suspicious filename pattern: loader.exe
  +20  executable_and_script          executable and script in the same directory
  +15  multiple_suspicious_filenames  3 files match suspicious name patterns
  +10  executable_and_config          executable and configuration/data file in the same directory
  +10  archive_and_executable         archive and executable in the same directory
  next: verify passively, then report; do not download anything
```

## Collecting a listing safely

1. **Fetch the listing page only.** One GET, no recursion, no HEAD on each file, no directory brute-forcing.
2. **Respect the target.** A single polite request; if the host is a customer or a third party in a jurisdiction that matters, get authorisation first.
3. **Never download the files.** Sizes and names are enough for triage. Anything more is sample handling (`/malware-analysis`), with containment requirements.
4. **Snapshot, then diff.** Store the parsed listing (names, sizes, timestamps) and compare on the next pass. A new `loader.exe` appearing between snapshots is far stronger than the same file seen once.
5. **Record the removal date too.** Disappeared files matter: takedowns, clean-ups and rotation all look like that.

## Reading the score

| Score | Reading | Action |
|---|---|---|
| 70–100 | staging, kit distribution or a payload dump | verify passively, coordinate before reporting |
| 40–69 | worth watching; mixed content | snapshot and set a diff watch |
| 1–39 | typical misconfigured webroot | index only |
| 0 | no signals | drop it |

Score never establishes intent. An open directory full of loaders can be a security researcher's test corpus, a malware-analysis course, or a honeypot. Ownership check first (`/c2-tool-exposure-check`'s ladder applies unchanged).

## Failure modes

- **Timestamp as upload time.** The classic error. Most web servers list mtime. A 2019 binary tells you the toolkit's age, nothing about activity.
- **`Index of /` reflex.** Apache's default page is on millions of hosts. Score the inventory or say nothing.
- **Webroot inflation.** Scoring `.php` and `.js` as scripts guarantees "high" everywhere.
- **Recursive crawling.** Directory walking against a third party is unauthorised scanning, and it is also the fastest way to get blocked.
- **Downloading to check.** Triage does not require the bytes, and touching them creates a handling obligation you may not want.
- **Publishing a customer's open directory.** Coordinate before it appears in a product.

## Related skills

| Need | Skill |
|---|---|
| Access-control and exposure framing | `/control-coverage-mapping`, `/threat-assessment` |
| Sample handling, if you must analyse a file | `/malware-analysis`, `/yara-writing` |
| Watch the listing over time | `/infrastructure-drift-monitoring` |
| Ownership and intent | `/c2-tool-exposure-check` |
| Report wording | `/intelligence-writing`, `/quality-control` |
| Related hosts | `/infrastructure-hunt-scoring`, `/node-role-hypothesis` |
