# Tool Registry

External threat-intelligence integrations in the `cti-skills` pack. Each has:
- A **lookup skill** (`skills/lookup-<api>/SKILL.md`) — the agent-invokable interface
- An **integration guide** (`tools/integrations/<api>.md`) — auth setup, rate limits, Admiralty defaults
- A **CLI** (`tools/clis/<api>.js`) — zero-dependency Node.js wrapper the skill shells out to

All Node CLIs share the same invocation pattern: `node tools/clis/<api>.js <type> <value> [--dry-run]`. They read API keys from environment variables (set via `./scripts/setup.sh` or your shell rc). _Python-only integrations: ReversingLabs, CrowdStrike, Microsoft Sentinel, the four abuse.ch services (ThreatFox, URLhaus, MalwareBazaar, YARAify), the sandboxes (Triage, Hybrid Analysis), and the passive-DNS/scan/sample sources added in 2.2.0 (Kaspersky TIP, Validin, Pulsedive, FOFA, ZoomEye, Netlas, LeakIX, ThreatBook, Silent Push, Driftnet, DNSDumpster, MalShare, ThreatCluster, Common Crawl/Wayback, RansomLook). RL/CS auth needs a token exchange the official SDK handles; Sentinel's query surface (KQL in, tables out) doesn't fit `<type> <value>`; the rest share `tools/clis/_lookup_common.py`, which standardises exit codes, `--dry-run`, key redaction and read-only verbs._

**Python CLIs with richer endpoint coverage** are now provided for every integration:

| Integration | Python CLI | Pattern | Adds beyond Node CLI |
|---|---|---|---|
| AbuseIPDB | `tools/clis/abuseipdb.py` | stdlib | `reports`, `check-block`, `blacklist` endpoints |
| Liberty91 | `tools/clis/liberty91.py` | stdlib | **first-party, two-way** — deduplicated Threat Events (occurrence layer) + sources/stance/Admiralty grades, canonical threat library with dated ATT&CK observations, boolean search + saved searches, IOC lookup/list/export, alert matches, organizations; writes: `ingest`, `report-generate`, org document workflow |
| AlienVault OTX | `tools/clis/otx.py` | OTXv2 SDK + venv | full-section indicator details, pulse search, pulse get, subscribed pulses |
| Censys | `tools/clis/censys.py` | censys-sdk + venv | **free aggregations**, certificate search/view, multi-page cursor, account info |
| CrowdStrike | `tools/clis/crowdstrike.py` | crowdstrike-falconpy + venv | **actor + finished intel** — IOC reputation, threat-actor profiles, origin/target actor search, MITRE ATT&CK TTPs, intel reports + PDF |
| GreyNoise | `tools/clis/greynoise.py` | pygreynoise SDK + venv | context, RIOT, similarity, timeline, GNQL search & stats, bulk quick |
| MISP | `tools/clis/misp.py` | stdlib | **two-way** — query events/attributes/objects + write attributes, create events, upload STIX 2 bundles, tag, publish |
| Microsoft Sentinel | `tools/clis/sentinel.py` | stdlib | **workspace-adaptive hunting** — table discovery (metadata + Usage-based ingestion), per-table probes, schema inspection, arbitrary KQL with server-side timespan bounds. Read-only; Python-only (no Node CLI) |
| OpenCTI | `tools/clis/opencti.py` | stdlib | **two-way** — GraphQL query (lookup/search/list/get/connectors) + write indicators/observables, label, TLP-mark, relate, import STIX 2.1 bundles, guarded delete |
| Ransomware.live | `tools/clis/ransomwarelive.py` | stdlib | leak-site victim claims, **group profiles** (TTPs, leak-site infra), per-group IOCs + YARA, ransom notes, negotiations, CSIRT contacts |
| ReversingLabs | `tools/clis/reversinglabs.py` | reversinglabs-sdk-py3 + venv | hash classification, detailed/sandbox reports, advanced search, network URL/domain/IP intel, container/extracted-file pivot |
| Shodan | `tools/clis/shodan.py` | shodan-python SDK + venv | search, count, facets, DNS reverse/domain, account, ports/services |
| URLScan | `tools/clis/urlscan.py` | stdlib | Lucene search, quota, screenshot/DOM download, full submit options |
| VirusTotal | `tools/clis/virustotal.py` | stdlib | **relationship traversal** (the pivoting feature), URL submit, comments, Intel search |

Patterns:
- **stdlib** — no install, no venv, just `python3 tools/clis/<name>.py`.
- **SDK + venv** — self-bootstrapping venv at `tools/clis/.venv-<name>/` on first invocation. Private to that CLI; no global pollution; PEP-668-safe on Homebrew Python. Venv dirs are gitignored.

The Node and Python CLIs are complementary — Node for fast inline lookups in investigation chains, Python when you need the deeper API surface. Both read the same env-var keys.

## Catalog

| API | Skill | Env variable(s) | Indicators | Rate limit (free) | Admiralty default |
|---|---|---|---|---|---|
| [Liberty91](integrations/liberty91.md) | `/lookup-liberty91` | `LIBERTY91_API_KEY` (+ optional `LIBERTY91_API_URL`) | IP, domain, hash, URL, actor, malware, CVE, occurrence | per-key rate limit + monthly credits | native Admiralty (B2 fallback) |
| [VirusTotal](integrations/virustotal.md) | `/lookup-virustotal` | `VIRUSTOTAL_API_KEY` | IP, domain, hash, URL | 4 req/min, 500/day | B2 |
| [AlienVault OTX](integrations/otx.md) | `/lookup-otx` | `OTX_API_KEY` | IP, domain, hash, URL | 10k req/hour | C3 |
| [URLScan.io](integrations/urlscan.md) | `/lookup-urlscan` | `URLSCAN_API_KEY` | URL, domain | 100 scans/day | B2 |
| [Shodan](integrations/shodan.md) | `/lookup-shodan` | `SHODAN_API_KEY` | IP, domain | 1 req/sec | B2 |
| [AbuseIPDB](integrations/abuseipdb.md) | `/lookup-abuseipdb` | `ABUSEIPDB_API_KEY` | IP only | 1000 checks/day | C3 |
| [GreyNoise](integrations/greynoise.md) | `/lookup-greynoise` | `GREYNOISE_API_KEY` | IP only | 50 req/day (community) | B2 |
| [Censys](integrations/censys.md) | `/lookup-censys` | `CENSYS_PAT` (Platform) / `CENSYS_API_ID`+`CENSYS_API_SECRET` (legacy) | IP, search query, certs | 250/month | A2 |
| [MISP](integrations/misp.md) | `/lookup-misp` | `MISP_URL` + `MISP_API_KEY` | events, attributes, objects, STIX 2 bundles | host-bound (no public limit) | B2 (varies by Org) |
| [OpenCTI](integrations/opencti.md) | `/lookup-opencti` | `OPENCTI_URL` + `OPENCTI_TOKEN` | entities, observables, STIX 2 bundles | host-bound (no public limit) | B2 (varies by feed/author) |
| [Ransomware.live](integrations/ransomwarelive.md) | `/lookup-ransomwarelive` | `RANSOMWARE_LIVE` | victim, group, sector, country, IOCs, YARA | 3000/day (PRO) | B2 (descriptions B3–B4) |
| [ReversingLabs A1000](integrations/reversinglabs.md) | `/lookup-reversinglabs` | `REVERSINGLABS_USER` + `REVERSINGLABS_PASSWORD` (+ optional `REVERSINGLABS_HOST`) | hash, url, domain, ip | undocumented; 429 + Retry-After | A2 |
| [CrowdStrike Falcon Intelligence](integrations/crowdstrike.md) | `/lookup-crowdstrike` | `CROWDSTRIKE_CLIENT_ID` + `CROWDSTRIKE_CLIENT_SECRET` (+ optional `CROWDSTRIKE_BASE_URL`) | ip, domain, hash, url, actor, report, MITRE | per-tenant; 429 + Retry-After | A2 |
| [Microsoft Sentinel](integrations/sentinel.md) | `/lookup-sentinel` | `SENTINEL_TENANT_ID` + `SENTINEL_CLIENT_ID` + `SENTINEL_CLIENT_SECRET` + `SENTINEL_WORKSPACE_ID` | KQL query, TTP hunt, IOC sweep, tables | 200 queries/30s; 429 + Retry-After | A2 (your own telemetry) |
| [ThreatFox](integrations/threatfox.md) | `/lookup-threatfox` | `ABUSECH_AUTH_KEY` | ip, domain, url, hash | shared abuse.ch per-key quota | B2 |
| [URLhaus](integrations/urlhaus.md) | `/lookup-urlhaus` | `ABUSECH_AUTH_KEY` | url, domain, ip, hash | shared abuse.ch per-key quota | B2 |
| [MalwareBazaar](integrations/malwarebazaar.md) | `/lookup-malwarebazaar` | `ABUSECH_AUTH_KEY` | hash | shared abuse.ch per-key quota | B2 |
| [YARAify](integrations/yaraify.md) | `/lookup-yaraify` | `ABUSECH_AUTH_KEY` | hash | shared abuse.ch per-key quota | B2 (rules C3) |
| [Hatching Triage](integrations/triage.md) | `/lookup-triage` | `TRIAGE_API_KEY` | hash | per-account quota; tier-gated sections | B2 |
| [Hybrid Analysis](integrations/hybrid-analysis.md) | `/lookup-hybrid-analysis` | `HYBRID_ANALYSIS_API_KEY` | hash, domain, ip, url | a few req/min (free) | B2 |
| [Kaspersky TIP](integrations/kaspersky-tip.md) | `/lookup-kaspersky-tip` | `KASPERSKY_TIP_API_KEY` | hash, ip, domain, url | per-key quota; section caps | B2 (actor links C3) |
| [Validin](integrations/validin.md) | `/lookup-validin` | `VALIDIN_API_KEY` | domain, ip, hash, cert | credit-based per endpoint | B2 |
| [Pulsedive](integrations/pulsedive.md) | `/lookup-pulsedive` | `PULSEDIVE_API_KEY` | ip, domain, url, hash | anonymous throttled; keyed daily cap | B2 (score C2/C3) |
| [FOFA](integrations/fofa.md) | `/lookup-fofa` | `FOFA_API_KEY` | search query | monthly credit pool; 100/page | B2 |
| [ZoomEye](integrations/zoomeye.md) | `/lookup-zoomeye` | `ZOOMEYE_API_KEY` | ip, domain | limited monthly quota (free) | B2 |
| [Netlas](integrations/netlas.md) | `/lookup-netlas` | `NETLAS_API_KEY` | ip, domain, cert | limited daily queries (free) | B2 |
| [LeakIX](integrations/leakix.md) | `/lookup-leakix` | `LEAKIX_API_KEY` | ip, domain | unauthenticated heavily throttled | B2 (severity C3) |
| [ThreatBook](integrations/threatbook.md) | `/lookup-threatbook` | `THREATBOOK_API_KEY` | ip, domain | ~tens/day (community) | B2 |
| [Silent Push](integrations/silentpush.md) | `/lookup-silentpush` | `SILENT_PUSH_API_KEY` | domain, ip | daily credit allowance (free) | B2 |
| [Driftnet](integrations/driftnet.md) | `/lookup-driftnet` | `DRIFTNET_API_TOKEN` | ip, domain, cert | credit-based per query | B2 (clusters C3) |
| [DNSDumpster](integrations/dnsdumpster.md) | `/lookup-dnsdumpster` | `DNSDUMPSTER_API_KEY` | domain | 1 req / 2 s (CLI-enforced) | B2 |
| [MalShare](integrations/malshare.md) | `/lookup-malshare` | `MALSHARE_API_KEY` | hash | a few req/min (free) | B2 |
| [ThreatCluster](integrations/threatcluster.md) | `/lookup-threatcluster` | `THREATCLUSTER_API_KEY` | ip, domain, hash, url | 1 credit/lookup; ~100/day (Free), 7-day window | B2 (clusters C3) |
| [Common Crawl + Wayback](integrations/commoncrawl-wayback.md) | `/lookup-commoncrawl-wayback` | none (public) | url, domain | IA CDX rate-limited; 429 back-off | B2 |
| [RansomLook](integrations/ransomlook.md) | `/lookup-ransomlook` | `RANSOMLOOK_API_KEY` (optional) | victim, group | unmetered, not crawl-friendly | B2 (claims D1–D2) |

Plus one local reference:

| Dataset | Skill | Source |
|---|---|---|
| MITRE ATT&CK Enterprise | `/mitre-attack` | bundled at `mitre-attack/` (see `scripts/setup.sh` for refresh) |

## Add a new integration

1. Create `skills/lookup-<name>/SKILL.md` with Agent Skills frontmatter, trigger phrases in description, and CLI invocation instructions
2. Create `tools/integrations/<name>.md` with auth setup, rate limits, and default Admiralty ratings
3. Create `tools/clis/<name>.js` — zero-dep Node CLI following the common pattern (see existing ones)
4. Add a row to the catalog table above
5. Bump `VERSIONS.md` and open a PR

## Common CLI behavior

All CLIs in `tools/clis/` implement:
- `--dry-run` — print the HTTP request that would be made, exit 0 without calling the API
- Exit code 0 on success, 1 on network/API error, 2 on missing API key, 3 on bad arguments
- JSON on stdout; human messages on stderr
- Normalized indicator types: `ip` (IPv4/IPv6), `domain`, `hash` (md5/sha1/sha256), `url`
