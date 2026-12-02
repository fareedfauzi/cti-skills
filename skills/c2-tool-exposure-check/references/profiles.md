# Exposure profiles

Per-tool query shapes for finding exposed deployments. `<…>` values must come from a confirmed instance; everything else is a starting clause.

Verification order is always: **title or path → certificate → content hash**. A title alone is a match against marketing pages, documentation, tutorials and forks.

## C2 frameworks

| Tool | Shodan | Censys | FOFA |
|---|---|---|---|
| Cobalt Strike team server | `product:"Cobalt Strike Beacon"` | `services.tls.certificates.leaf_data.issuer.common_name="Major Cobalt Strike"` | `app="Cobalt Strike"` |
| Sliver | `http.title:"Index of" http.html:"sliver-c2"` | subject CN `multiplayer` with issuer CN `operators` | `body="sliver"` |
| Mythic | `http.title:"Mythic"` | `services.http.response.html_title="Mythic"` | `title="Mythic"` |
| Havoc | `http.title:"Havoc"` | HTML title match | `title="Havoc"` |
| Covenant | `http.title:"Covenant"` | — | `title="Covenant"` |
| SuperShell | `http.html:"<panel path>"` | — | `body="supershell"` |
| VSHELL | `http.title:"vshell"` | — | `title="vshell"` |
| PandaC2 | `http.title:"Panda"` | — | `title="Panda"` |
| StartKillerC2 | `http.title:"StartKiller"` | — | — |
| Hak5 Cloud C2 | `http.title:"Cloud C2"` | — | `title="Cloud C2"` |
| Geacon Pro | `http.html:"geacon"` | — | — |
| Metasploit (web handlers) | `http.title:"Metasploit"` | — | — |

## Phishing frameworks

| Tool | Shodan | Censys | FOFA |
|---|---|---|---|
| GoPhish | `http.html:"gophish"` — corroborate with the `X-Gophish-Contact` response header | `services.http.response.headers.key="X-Gophish-Id"` | `body="gophish"` |
| Evilginx | `http.html:"evilginx"` | — | `body="evilginx"` |

GoPhish is the one framework where a **response header** is a near-unique signal: the panel emits `X-Gophish-Contact` and `X-Gophish-Id` on default builds. Header hash > title.

## RATs and malware panels

| Tool | Shodan | Notes |
|---|---|---|
| AsyncRAT | `http.title:"AsyncRAT"` | default panel titles are also used by ~~cracked~~ clones |
| Quasar RAT | `http.title:"Quasar"` | Quasar's builder is public; expect many student deployments |
| RisePro / Shadow C2 / Amadey / Laplac / Immortal Dropper | title or body phrase from a confirmed panel | panel content changes between builds; prefer body hash |

## Security scanners (exposure, not C2)

| Tool | Shodan | Reading |
|---|---|---|
| Nessus | `http.title:"Nessus"` | an exposed scanner is a credential-theft target, not a campaign |
| Acunetix | `http.title:"Acunetix"` | ditto; often a reseller demo |
| Greenbone / OpenVAS | `http.title:"Greenbone"` | ditto |
| Rapid7 Nexpose | `http.title:"Nexpose"` | ditto |
| Burp Suite Enterprise | `http.title:"Burp Suite"` | ditto |
| PiKVM | `http.title:"PiKVM"` | remote console exposed to the internet |
| Locust | `http.title:"Locust"` | load-testing UI; a DDoS-adjacent exposure |

## AI red-team and agent consoles

These are the newest and least stable fingerprint class: renamed builds change titles, and derivatives share icons.

| Tool | Primary clause | Caveat |
|---|---|---|
| ARTEX family | title template, then shared icon | derivatives share the title; identifies a family, not a fork |
| CyberStrikeAI | title, then default certificate | renamed builds change both |
| CyberStrike | panel title/icon — a different product from CyberStrikeAI | do not merge the two |
| PentAGI | **default CA certificate** — stronger than the title | certificate is the pivot |
| Strix | results-viewer title | finds the optional viewer, not every install |
| ScopeWeaver | ARTEX-derived title | shares ARTEX fingerprints |
| Agent Zero | login page | a matching page is very often an authorised self-hosted deployment |
| RedAmon | title + body text + favicon | compare all three |
| Cairn | distinctive UI class in the body | generic page title |
| Xalgorix | theme string + console title | correlate both |
| Decepticon | platform phrase, confirm on page | generic phrase |
| redcell | theme marker + title | confirm the title |

For every AI-console match, the first hypothesis is **authorised research deployment**, not hostile infrastructure. Many of these tools are run by security teams on the public internet by mistake or by design.

## Verification ladder

1. **Page title or path** — a match is a candidate only.
2. **Certificate** — issuer/subject or SHA-256; a default CA is a stronger identifier than a title.
3. **Body or header hash** — the strongest content-level confirmation, and the only one that survives a rename.
4. **Ownership check** — WHOIS/ASN/org, plus a polite page fetch that never submits credentials or triggers a scan.
5. **Intent check** — is this a vendor demo, a training lab, a customer, or unattributed?

Only after 4 and 5 may the host be described as third-party exposure.

## Reporting language

| Situation | Write |
|---|---|
| title match only | "a host whose page title matches <tool>; not verified" |
| certificate confirmed, owner unknown | "an exposed <tool> deployment, consistent with a default build" |
| owner identified and authorised | "an authorised deployment belonging to <org>; no finding" |
| owner identified, not authorised | "an internet-exposed <tool> console belonging to <org>" |
| family shared by forks | "consistent with the ARTEX family; the specific fork cannot be determined" |

Never write "attacker infrastructure" for an exposed scanner or an authorised console. Exposure is a misconfiguration finding; attribution is a separate argument.
