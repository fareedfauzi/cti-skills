# Passive C2 query patterns

Templates, not a fixed hash list. Values marked `<…>` must be obtained from the source named in the row — a copied favicon hash from a blog post is usually wrong, stale, or both.

## Engine syntax

| Engine | Free-text | Field syntax | Strengths | Weaknesses |
|---|---|---|---|---|
| Shodan | `"exact phrase"` | `field:value`, `-field:value`, ranges | broad banner and TLS coverage | favicon hash is signed int; limited historical |
| Censys | quoted phrases | `field=value`, `and`/`or` | precise TLS and cert structure | slower index, narrower ports |
| FOFA | `body="..."` | `field="value" && field="value"` | strong on CN-facing and newly-registered hosts | quotas; favicon is `icon_hash` |
| ZoomEye | plain terms | `field:"value"` | broad, good CN coverage | fewer TLS sub-fields |
| Netlas | plain terms | `field:"value"` | JARM + cert + body hash in one index | smaller corpus |
| urlscan | n/a (JSON) | `page.domain:`, `page.url.path:`, `page.asn:` | page content, DOM, screenshots, behaviour | only scanned URLs |
| SilentPush | plain terms | `field:value` | newly registered and passive-DNS linked | credit-based |
| Validin | plain terms | `field:value` | passive DNS history, long retention | credit-based |
| Etugen | plain terms | `field:value` | niche C2 coverage | small corpus |

Ports and protocols the engines index differ. A zero result from FOFA says nothing about an EU-hosted HTTPS service.

## Pivot classes

| Class | Clause shape | Obtain the value from |
|---|---|---|
| Default port | `port:<n>` | framework documentation; corroborate only |
| Product string | `product:"<name>"`, `http.server:"<name>"` | banner enumeration |
| HTML title | `http.title:"<string>"` | a confirmed instance |
| Favicon | `http.favicon.hash:<int>` / `icon_hash="<int>"` | compute MMH3 from the confirmed instance (`/fingerprint-pivoting`) |
| Certificate subject | `ssl.cert.subject.cn:"<cn>"` | a confirmed instance's certificate |
| Certificate SHA-256 | `ssl.cert.fingerprint:<sha>` | provider field on the confirmed instance |
| JARM | `ssl.jarm:<62-hex>` | provider field; length must be 62 |
| Body hash | `http.body_hash:<hash>` | Netlas/Censys field |
| Response header | `http.headers_hash:<hash>` | provider field |
| Path | `http.html:"<path>"`, urlscan path filter | a captured request |
| User-Agent | `http.user_agent:"<ua>"` | a captured request |
| ASN + qualifier | `asn:AS<n> http.title:"<t>"` | never alone |

## Per-framework starting points

Known defaults. **Every one of these is shared by unrelated hosts until a second signal is added** — that is why the default-port and default-title patterns are qualifiers, not pivots.

| Framework | Known default shapes | Corroborate with |
|---|---|---|
| Cobalt Strike (team server) | port 50050; self-signed cert with a distinctive CN; malleable-profile URI paths and User-Agents | certificate SHA-256, JA4X, body hash of the profile's error page |
| Sliver | mTLS/HTTP(S) listeners on common web ports; distinct JARM per listener build | JARM + certificate, then JA4X |
| Havoc | default management port; demon payload with distinctive staging URI | title + JARM, then body hash |
| Metasploit / Meterpreter | handler ports 4444/8443 common; `reverse_https` staging URIs | certificate + URI, never the port |
| Mythic | web UI title; Apollo/Poseidon payload paths | title + favicon, then JARM |
| PoshC2 | HTTPS listener with fixed URI structure | URI path + certificate |
| Brute Ratel | 443/8443 with profile-driven URIs and UA | JA4X + body hash |
| AsyncRAT / Quasar / DcRat | panel pages; default builder ports | title + favicon (default favicons are everywhere) |
| ShadowPad | service-side beacons on web ports | certificate + JARM |
| RedLine / stealer panels | login-gated panel titles | body hash, credential-page fingerprint |
| GoPhish | `X-Gophish-Contact` / `X-Gophish-Id` response headers; default admin port; login page title | header hash — the strongest phishing-framework signal in the set |
| HAK5 Cloud C2 | cloud-console title and default port | title + favicon |
| KVM / remote-console tools | noVNC/console titles, VNC websockets | title + port, treat as exposure not C2 |

## Composition rules

1. **Two categories minimum.** Port + title is one category twice. Certificate + JARM, or favicon + body hash, are two.
2. **Exclude your own space.** `-country:XX -asn:AS<n>` keeps customer and corporate ranges out of the results.
3. **Bound the result count before you read it.** If a query returns thousands, the pivot is wrong — go back to `/pivot-noise-suppression`.
4. **Record the query string** in the case file; a hunt whose query cannot be reproduced is an anecdote.
5. **Date the confirmation.** A framework fingerprint confirmed in 2023 does not describe today's version.

## Anti-patterns

```
port:50050                          # thousands of hosts, most unrelated
http.title:"Cobalt Strike"          # only the careless leave this on
http.favicon.hash:-1234567          # default kit favicon: unconfigured servers, not one actor
country:RU                          # not a fingerprint
```

```
ssl.jarm:"<62-hex>" http.html:"<profile-path>" -asn:AS13335   # a hunt
```
