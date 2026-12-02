# Fingerprint reference

Per-fingerprint definition, how to obtain it, how to express it in each engine, durability, and what it is safe to use it for.

## Durability and trust

| Fingerprint | Survives domain rotation | Survives re-hosting | Shared by unrelated hosts | Safe to cluster on |
|---|---|---|---|---|
| TLS certificate SHA-256 | yes | no (reissue) | rarely | **with corroboration** |
| Certificate subject/issuer pair | yes | no | often (kit defaults, Let's Encrypt) | no |
| JARM | yes | yes (same build) | often (same product) | **no** — hunt only |
| JA3S | yes | yes | often (same server stack) | hunt only, same caveat |
| JA4 | yes | yes | moderate (client stack) | with corroboration |
| JA4X | partially | partially | rare (cert layout) | **with corroboration** |
| Favicon MMH3 | yes | yes | often (kits, frameworks) | hunt, corroborate |
| HTTP body hash | yes | no | rarely | **with corroboration** |
| HTTP headers hash | yes | partially | moderate (frameworks) | with corroboration |
| HTML title | yes | yes | very often ("Login", "Index of /") | never alone |
| Banner string | yes | yes | very often (default software versions) | never alone |
| Port set | yes | yes | very often | never alone |
| Nameserver pair | yes | yes | very often (registrar defaults) | never alone |
| ASN | yes | yes | by definition | never |

**The rule:** a fingerprint narrows the search; a long-lived unique artefact (certificate, body hash, JA4X) supports a cluster; anything that describes *software* rather than *instance* is a hunting instrument.

---

## JARM

A 62-character hex hash of the server's TLS response to ten crafted ClientHello packets. It describes the TLS stack's behaviour, so a Cobalt Strike team server generates the same JARM whichever domain and IP it uses.

```
29d29d00042d43d00041d2aa5a8a8e0d9b7b1a4d0e5b7c1a2e3f5a6b8c9d0e1f2a3b4c5d6e7f8a9b0c1d
```

- Length is exactly 62 hex characters. Anything shorter in a UI is truncated.
- Shodan: `ssl.jarm:<hash>`
- Censys: `services.tls.jarm.fingerprint=<hash>`
- FOFA: no direct field — pivot via `cert` or body hash instead
- Netlas: `jarm=<hash>`
- Hunt.io / SilentPush: `jarm`
- Cluster? **No.** Every server of the same framework matches. Use it to find *dormant siblings* of a known C2, then confirm with content or certificate.

## JA3 / JA3S / JA4 / JA4X

| | Describes | Notes |
|---|---|---|
| JA3 | client TLS hello | deprecated upstream, still widely indexed; spoofable |
| JA3S | server TLS hello | shared by every server of one build |
| JA4 | client, modern replacement | `t13d1516h2_8daaf6152771_02713d6af862` — TLS/QUIC, version, SNI, cipher and extension counts |
| JA4S | server variant | same caveat as JA3S |
| JA4X | **certificate** layout | hashes the structure of the certificate; rare and stable, the most useful of the family for infrastructure |

JA4X is the one to keep: two hosts with the same JA4X were very likely issued from the same tooling or template. Treat it as SUPPORTING-to-STRONG evidence, still requiring a second category.

## TLS certificate

- **SHA-256 fingerprint** — the strongest single certificate pivot. Shodan: `ssl.cert.fingerprint:<hash>`; Censys: `services.tls.certificates.leaf_data.fingerprint_sha256=<hash>`; Netlas: `certificate.fingerprint_sha256`.
- **Issuer + subject pair** — weak alone (`Let's Encrypt` + a CN is millions of hosts) but useful when the subject carries a campaign string.
- **Serial number** — pivots to the issuing tenant only; rarely indexed.
- **Self-signed marker** — common on C2 team servers; `ssl.cert.issuer.cn:ssl.cert.subject.cn` equality in Shodan finds them, together with every other self-signed host on the internet.
- **CT logs** — `crt.sh` and Censys CT search find *re-issued* certificates for the same names, which is how you catch a rotation before the new host is indexed elsewhere.

## Favicon MMH3

The favicon's `mmh3` hash of its base64-encoded bytes, as indexed by Shodan and FOFA.

```python
import base64, mmh3, requests
data = requests.get("https://host/favicon.ico", timeout=10).content
print(mmh3.hash(base64.encodebytes(data)))   # signed int; Shodan uses the signed value
```

- Shodan: `http.favicon.hash:-1234567`
- FOFA: `icon_hash="-1234567"`
- Censys: `services.http.response.favicons.md5_hash` (MD5, different value)
- Shared by every deployment of the same kit — Cobalt Strike's default favicon is the canonical example. Default favicons are the least discriminating fingerprint in common use, and also the most useful for finding unconfigured servers.
- Cluster? **Only with a second category.** A custom favicon is stronger than a default one; state which you have.

## HTTP body and header hashes

- Body hash (`http.body_hash` in Netlas, `services.http.response.body_hash` in Censys) — stable while the page content is unchanged, breaks on any dynamic element (timestamp, nonce, session id).
- Header hash — stable while the server config is unchanged; breaks on Date headers if not normalised. Providers normalise; your own scraping does not.
- Both are **strong-ish** signals: they describe a specific deployment rather than a product. Use them to find phishing kits cloned across domains, which is their best application.

## Banner and title strings

`http.title`, `http.server`, `banner`, product version strings. These describe software, not an instance. Use them only as *qualifiers* inside a composite query:

```
http.title:"Cobalt Strike" and ssl.jarm:"<hash>"
```

never as the pivot itself. Generic titles — `Login`, `Index of /`, `Apache2 Debian Default Page`, `IIS Windows Server`, `Dashboard` — are on the noise list (`/pivot-noise-suppression`).

## Port profile

The set of open ports. `port:50050` is Cobalt Strike's default team-server port and appears on thousands of hosts, most of them unrelated. Useful as one clause, never as a pivot, and never as a block criterion.

## Composite queries

Two signals from different categories beat five from one. Examples of the pattern:

```
# Shodan
ssl.jarm:"<jarm>" http.favicon.hash:"<favicon>" -country:US

# Censys
services.tls.certificates.leaf_data.fingerprint_sha256="<sha256>"
and services.http.response.html_title="<title>"

# FOFA
cert="<domain>" && icon_hash="<favicon>"

# Netlas
jarm="<jarm>" && http.body_hash="<hash>"

# urlscan
page.domain:"<domain>" && page.url.path:"/submit.php"
```

Score the results with `/infrastructure-hunt-scoring` rather than eyeballing the hit count.

## Collection notes

- Fetch favicons, bodies and headers **passively**, from an index, not by connecting to the host. If you must connect, you are doing active reconnaissance: get authorisation first (the passive-collection conventions in `/pivot-noise-suppression` apply).
- Never download a payload body to hash it outside a sandbox.
- Record which provider produced each fingerprint. Providers compute favicon and body hashes differently; a mismatch across engines is expected, not an error.
- Timestamps matter: an indexed fingerprint may describe a tenant that has since changed. Prefer providers that expose `last_seen`.
