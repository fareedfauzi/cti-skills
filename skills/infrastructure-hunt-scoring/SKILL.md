---
name: infrastructure-hunt-scoring
description: "Use when a passive hunt returns a pile of candidate hosts and someone has to rank them: \"which of these should we look at first\", \"score these candidates\", \"is this hunt worth pursuing\", \"rank the pivot results\", \"why is this host at the top\". Scores candidates on corroborating passive signals without double counting, adds a bonus for independent providers, subtracts for shared infrastructure, and reports High/Medium/Low with the reason for each. Deterministic, explainable, no network."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, infrastructure, scoring, hunting, c2]
  tradecraft: true
---

# Infrastructure hunt scoring

A hunt across Shodan, Censys, FOFA, Netlas and urlscan returns hundreds of hosts. Ranking them by "number of results mention it" is how the wrong host gets investigated first: CDN edges appear in every result set, and a certificate is one signal however many providers saw it.

This skill scores each candidate from *distinct corroborating signal kinds*, weights them by how discriminating the kind is, and refuses to reach High confidence on a single signal or on shared infrastructure.

Method implemented in `scripts/hunt_score.py`. Standard library, deterministic, no key.

## When to invoke

- "which of these should we look at first", "rank the pivot results"
- a `/c2-hunting-queries` or `/fingerprint-pivoting` run returned more candidates than the analyst can triage
- deciding whether a hunt is worth pursuing at all before spending on validation
- reviewing why a candidate sat at the top of someone else's list

Not here: what role a node plays (`/node-role-hypothesis`), whether nodes are one cluster (`/infrastructure-clustering`), or whether a value should be pivoted on at all (`/pivot-noise-suppression` — run that first).

## Signal weights

A kind counts **once per candidate**, no matter how many providers report it. Weight reflects how much the kind discriminates, not how impressive it sounds.

| Signal kind | Weight | Why |
|---|---|---|
| `certificate_sha256` | 35 | a unique certificate is close to a unique host |
| `ja4x` | 25 | TLS certificate layout, hard to fake without effort |
| `http_body_hash` | 18 | page content, survives domain rotation |
| `http_headers_hash` | 18 | same, order-sensitive |
| `favicon_hash` | 12 | distinctive but copyable and heavily reused |
| `certificate_subject` | 12 | subject strings repeat across a kit |
| `certificate_issuer` | 10 | weak alone: every Let's Encrypt host matches |
| `ja4` | 9 | client-side, needs the client stack to match |
| `banner` | 8 | often default software |
| `jarm` | 7 | shared by every server of the same build |
| `ja3s` / `http_title` | 7 | narrow but reusable |
| `http_server` / `nameserver` | 5 | background noise |
| `registrar` / `port` / `asn` / `tld` | 2–4 | present in millions of hosts |

Composition:

```
score = Σ (best weight per distinct kind)
      + 10 × (independent providers − 1)
      − 20 if a shared-infrastructure marker is present
      capped to 100
```

The `+10 per provider` rewards corroboration; the per-kind maximum makes it impossible to inflate a score by re-reporting one certificate from five providers.

## Confidence

| Band | Requirement |
|---|---|
| High | score ≥65 **and** ≥2 distinct signals **and** ≥2 independent providers |
| Medium | score ≥40 and ≥2 distinct signals |
| Low | score ≥20 |
| Insufficient | below 20 |

Two overrides, both in the direction of caution: a candidate whose signals are *all* weak kinds (ASN, TLD, port, registrar, nameserver, HTTP server, issuer) is capped at Medium, and a single signal can never be High however heavy it is.

## Running it

```bash
cat > candidates.json <<'JSON'
{"candidates": [
  {"value": "203.0.113.42",
   "signals": [
     {"kind": "certificate_sha256", "provider": "censys", "value": "a1b2..."},
     {"kind": "certificate_sha256", "provider": "shodan", "value": "a1b2..."},
     {"kind": "jarm", "provider": "shodan", "value": "29d29d..."},
     {"kind": "http_title", "provider": "netlas", "value": "login"}
   ]}
]}
JSON
python3 skills/infrastructure-hunt-scoring/scripts/hunt_score.py --input candidates.json
python3 skills/infrastructure-hunt-scoring/scripts/hunt_score.py --input candidates.json --json --min-score 40
```

Read the breakdown, not just the number:

```
HIGH          69  203.0.113.42
  base 49 + bonus 20 +0 = 69   signals 3  providers 3
    certificate_sha256    35  via censys, shodan
    jarm                   7  via shodan
    http_title             7  via netlas
```

Three independent providers and a unique certificate. That is a real candidate. Compare:

```
LOW           34  198.51.100.7
  base 44 + bonus 10 -20 = 34   signals 2  providers 2
  ! shared-infrastructure marker (cloudflare): -20 points, and do not block this candidate by IP
```

Same certificate strength, but the shared marker pulls it down and the note tells you what not to do with it.

## Reading the output

| Band | Action |
|---|---|
| High | validate actively (load the host in a sandbox, check beacon behaviour); eligible for a hunt rule |
| Medium | pivot further, add signals, confirm the shared-infrastructure status |
| Low | queue behind the above; keep as a corpus candidate |
| Insufficient | do not invert; the signals are weak kinds only |

A score is a queue position. It is not a verdict, not a block decision and not evidence of an actor.

## Failure modes

- **Score shopping.** Adding weak signals until a host crosses 40. The per-kind maximum prevents the worst of it, not all of it; a candidate built entirely from `asn` + `tld` + `port` is capped at Medium for a reason.
- **Provider inflation.** Five keys against the same five APIs is not five independent providers; independence means different collection methods, not different dashboards.
- **Shared infrastructure scored as actor infrastructure.** The −20 is a warning, not a correction. If the marker is present, the host is a platform until proven otherwise.
- **Wrong-direction inversion.** A low score does not clear a host. It means *this method* found little.
- **Stale signals.** A favicon hash from three years ago describes a different tenant of the same address. Date the signals when the providers give you timestamps.

## Related skills

| Need | Skill |
|---|---|
| Screen values before scoring | `/pivot-noise-suppression` |
| Produce the candidates | `/c2-hunting-queries`, `/fingerprint-pivoting`, `/lookup-shodan`, `/lookup-censys`, `/lookup-fofa`, `/lookup-netlas`, `/lookup-zoomeye` |
| What each node does | `/node-role-hypothesis` |
| Whether candidates are one cluster | `/infrastructure-clustering` |
| Confirm behaviour | `/lookup-triage`, `/lookup-hybrid-analysis` |
| Actions per band | `/defensive-playbook-generation` |
