---
name: infrastructure-drift-monitoring
description: "Use when a one-off hunt needs to become a watch: \"keep watching this\", \"alert me if this changes\", \"recurring hunt\", \"schedule this query\", \"how do I monitor infrastructure\", \"the hunt went stale\", \"what changed since last week\". Turns a reproducible hunt into a scheduled monitor with delta logic — new hosts, disappeared hosts, certificate and favicon changes, re-registrations — and the rules that stop churn being reported as news."
user-invocable: true
metadata:
  version: 1.0.0
  tags: [tradecraft, monitoring, infrastructure, hunting, drift]
  tradecraft: true
---

# Infrastructure drift monitoring

A hunt answers a question once. Infrastructure does not stop changing: C2 servers rotate, certificates are reissued, favicon hashes appear on new hosts, domains are re-registered by different people, and a query that was precise in March returns mostly noise by June.

A monitor is a hunt plus three things: a schedule, a stored previous state, and delta logic that reports *changes* rather than a fresh census every run. Without the third, the monitor is a mailing list nobody reads after two weeks.

## When to invoke

- "keep watching this", "alert me if this changes", "recurring hunt", "schedule this query"
- a hunt produced results worth keeping, and the campaign is still active
- an exposure monitor is drowning in "new host" reports that are not new
- reviewing whether an existing watch is still returning anything (signature rot)

Not here: running the hunt the first time (`/c2-hunting-queries`, `/fingerprint-pivoting`), or deciding what to do with a confirmed finding (`/defensive-playbook-generation`).

## What to monitor, in priority order

| Object | Why it drifts | Alert on |
|---|---|---|
| Certificate fingerprint set | new hosts redeploy the same certificate | new host presenting a known fingerprint |
| Favicon / body hash set | kit clones and re-deployments | new hit, especially with a new domain |
| Domain → IP resolutions (PDNS) | rotation and failover | new address for a watched FQDN |
| Registration data | expiry, re-registration by a new owner | registrar/registrant change, drop-and-re-register |
| Open directory listing | inventory changes | new executable or script, or a mass disappearance |
| Exposure profile matches | new exposed panels appear continuously | new host, and reappearance after disappearance |

## Delta states

Every observed object gets a state. Report transitions, not snapshots.

| Transition | Meaning | Priority |
|---|---|---|
| **new** | first observation | Medium — check `first_seen` before calling it new globally |
| **changed** | a watched field (cert, hash, resolution, registrant) moved | **High** — this is the signal |
| **reappeared** | absent last run, present now | High — takedown and re-deployment |
| **disappeared** | present last run, absent now | Medium — takedown, rotation, or block; all informative |
| **stable** | unchanged | silence |
| **stale query** | the query returns only noise, or nothing at all, for N runs | **High** — the monitor has rotted, not the infrastructure |

`first_seen` is the field that prevents the most embarrassing class of report: an object observed today that your own monitor observed eight months ago.

## Cadence

| Object type | Default cadence | Reasoning |
|---|---|---|
| Actively hostile C2 | daily | rotation windows are measured in days |
| Exposure profiles | weekly | exposure accumulates slowly |
| Domain registration and NS | weekly | registrar changes are rare and meaningful |
| Open directories | weekly | inventory churn is slow; snapshot diff matters more than frequency |
| Attribution-relevant corpus | monthly | slower than the analyst's own decay |

Match the cadence to the *rotation speed of what you are watching*, not to the urgency of the stakeholder. Daily runs against a static kit generate six meaningless emails a week.

## Building the monitor

1. **Make the hunt reproducible.** Query string, engine, parameters and date in the record (`/infra-pivot-graph`).
2. **Store the previous state** — the full parsed result set, not a count.
3. **Define the moved fields** before the first run: which changes are alerts, and which are expected.
4. **Compute deltas** against the stored state; emit transitions only.
5. **Set the noise budget** — how many alerts per run before the monitor is considered broken, not busy.
6. **Add an expiry** — every monitor states when it will be reviewed or retired.
7. **Route it** — an owner, a channel and an escalation path. A monitor with no owner is a cron job.

## Alert template

```
[MEDIUM] new host presenting a known certificate
watch: cs-jarm-watch-01        query: censys <fingerprint_sha256>
object: 198.51.100.44:443
first_seen: 2026-12-01T04:10Z   previous state: absent (12 runs)
also observed: new domain update2[.]example[.]net
verify: certificate match confirmed; ownership unconfirmed
next: /c2-tool-exposure-check ladder, then /node-role-hypothesis
```

Every alert carries: the watch name, the query, the object, the transition, the previous state and the next step. Anything less and the recipient has to redo the work to understand the mail.

## Signature rot

Monitors decay. Indicators die, kits are recompiled, favicons are changed. Detect rot before the stakeholder does:

- **Zero results for N consecutive runs** — either the target is gone or the query is broken. Test the query against a known-good historical value.
- **Everything matches** — the query has become generic (a port, a title, an ASN). Rescreen with `/pivot-noise-suppression`.
- **Only ever "stable"** — the object is inert; retire the watch.
- **Only ever "new"** — `first_seen` is not being stored.

Review every monitor quarterly against these four symptoms.

## Failure modes

- **Census instead of delta.** Mailing the full result set each run until people filter it.
- **`first_seen` missing.** Every run reports every host as new; credibility gone in a week.
- **Alert storms.** A monitor returning hundreds of "new" hosts is a broken query, not a busy campaign.
- **No expiry.** Watches outlive the campaign by years and quietly become part of the background.
- **Monitoring the indicator instead of the capability.** Watching a domain that will rotate in three days, instead of the certificate that will not.
- **Unattended failures.** Silent auth errors and quota exhaustion look exactly like "nothing changed".

## Related skills

| Need | Skill |
|---|---|
| Build the underlying hunt | `/c2-hunting-queries`, `/fingerprint-pivoting` |
| Verify a new hit | `/c2-tool-exposure-check`, `/node-role-hypothesis` |
| Score and rank new arrivals | `/infrastructure-hunt-scoring` |
| Record the investigation | `/infra-pivot-graph`, `/campaign-tracking` |
| Act on a confirmed change | `/defensive-playbook-generation` |
| Collection hygiene | `/pivot-noise-suppression` |
| Product for stakeholders | `/intelligence-writing` |

Scheduling note: if this workspace has a scheduler, express the cadence as a scheduled prompt with the query, the stored-state path and the delta logic in the instruction — a scheduled run does not inherit this conversation's context.
