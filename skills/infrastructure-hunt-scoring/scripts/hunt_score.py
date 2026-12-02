#!/usr/bin/env python3
"""Explainable infrastructure hunt scoring.

Scores candidate hosts from corroborating passive signals without double counting:
each signal kind contributes its weight once, independent providers add a bonus, and
a shared-infrastructure marker takes points away instead of adding them.

Standard library only. No network.

Usage
  python3 scripts/hunt_score.py --input candidates.json
  python3 scripts/hunt_score.py --input candidates.json --json --min-score 40

Input (JSON)
  {"candidates": [
     {"value": "203.0.113.42",
      "shared_infra_flags": ["cloudflare"],          # optional
      "signals": [
        {"kind": "certificate_sha256", "provider": "censys", "value": "a1b2..."},
        {"kind": "jarm", "provider": "shodan", "value": "29d29d..."}
      ]}
  ]}

Exit codes
  0  scoring ran
  3  bad arguments or unreadable input
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

EXIT_OK = 0
EXIT_ARGS = 3

# Per-signal-kind weight. A kind counts once per candidate, however many providers saw it.
SIGNAL_WEIGHTS = {
    "certificate_sha256": 35,
    "ja4x": 25,
    "http_body_hash": 18,
    "http_headers_hash": 18,
    "favicon_hash": 12,
    "certificate_subject": 12,
    "certificate_issuer": 10,
    "ja4": 9,
    "banner": 8,
    "jarm": 7,
    "ja3s": 7,
    "http_title": 7,
    "http_server": 5,
    "nameserver": 5,
    "registrar": 4,
    "port": 2,
    "asn": 2,
    "tld": 2,
}

# Kinds that are shared by design: they corroborate, but they cannot carry a hunt alone.
WEAK_KINDS = {"asn", "tld", "port", "registrar", "nameserver", "http_server", "certificate_issuer"}

PROVIDER_BONUS = 10          # per extra independent provider
SHARED_PENALTY = -20         # shared/CDN marker
SCORE_CAP = 100
MIN_SIGNALS = 2              # a single signal can never reach High

# Confidence thresholds: (score, min distinct signals, min providers)
HIGH = (65, 2, 2)
MEDIUM = (40, 2, 0)
LOW = (20, 0, 0)


def confidence_for(score: int, n_signals: int, n_providers: int) -> str:
    if score >= HIGH[0] and n_signals >= HIGH[1] and n_providers >= HIGH[2]:
        return "high"
    if score >= MEDIUM[0] and n_signals >= MEDIUM[1]:
        return "medium"
    if score >= LOW[0]:
        return "low"
    return "insufficient"


def score_candidate(cand: dict) -> dict:
    value = str(cand.get("value") or cand.get("candidate") or "?")
    shared = [str(s) for s in (cand.get("shared_infra_flags") or [])]

    best: dict[str, dict] = {}
    providers: set[str] = set()
    for sig in cand.get("signals") or []:
        kind = str(sig.get("kind") or "").strip().lower()
        if not kind:
            continue
        weight = SIGNAL_WEIGHTS.get(kind, 0)
        provider = str(sig.get("provider") or "unknown").strip().lower()
        providers.add(provider)
        current = best.get(kind)
        if current is None:
            best[kind] = {
                "kind": kind,
                "weight": weight,
                "providers": [provider],
                "value": sig.get("value"),
            }
        else:
            if provider not in current["providers"]:
                current["providers"].append(provider)
            # Keep the highest-weight entry's value, but never add the weight twice.
            if weight > current["weight"]:
                current["weight"] = weight
                current["value"] = sig.get("value")

    distinct_signals = [s for s in best.values() if s["weight"] > 0]
    unknown_kinds = sorted(k for k, s in best.items() if s["weight"] == 0)
    base = sum(s["weight"] for s in distinct_signals)
    extra_providers = max(len(providers) - 1, 0)
    bonus = PROVIDER_BONUS * extra_providers
    penalty = SHARED_PENALTY if shared else 0
    score = max(0, min(SCORE_CAP, base + bonus + penalty))

    weak_only = bool(distinct_signals) and all(s["kind"] in WEAK_KINDS for s in distinct_signals)
    confidence = confidence_for(score, len(distinct_signals), len(providers))
    if weak_only and confidence == "high":
        confidence = "medium"
    if len(distinct_signals) < MIN_SIGNALS and confidence == "high":
        confidence = "medium"

    notes: list[str] = []
    if shared:
        notes.append(
            f"shared-infrastructure marker ({', '.join(shared[:3])}): -{-SHARED_PENALTY} points, "
            "and do not block this candidate by IP"
        )
    if extra_providers:
        notes.append(f"{extra_providers} extra independent provider(s): +{bonus}")
    if weak_only:
        notes.append("only weak/shared signal kinds present: confidence capped at medium")
    if len(distinct_signals) < MIN_SIGNALS:
        notes.append("fewer than two distinct signals: cannot reach high confidence")
    if unknown_kinds:
        notes.append(f"ignored unknown signal kinds: {', '.join(unknown_kinds[:5])}")

    return {
        "candidate": value,
        "score": score,
        "confidence": confidence,
        "distinct_signals": len(distinct_signals),
        "providers": sorted(providers),
        "base_score": base,
        "provider_bonus": bonus,
        "shared_penalty": penalty,
        "signals": sorted(
            ({"kind": s["kind"], "weight": s["weight"], "providers": s["providers"]}
             for s in distinct_signals),
            key=lambda s: -s["weight"],
        ),
        "notes": notes,
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="hunt_score.py", description="Explainable infrastructure hunt scoring."
    )
    ap.add_argument("--input", help="candidates JSON file (default: stdin)")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    ap.add_argument("--min-score", type=int, default=0, help="drop candidates below this score")
    args = ap.parse_args(argv)

    try:
        payload = (
            json.loads(Path(args.input).read_text(encoding="utf-8"))
            if args.input
            else json.loads(sys.stdin.read() or "{}")
        )
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: could not read candidates: {exc}", file=sys.stderr)
        return EXIT_ARGS

    cands = payload.get("candidates") if isinstance(payload, dict) else payload
    if not isinstance(cands, list) or not cands:
        print("error: input needs a non-empty 'candidates' list", file=sys.stderr)
        return EXIT_ARGS

    scored = [score_candidate(c) for c in cands if isinstance(c, dict)]
    scored = [s for s in scored if s["score"] >= args.min_score]
    scored.sort(key=lambda s: (-s["score"], s["candidate"]))

    if args.json:
        print(json.dumps({"candidates": scored, "count": len(scored)}, indent=2))
        return EXIT_OK

    print(f"Infrastructure hunt scoring — {len(scored)} candidate(s)\n")
    for s in scored:
        print(f"  {s['confidence'].upper():<12} {s['score']:>3}  {s['candidate']}")
        print(
            f"    base {s['base_score']} + bonus {s['provider_bonus']} "
            f"{s['shared_penalty']:+d} = {s['score']}   "
            f"signals {s['distinct_signals']}  providers {len(s['providers'])}"
        )
        for sig in s["signals"][:6]:
            print(f"      {sig['kind']:<20} {sig['weight']:>3}  via {', '.join(sig['providers'][:3])}")
        for note in s["notes"]:
            print(f"    ! {note}")
        print()
    print("  A score is a hunt queue position, not a verdict. Corroboration across")
    print("  independent providers is what the number is actually measuring.")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
