#!/usr/bin/env python3
"""Evidence-strength clustering for infrastructure and samples.

Turns a pile of shared features into a relationship verdict per pair, then into a
cluster suggestion. Strength is per feature kind, and a relationship needs either two
strong overlaps from different categories or a strong overlap plus support — so three
shared CDN addresses can never form a cluster.

Standard library only. No network.

Usage
  python3 scripts/cluster_strength.py --input features.json
  python3 scripts/cluster_strength.py --input features.json --json

Input (JSON)
  {"shared_features": [
     {"kind": "certificate_sha256", "value": "a1b2", "entities": ["A", "B"]},
     {"kind": "config_key",         "value": "Gq7x", "entities": ["A", "B"]},
     {"kind": "asn",                "value": "13335", "entities": ["A", "B"]}
   ],
   "contradictions": [
     {"kind": "protocol", "value": "tls13-vs-plain", "entities": ["A", "B"]}
   ]}

Exit codes
  0  analysis ran
  3  bad arguments or unreadable input
"""

from __future__ import annotations

import argparse
import itertools
import json
import sys
from pathlib import Path

EXIT_OK = 0
EXIT_ARGS = 3

STRONG, SUPPORTING, WEAK, CONTRADICTING = "STRONG", "SUPPORTING", "WEAK", "CONTRADICTING"

# kind -> (category, label, strength)
FEATURE_RULES: dict[str, tuple[str, str, str]] = {
    "hash": ("MALWARE", "exact hash overlap", STRONG),
    "tlsh": ("MALWARE", "TLSH similarity", SUPPORTING),
    "ssdeep": ("MALWARE", "ssdeep similarity", SUPPORTING),
    "imphash": ("MALWARE", "imphash overlap", SUPPORTING),
    "rich_hash": ("MALWARE", "rich header hash overlap", SUPPORTING),
    "yara": ("MALWARE", "same YARA rule hit", SUPPORTING),
    "malware_family": ("MALWARE", "same malware family label", WEAK),
    "config": ("CONFIGURATION", "shared config value", STRONG),
    "config_key": ("CONFIGURATION", "shared config key", STRONG),
    "campaign": ("CONFIGURATION", "shared campaign identifier", STRONG),
    "pdb": ("DEVELOPER_ARTIFACT", "shared PDB path", STRONG),
    "protocol": ("PROTOCOL", "shared protocol implementation", STRONG),
    "jarm": ("PROTOCOL", "shared JARM", SUPPORTING),
    "ja3": ("PROTOCOL", "shared JA3", SUPPORTING),
    "ja3s": ("PROTOCOL", "shared JA3S", SUPPORTING),
    "ja4": ("PROTOCOL", "shared JA4", SUPPORTING),
    "ja4x": ("PROTOCOL", "shared JA4X", SUPPORTING),
    "user_agent": ("PROTOCOL", "shared user agent", SUPPORTING),
    "uri_path": ("PROTOCOL", "shared URI path", SUPPORTING),
    "domain": ("INFRASTRUCTURE", "shared domain", SUPPORTING),
    "ip": ("INFRASTRUCTURE", "shared IP", SUPPORTING),
    "url": ("INFRASTRUCTURE", "shared URL", SUPPORTING),
    "certificate": ("INFRASTRUCTURE", "shared certificate", SUPPORTING),
    "certificate_sha256": ("INFRASTRUCTURE", "shared certificate", SUPPORTING),
    "pdns": ("INFRASTRUCTURE", "passive DNS overlap", SUPPORTING),
    "favicon_hash": ("INFRASTRUCTURE", "shared favicon hash", SUPPORTING),
    "nameserver": ("INFRASTRUCTURE", "shared nameserver pair", SUPPORTING),
    "asn": ("INFRASTRUCTURE", "same ASN", WEAK),
    "registrar": ("INFRASTRUCTURE", "same registrar", WEAK),
    "mutex": ("BEHAVIOR", "shared mutex or pipe", SUPPORTING),
    "pipe": ("BEHAVIOR", "shared mutex or pipe", SUPPORTING),
    "attack": ("TTP", "shared ATT&CK technique", WEAK),
    "country": ("VICTIMOLOGY", "same victim country", WEAK),
    "cti_reference": ("CTI_REFERENCE", "cited in the same reporting", SUPPORTING),
}

CONTRADICTION_RULES: dict[str, str] = {
    "protocol": "protocol mismatch",
    "architecture": "architecture mismatch",
    "config_schema": "config schema mismatch",
    "victimology": "victimology mismatch",
    "code_lineage": "code lineage mismatch",
}

# Values that appear in every hunt and therefore discriminate nothing.
COMMON_VALUES = {
    "mozilla/5.0", "windows", "microsoft", "https", "http", "tcp", "udp",
    "cloudflare", "namecheap", "godaddy", "let's encrypt", "lets encrypt",
    "msvc", "visual studio", "cobalt strike", "t1059", "nginx", "apache",
}


def is_common(value: str) -> bool:
    v = str(value or "").strip().lower()
    return not v or v in COMMON_VALUES or len(v) < 4


def build_evidence(shared: list[dict], contradictions: list[dict]) -> dict[tuple[str, str], list[dict]]:
    per_pair: dict[tuple[str, str], list[dict]] = {}

    for item in shared:
        kind = str(item.get("kind") or "").strip().lower()
        value = str(item.get("value") or "")
        rule = FEATURE_RULES.get(kind)
        if not rule or is_common(value):
            continue
        category, label, strength = rule
        ents = sorted({str(e) for e in (item.get("entities") or []) if str(e).strip()})
        for a, b in itertools.combinations(ents, 2):
            per_pair.setdefault((a, b), []).append(
                {
                    "kind": kind,
                    "category": category,
                    "type": label,
                    "strength": strength,
                    "value": value,
                }
            )

    for item in contradictions:
        kind = str(item.get("kind") or "").strip().lower()
        label = CONTRADICTION_RULES.get(kind)
        if not label:
            continue
        ents = sorted({str(e) for e in (item.get("entities") or []) if str(e).strip()})
        for a, b in itertools.combinations(ents, 2):
            per_pair.setdefault((a, b), []).append(
                {
                    "kind": kind,
                    "category": "CONTRADICTION",
                    "type": label,
                    "strength": CONTRADICTING,
                    "value": str(item.get("value") or ""),
                }
            )
    return per_pair


def classify(evidence: list[dict]) -> tuple[str, str, dict[str, int], int]:
    counts = {STRONG: 0, SUPPORTING: 0, WEAK: 0, CONTRADICTING: 0}
    categories: set[str] = set()
    for item in evidence:
        counts[item["strength"]] = counts.get(item["strength"], 0) + 1
        if item["strength"] in {STRONG, SUPPORTING}:
            categories.add(item["category"])
    ncat = len(categories)

    if counts[CONTRADICTING] and counts[CONTRADICTING] >= counts[STRONG] + counts[SUPPORTING]:
        return "CONTRADICTORY", "Contradicting evidence outweighs the supporting technical overlap.", counts, ncat
    if counts[STRONG] >= 2 and ncat >= 2:
        return "STRONG_RELATIONSHIP", "At least two strong overlaps from different categories.", counts, ncat
    if counts[STRONG] >= 1 and counts[SUPPORTING] >= 3 and ncat >= 3:
        return "STRONG_RELATIONSHIP", "One strong overlap plus three supporting overlaps across three categories.", counts, ncat
    if counts[STRONG] >= 1 and counts[SUPPORTING] >= 1:
        return "MODERATE_RELATIONSHIP", "A strong overlap is supported by additional evidence.", counts, ncat
    if counts[SUPPORTING] >= 3 and ncat >= 2:
        return "MODERATE_RELATIONSHIP", "At least three supporting overlaps across multiple categories.", counts, ncat
    if counts[STRONG] >= 1:
        return (
            "MODERATE_RELATIONSHIP",
            "One strong overlap without corroboration: confirm it is not a shared template or "
            "reused builder before clustering.",
            counts,
            ncat,
        )
    if counts[SUPPORTING] or counts[WEAK]:
        return "WEAK_RELATIONSHIP", "Only supporting or weak overlap exists: a lead, not a cluster.", counts, ncat
    return "INSUFFICIENT_EVIDENCE", "No meaningful technical overlap was found.", counts, ncat


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="cluster_strength.py", description="Evidence-strength clustering of infrastructure."
    )
    ap.add_argument("--input", help="features JSON file (default: stdin)")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    args = ap.parse_args(argv)

    try:
        payload = (
            json.loads(Path(args.input).read_text(encoding="utf-8"))
            if args.input
            else json.loads(sys.stdin.read() or "{}")
        )
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: could not read features: {exc}", file=sys.stderr)
        return EXIT_ARGS

    shared = payload.get("shared_features") or []
    contradictions = payload.get("contradictions") or []
    if not shared and not contradictions:
        print("error: input needs 'shared_features' or 'contradictions'", file=sys.stderr)
        return EXIT_ARGS

    per_pair = build_evidence(shared, contradictions)
    results = []
    for (a, b), evidence in sorted(per_pair.items()):
        label, reason, counts, ncat = classify(evidence)
        results.append(
            {
                "a": a,
                "b": b,
                "verdict": label,
                "reason": reason,
                "counts": counts,
                "categories": ncat,
                "evidence": sorted(
                    {f"{e['type']}: {e['value'][:40]}" for e in evidence}
                )[:12],
            }
        )

    order = {
        "CONTRADICTORY": 0,
        "STRONG_RELATIONSHIP": 1,
        "MODERATE_RELATIONSHIP": 2,
        "WEAK_RELATIONSHIP": 3,
        "INSUFFICIENT_EVIDENCE": 4,
    }
    results.sort(key=lambda r: (order[r["verdict"]], r["a"], r["b"]))

    clustered = [r for r in results if r["verdict"] in {"STRONG_RELATIONSHIP", "MODERATE_RELATIONSHIP"}]
    leads = [r for r in results if r["verdict"] == "WEAK_RELATIONSHIP"]
    contradicted = [r for r in results if r["verdict"] == "CONTRADICTORY"]

    members = sorted({m for r in clustered for m in (r["a"], r["b"])})
    summary = {
        "pairs": len(results),
        "cluster_suggested": bool(clustered),
        "cluster_members": members,
        "lead_pairs": len(leads),
        "contradicted_pairs": len(contradicted),
    }

    if args.json:
        print(json.dumps({"summary": summary, "pairs": results}, indent=2))
        return EXIT_OK

    print(f"Cluster strength — {len(results)} pair(s) with any overlap\n")
    for r in results:
        print(f"  {r['verdict']:<22} {r['a']} ~ {r['b']}")
        print(
            f"    strong {r['counts'][STRONG]} · supporting {r['counts'][SUPPORTING]} · "
            f"weak {r['counts'][WEAK]} · contradicting {r['counts'][CONTRADICTING]} · "
            f"categories {r['categories']}"
        )
        print(f"    {r['reason']}")
        for line in r["evidence"][:6]:
            print(f"      - {line}")
        print()

    print(f"  Cluster: {'suggested' if clustered else 'not supported'} "
          f"{'— members: ' + ', '.join(members) if members else ''}")
    print(f"  {len(leads)} lead pair(s) and {len(contradicted)} contradicted pair(s) excluded from the cluster.")
    print("  A certificate, a favicon hash or a JARM is shared by hosting neighbours as often")
    print("  as by campaigns. Only config, code or protocol artefacts survive that test.")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
