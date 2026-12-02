#!/usr/bin/env python3
"""Rarity-weighted attribution scoring over MITRE ATT&CK.

Scores candidate threat groups against a set of enriched indicators, weighting
each piece of evidence by how rare it is across the ATT&CK corpus, then applying
hard caps that stop a shared tool from being read as a fingerprint.

Standard library only. No network. Refuses to guess when the dataset is absent.

Usage
  python3 scripts/rarity_score.py --input evidence.json
  python3 scripts/rarity_score.py --input evidence.json --kb mitre-attack/enterprise-attack.json --json
  cat evidence.json | python3 scripts/rarity_score.py

Input (JSON)
  {"items": [
     {"ioc": "203.0.113.42", "is_seed": true, "scale": 0.9,
      "actors": ["APT29"],                       # explicit actor fields from a provider
      "tags": ["Cobalt Strike", "phishing"],      # free text: tags, pulse names, cert subjects
      "malware": ["Cobalt Strike"],               # malware / tool family names
      "techniques": ["T1566.001"]}                # ATT&CK technique IDs
  ]}

Output
  Ranked candidates with per-evidence weights, rarity, the confidence after caps,
  the reason for any cap, and the guard rails that were applied.

Exit codes
  0  scoring ran (candidates may be empty: that is a finding, not an error)
  3  bad arguments, unreadable input, or missing ATT&CK dataset
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_ARGS = 3

# Scoring constants. Changing these changes the model's behaviour, not its accuracy.
W_MENTION = 30.0
W_SOFTWARE = 14.0
W_TECHNIQUE = 2.0
TECHNIQUE_CAP = 16.0
SATURATION = 55.0
RARE_THRESHOLD = 0.50
CAP_ONE_RARE = 49
CAP_COMMODITY = 20
CAP_SINGLE_DIMENSION = 54
MIN_PATH_SCALE = 0.35
INDEPENDENT_DIMENSIONS = ("infrastructure", "malware", "ttp", "reported")

ALIAS_STOPLIST = {
    "the", "group", "team", "apt", "actor", "unknown", "unidentified",
    "threat", "cluster", "campaign", "state", "sponsored",
}

COMMODITY_SOFTWARE_NORMS = {
    "cobaltstrike", "mimikatz", "metasploit", "powershell", "empire", "ps1",
    "psexec", "impacket", "bloodhound", "sharphound", "rubeus", "certify",
    "adfind", "nltest", "net", "whoami", "cmd", "rundll32", "regsvr32",
    "certutil", "bitsadmin", "mshta", "wmic", "schtasks", "sc",
    "ngrok", "plink", "putty", "winscp", "7zip", "winrar", "curl", "wget",
    "procdump", "processhacker", "anydesk", "teamviewer", "screenconnect",
    "atera", "splashtop", "rustdesk", "chisel", "frp", "ligolo", "sliver",
    "mythic", "havoc", "bruteratel", "covenant", "poshc2", "asyncrat",
    "njrat", "quasarrat", "remcos", "nanocore", "netwire", "darkcomet",
    "redline", "raccoon", "vidar", "lumma", "agenttesla", "formbook",
    "lokibot", "xworm", "qakbot", "emotet", "icedid", "trickbot",
}

COMMODITY_CEILING = 0.28


def norm_token(value: Any) -> str:
    text = str(value or "").lower().strip()
    text = re.sub(r"^(win|elf|osx|apk|ps1|js|php|py|vbs|win32|win64)[._\-]", "", text)
    return re.sub(r"[^a-z0-9]", "", text)


def load_attack(path: Path) -> dict[str, Any]:
    """Build {groups: [{name, aliases, software:[names], techniques:[ids]}]} from a STIX bundle."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    objects = raw.get("objects") if isinstance(raw, dict) else raw
    if not isinstance(objects, list):
        raise ValueError("not a STIX bundle: no objects list")

    by_id: dict[str, dict[str, Any]] = {}
    for obj in objects:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        by_id[obj.get("id", "")] = obj

    groups: dict[str, dict[str, Any]] = {}
    for obj in objects:
        if obj.get("type") != "intrusion-set" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        groups[obj["id"]] = {
            "name": obj.get("name", ""),
            "aliases": list(obj.get("aliases") or obj.get("x_mitre_aliases") or []),
            "software": set(),
            "techniques": set(),
        }

    for obj in objects:
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "uses":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        src, dst = obj.get("source_ref", ""), obj.get("target_ref", "")
        group = groups.get(src)
        if not group:
            continue
        target = by_id.get(dst)
        if not target:
            continue
        if target.get("type") in {"malware", "tool"}:
            name = target.get("name")
            if name:
                group["software"].add(name)
                for alias in target.get("x_mitre_aliases") or []:
                    group["software"].add(alias)
        elif target.get("type") == "attack-pattern":
            tid = ""
            for ref in target.get("external_references") or []:
                if ref.get("source_name") == "mitre-attack":
                    tid = str(ref.get("external_id") or "").upper()
                    break
            if tid:
                group["techniques"].add(tid)

    out = []
    for g in groups.values():
        out.append(
            {
                "name": g["name"],
                "aliases": sorted({a for a in g["aliases"] if a}),
                "software": sorted(g["software"]),
                "techniques": sorted(g["techniques"]),
            }
        )
    out.sort(key=lambda g: g["name"])
    return {"groups": out}


class Scorer:
    def __init__(self, kb: dict[str, Any]) -> None:
        self.groups = kb.get("groups") or []
        self.n = max(sum(1 for g in self.groups if g.get("software")), 2)
        self.sw_index: dict[str, list[int]] = {}
        self.sw_canonical: dict[str, str] = {}
        self.tech_df: dict[str, int] = {}
        self.patterns: list[tuple[re.Pattern[str], int, str]] = []

        for idx, g in enumerate(self.groups):
            seen: set[str] = set()
            for name in g.get("software") or []:
                key = norm_token(name)
                if key and len(key) >= 3 and key not in seen:
                    seen.add(key)
                    self.sw_index.setdefault(key, []).append(idx)
                    self.sw_canonical.setdefault(key, name)
            for tid in g.get("techniques") or []:
                self.tech_df[tid] = self.tech_df.get(tid, 0) + 1
            for name in [g.get("name", ""), *(g.get("aliases") or [])]:
                clean = str(name or "").strip()
                if len(clean) < 4 or clean.lower() in ALIAS_STOPLIST:
                    continue
                parts = [p for p in re.split(r"[\s\-_./]+", clean.lower()) if p]
                if not parts:
                    continue
                flex = r"[\s\-_.]?".join(re.escape(p) for p in parts)
                self.patterns.append(
                    (re.compile(rf"(?<![a-z0-9]){flex}(?![a-z0-9])", re.I), idx, clean)
                )

    def idf(self, df: int) -> float:
        df = max(df, 1)
        return math.log(1.0 + self.n / df) / math.log(1.0 + self.n)

    def software_rarity(self, key: str) -> tuple[float, int]:
        df = max(len(self.sw_index.get(key, [])), 1)
        rarity = self.idf(df)
        if key in COMMODITY_SOFTWARE_NORMS:
            rarity = min(rarity, COMMODITY_CEILING)
        return rarity, df

    def evaluate(self, items: list[dict[str, Any]], top_n: int = 5) -> dict[str, Any]:
        candidates: dict[int, dict[str, Any]] = {}
        mention_seen: dict[tuple[int, str, bool], dict[str, Any]] = {}
        sw_seen: dict[tuple[int, str], dict[str, Any]] = {}
        tech_hits: dict[int, dict[str, dict[str, Any]]] = {}

        def ensure(gi: int) -> dict[str, Any]:
            return candidates.setdefault(
                gi, {"group": self.groups[gi], "evidence": [], "raw_score": 0.0}
            )

        def touch(ev: dict[str, Any], ioc: str, scale: float) -> None:
            if ioc and ioc not in ev["iocs"]:
                ev["iocs"].append(ioc)
            ev["scale"] = max(ev["scale"], scale)

        for item in items:
            ioc = str(item.get("ioc") or "investigation")
            is_seed = bool(item.get("is_seed", True))
            scale = max(0.15, min(1.0, float(item.get("scale", 1.0))))
            actors = {str(x).strip() for x in (item.get("actors") or []) if len(str(x).strip()) >= 3}
            tags = {str(x).strip() for x in (item.get("tags") or []) if len(str(x).strip()) >= 3}

            for text in actors | tags:
                low = text.lower()
                direct = text in actors
                for pattern, gi, matched in self.patterns:
                    if not pattern.search(low):
                        continue
                    key = (gi, norm_token(matched), is_seed)
                    ev = mention_seen.get(key)
                    if ev is None:
                        where = "seed indicator intel" if is_seed else f"linked asset ({ioc})"
                        ev = {
                            "kind": "mention",
                            "dimension": "reported" if is_seed else "infrastructure",
                            "detail": f'"{matched}" matched in {where}',
                            "base_weight": W_MENTION * (1.25 if direct else 1.0),
                            "rarity": 1.0,
                            "scale": 0.0,
                            "iocs": [],
                            "matched_term": matched,
                        }
                        mention_seen[key] = ev
                        ensure(gi)["evidence"].append(ev)
                    touch(ev, ioc, scale)

            malware_inputs = list(item.get("malware") or [])
            for tag in tags:
                if norm_token(tag) in self.sw_index:
                    malware_inputs.append(tag)

            for family in malware_inputs:
                key = norm_token(family)
                if not key or key not in self.sw_index:
                    continue
                rarity, df = self.software_rarity(key)
                canonical = self.sw_canonical.get(key, family)
                for gi in self.sw_index[key]:
                    sw_key = (gi, key)
                    ev = sw_seen.get(sw_key)
                    if ev is None:
                        tier = "rare/distinctive" if rarity >= RARE_THRESHOLD else "shared/commodity"
                        ev = {
                            "kind": "software",
                            "dimension": "malware",
                            "detail": f"{canonical} is used by {self.groups[gi]['name']} "
                            f"({tier}, {df} ATT&CK group(s))",
                            "base_weight": W_SOFTWARE * rarity * 2.0,
                            "rarity": rarity,
                            "scale": 0.0,
                            "iocs": [],
                            "matched_term": canonical,
                        }
                        sw_seen[sw_key] = ev
                        ensure(gi)["evidence"].append(ev)
                    touch(ev, ioc, scale)

            for raw_tid in item.get("techniques") or []:
                tid = str(raw_tid).strip().upper()
                if not tid:
                    continue
                for gi, g in enumerate(self.groups):
                    if tid not in (g.get("techniques") or []):
                        continue
                    bucket = tech_hits.setdefault(gi, {})
                    if tid not in bucket:
                        rarity = self.idf(self.tech_df.get(tid, 1))
                        bucket[tid] = {
                            "kind": "technique",
                            "dimension": "ttp",
                            "detail": f"{tid} matches {g['name']} ATT&CK profile",
                            "base_weight": W_TECHNIQUE * rarity * 2.0,
                            "rarity": rarity,
                            "scale": 0.0,
                            "iocs": [],
                            "matched_term": tid,
                        }
                    touch(bucket[tid], ioc, scale)

        # Technique overlap may support a candidate, never create one.
        for gi, bucket in tech_hits.items():
            if gi not in candidates:
                continue
            running = 0.0
            for ev in sorted(bucket.values(), key=lambda e: -(e["base_weight"] * e["scale"])):
                weight = ev["base_weight"] * ev["scale"]
                if running + weight > TECHNIQUE_CAP:
                    break
                running += weight
                candidates[gi]["evidence"].append(ev)

        ranked = []
        for cand in candidates.values():
            for ev in cand["evidence"]:
                ev["weight"] = ev["base_weight"] * ev["scale"]
            raw = sum(ev["weight"] for ev in cand["evidence"])
            conf = int(round(100.0 * (1.0 - math.exp(-raw / SATURATION))))

            strong_mention = any(
                ev["kind"] == "mention" and ev["scale"] >= MIN_PATH_SCALE for ev in cand["evidence"]
            )
            rare_sw = sum(
                1
                for ev in cand["evidence"]
                if ev["kind"] == "software"
                and ev["rarity"] >= RARE_THRESHOLD
                and ev["scale"] >= MIN_PATH_SCALE
            )

            reason = None
            if strong_mention or rare_sw >= 2:
                pass
            elif rare_sw == 1:
                if conf > CAP_ONE_RARE:
                    reason = (
                        f"capped at Moderate ({CAP_ONE_RARE}%): one distinctive family only, "
                        "no direct mention"
                    )
                conf = min(conf, CAP_ONE_RARE)
            else:
                if conf > CAP_COMMODITY:
                    reason = (
                        f"capped at Low ({CAP_COMMODITY}%): evidence is commodity or shared tooling only"
                    )
                conf = min(conf, CAP_COMMODITY)

            dims = {
                ev["dimension"]
                for ev in cand["evidence"]
                if ev["dimension"] in INDEPENDENT_DIMENSIONS and ev["scale"] >= MIN_PATH_SCALE
            }
            if conf >= 55 and len(dims) < 2:
                conf = CAP_SINGLE_DIMENSION
                reason = (
                    f"capped at Moderate ({CAP_SINGLE_DIMENSION}%): High needs two independent "
                    "evidence dimensions"
                )

            ranked.append(
                {
                    "group": cand["group"]["name"],
                    "aliases": cand["group"].get("aliases", []),
                    "confidence": conf,
                    "raw_score": round(raw, 1),
                    "dimensions": sorted(dims),
                    "capped_reason": reason,
                    "evidence": sorted(
                        (
                            {
                                "kind": ev["kind"],
                                "dimension": ev["dimension"],
                                "detail": ev["detail"],
                                "rarity": round(ev["rarity"], 2),
                                "scale": round(ev["scale"], 2),
                                "weight": round(ev["weight"], 1),
                                "iocs": ev["iocs"][:8],
                            }
                            for ev in cand["evidence"]
                        ),
                        key=lambda e: -e["weight"],
                    ),
                }
            )

        ranked.sort(key=lambda c: (-c["confidence"], -c["raw_score"], c["group"]))
        top = ranked[: max(1, min(top_n, 15))]

        return {
            "corpus": {"groups": len(self.groups), "denominator_n": self.n},
            "candidate_count": len(ranked),
            "candidates": top,
            "guard_rails_applied": [
                f"Commodity/sharable tooling is rarity-capped at {COMMODITY_CEILING} and, alone, "
                f"cannot exceed {CAP_COMMODITY}%.",
                f"Technique overlap is capped at {TECHNIQUE_CAP} points and never creates a candidate.",
                f"High confidence (>=55%) requires two independent dimensions.",
                "Victimology and operational tempo are not assessed by this script.",
            ],
            "note": (
                "No group reached the evidence threshold. An indicator can be malicious without "
                "being attributable to a named actor."
                if not top
                else "Attribution is probabilistic. Shared tooling, reused infrastructure and false "
                "flags all produce plausible candidates. Treat the output as hypotheses."
            ),
        }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="rarity_score.py",
        description="Rarity-weighted attribution scoring over the MITRE ATT&CK group corpus.",
    )
    ap.add_argument("--input", help="evidence JSON file (default: stdin)")
    ap.add_argument(
        "--kb",
        default="mitre-attack/enterprise-attack.json",
        help="MITRE ATT&CK STIX bundle (default: mitre-attack/enterprise-attack.json)",
    )
    ap.add_argument("--top", type=int, default=5, help="candidates to return (default 5)")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of a report")
    args = ap.parse_args(argv)

    kb_path = Path(args.kb)
    if not kb_path.exists():
        print(
            f"error: ATT&CK dataset not found at {kb_path}\n"
            "       run ./scripts/download-mitre.sh (see the /mitre-attack skill) or pass --kb",
            file=sys.stderr,
        )
        return EXIT_ARGS

    try:
        payload = (
            json.loads(Path(args.input).read_text(encoding="utf-8"))
            if args.input
            else json.loads(sys.stdin.read() or "{}")
        )
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: could not read evidence JSON: {exc}", file=sys.stderr)
        return EXIT_ARGS

    items = payload.get("items") if isinstance(payload, dict) else payload
    if not isinstance(items, list) or not items:
        print("error: evidence JSON needs a non-empty 'items' list", file=sys.stderr)
        return EXIT_ARGS

    try:
        kb = load_attack(kb_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: could not load ATT&CK corpus: {exc}", file=sys.stderr)
        return EXIT_ARGS

    result = Scorer(kb).evaluate(items, top_n=args.top)

    if args.json:
        print(json.dumps(result, indent=2))
        return EXIT_OK

    print(
        f"Rarity-weighted attribution over {result['corpus']['groups']} ATT&CK groups "
        f"(N={result['corpus']['denominator_n']} with software)\n"
    )
    if not result["candidates"]:
        print("  No candidate reached the threshold.")
        print(f"  {result['note']}")
        return EXIT_OK

    for cand in result["candidates"]:
        print(f"  {cand['group']}  {cand['confidence']}%  raw {cand['raw_score']}")
        if cand["capped_reason"]:
            print(f"    cap: {cand['capped_reason']}")
        print(f"    dimensions: {', '.join(cand['dimensions']) or 'none'}")
        for ev in cand["evidence"][:6]:
            print(
                f"      {ev['kind']:<9} w={ev['weight']:>5}  rarity={ev['rarity']:<5} "
                f"scale={ev['scale']:<5} {ev['detail']}"
            )
        print()

    print("  " + result["note"])
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
