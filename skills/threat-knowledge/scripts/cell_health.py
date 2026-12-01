#!/usr/bin/env python3
"""Report the freshness of the pack's knowledge cells.

Reads the YAML frontmatter of every SKILL.md whose metadata declares
`category: knowledge-cell`, compares `last_updated` against a refresh cadence,
and classifies each cell as current, aging or stale.

Standard library only. No network, no keys.

Exit codes
  0  every cell is current or aging
  1  at least one cell is stale (only with --fail-on-stale)
  3  bad arguments or no cells found

Examples
  python3 skills/threat-knowledge/scripts/cell_health.py
  python3 skills/threat-knowledge/scripts/cell_health.py --json
  python3 skills/threat-knowledge/scripts/cell_health.py --fail-on-stale --today 2027-01-15
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

EXIT_OK = 0
EXIT_STALE = 1
EXIT_ARGS = 3

DEFAULT_CADENCE_DAYS = 90
CONFIDENCE_ORDER = ["low", "moderate", "high"]


def find_cells(root: Path) -> list[Path]:
    return sorted(root.glob("*/SKILL.md"))


def frontmatter(text: str) -> dict[str, str]:
    """Flatten the YAML frontmatter into a flat string dict (two levels deep)."""
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    block = text[3:end]
    out: dict[str, str] = {}
    for raw in block.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if ":" not in raw:
            continue
        key, _, value = raw.partition(":")
        value = value.strip().strip('"').strip("'")
        out[key.strip()] = value
    return out


def parse_date(value: str) -> dt.date | None:
    value = (value or "").strip()
    if not value:
        return None
    try:
        return dt.date.fromisoformat(value[:10])
    except ValueError:
        return None


def decay(confidence: str, periods_late: int) -> str:
    """One confidence notch per full cadence period past the cadence itself."""
    current = (confidence or "").strip().lower()
    if current not in CONFIDENCE_ORDER:
        return "unknown"
    idx = CONFIDENCE_ORDER.index(current)
    idx = max(0, idx - max(0, periods_late))
    return CONFIDENCE_ORDER[idx]


def assess(
    path: Path, today: dt.date, cadence_default: int, root: Path
) -> dict[str, object]:
    text = path.read_text(encoding="utf-8", errors="replace")
    fm = frontmatter(text)

    name = fm.get("name") or path.parent.name
    last = parse_date(fm.get("last_updated", "")) or parse_date(fm.get("updated", ""))
    created = parse_date(fm.get("created", ""))

    cadence = cadence_default
    raw_cadence = fm.get("refresh_days", "")
    if raw_cadence.isdigit():
        cadence = int(raw_cadence)

    confidence = (fm.get("confidence") or "").strip().lower()

    record: dict[str, object] = {
        "name": name,
        "path": str(path.relative_to(root.parent)),
        "category": fm.get("category", ""),
        "last_updated": last.isoformat() if last else None,
        "created": created.isoformat() if created else None,
        "update_count": fm.get("update_count") or "",
        "confidence": confidence or "unstated",
        "cadence_days": cadence,
    }

    if last is None:
        record.update(
            age_days=None,
            state="undated",
            action="add metadata.last_updated to the frontmatter",
            decayed_confidence="unknown",
            note="no last_updated date; treat as stale until dated",
        )
        return record

    age = (today - last).days
    record["age_days"] = age

    if age <= cadence:
        state, action = "current", "none"
        periods_late = 0
    elif age <= 2 * cadence:
        state, action = "aging", f"refresh within {2 * cadence - age} days"
        periods_late = 0
    else:
        state = "stale"
        periods_late = (age - cadence) // cadence
        action = "refresh now, or label the cell as stale when it is cited"

    record["state"] = state
    record["action"] = action
    record["decayed_confidence"] = decay(confidence, periods_late)
    return record


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="cell_health.py",
        description="Report knowledge-cell freshness against a refresh cadence.",
    )
    ap.add_argument(
        "--skills-root",
        default=None,
        help="directory holding the skill folders (default: skills/ beside the repo root)",
    )
    ap.add_argument(
        "--cadence-days",
        type=int,
        default=DEFAULT_CADENCE_DAYS,
        help=f"default refresh cadence in days (default {DEFAULT_CADENCE_DAYS})",
    )
    ap.add_argument(
        "--today",
        default=None,
        help="override today's date (YYYY-MM-DD), for reproducible runs",
    )
    ap.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    ap.add_argument(
        "--fail-on-stale",
        action="store_true",
        help="exit 1 when any cell is stale or undated",
    )
    args = ap.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[3]
    root = Path(args.skills_root) if args.skills_root else repo_root / "skills"

    if not root.is_dir():
        print(f"error: skills directory not found: {root}", file=sys.stderr)
        return EXIT_ARGS

    today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()

    cells = []
    for path in find_cells(root):
        fm = frontmatter(path.read_text(encoding="utf-8", errors="replace"))
        if fm.get("category") != "knowledge-cell":
            continue
        cells.append(assess(path, today, args.cadence_days, root))

    if not cells:
        print(f"error: no knowledge cells found under {root}", file=sys.stderr)
        return EXIT_ARGS

    order = {"undated": 0, "stale": 1, "aging": 2, "current": 3}
    cells.sort(key=lambda c: (order.get(str(c["state"]), 9), str(c["name"])))

    stale = [c for c in cells if c["state"] in ("stale", "undated")]

    if args.json:
        print(
            json.dumps(
                {
                    "today": today.isoformat(),
                    "cadence_days": args.cadence_days,
                    "cells": cells,
                    "summary": {
                        "total": len(cells),
                        "current": sum(1 for c in cells if c["state"] == "current"),
                        "aging": sum(1 for c in cells if c["state"] == "aging"),
                        "stale": sum(1 for c in cells if c["state"] == "stale"),
                        "undated": sum(1 for c in cells if c["state"] == "undated"),
                    },
                },
                indent=2,
            )
        )
    else:
        print(f"Knowledge cells as of {today.isoformat()} (cadence {args.cadence_days}d)\n")
        width = max(len(str(c["name"])) for c in cells)
        for c in cells:
            age = f"{c['age_days']}d" if c["age_days"] is not None else "-"
            print(
                f"  {str(c['name']).ljust(width)}  {str(c['state']).ljust(8)} "
                f"{age:>5}  {str(c['last_updated'] or '-'):<10} "
                f"{str(c['confidence']):<9} -> {c['decayed_confidence']}"
            )
        print()
        print(
            f"  {len(cells)} cells · "
            f"{sum(1 for c in cells if c['state'] == 'current')} current · "
            f"{sum(1 for c in cells if c['state'] == 'aging')} aging · "
            f"{len(stale)} stale"
        )
        if stale:
            print("\n  Action:")
            for c in stale:
                print(f"    {c['name']}: {c['action']}")

    if args.fail_on_stale and stale:
        return EXIT_STALE
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
