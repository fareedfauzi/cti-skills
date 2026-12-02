#!/usr/bin/env python3
"""Attribution language guardrails.

Lints a draft for sentences that assert more than the evidence can carry:
certainty words, absolute attribution verbs, anonymous authority, undated
currency, commodity-tooling uniqueness, and confidence without a stated basis.

Standard library only. No network.

Usage
  python3 scripts/guardrails.py draft.md
  python3 scripts/guardrails.py draft.md report.md --json
  cat draft.md | python3 scripts/guardrails.py --strict

Exit codes
  0  no blocking findings (warnings may still be present)
  1  at least one blocking finding, and --strict was passed
  3  bad arguments or unreadable input

Rule ids
  AG-01 absolute attribution verb          BLOCK
  AG-02 certainty word                     BLOCK
  AG-03 "attributed to" without a basis    WARN
  AG-04 anonymous authority                WARN
  AG-05 bare state-sponsored label         WARN
  AG-06 commodity tooling as fingerprint   BLOCK
  AG-07 undated currency                   WARN
  AG-08 confidence without basis           WARN
  AG-09 asserted motive or intent          WARN
  AG-10 numeric precision without source   WARN
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

EXIT_OK = 0
EXIT_BLOCK = 1
EXIT_ARGS = 3

COMMODITY = (
    "cobalt strike", "cobaltstrike", "mimikatz", "metasploit", "sliver", "havoc",
    "mythic", "brute ratel", "bruteratel", "poshc2", "asyncrat", "remcos", "njrat",
    "quasarrat", "nanocore", "redline", "agenttesla", "formbook", "icedid",
    "emotet", "qakbot", "trickbot", "meterpreter", "impacket", "psexec",
    "ngrok", "chisel", "ligolo", "anydesk", "teamviewer", "rustdesk",
)

CITATION_MARKERS = (
    "http://", "https://", "according to", "per the", "(source", "source:",
    "citation", "[1]", "[2]", "[3]", "[4]", "telem", "first-party",
    "our own", "observed in",
)

# (id, severity, pattern, message, suggestion)
RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    (
        "AG-01",
        "block",
        re.compile(
            r"\b(?:is|are|was|were)\s+(?:sponsored|operated|run|controlled|directed|tasked)\s+by\b"
            r"|\bis\s+behind\b|\bwas\s+behind\b|\bis\s+the\s+work\s+of\b"
            r"|\bwas\s+carried\s+out\s+by\b|\bhas\s+been\s+attributed\s+to\b",
            re.I,
        ),
        "absolute attribution verb",
        "State the basis instead: 'reported association with', 'assessed as', or name the sponsor "
        "with its citation and the confidence that supports it.",
    ),
    (
        "AG-02",
        "block",
        re.compile(
            r"\b(?:clearly|obviously|undoubtedly|indisputably|definitively|conclusively|"
            r"undeniably|certainly|proves?|proven|irrefutabl[ey]|without\s+doubt)\b",
            re.I,
        ),
        "certainty word",
        "Certainty is not a confidence level. Use the graded wording (assesses, likely, consistent "
        "with) and let the evidence carry the strength.",
    ),
    (
        "AG-03",
        "warn",
        re.compile(r"\battributed\s+to\b|\battribution\s+to\b", re.I),
        "'attributed to' with no stated basis",
        "Name who attributed it and on what evidence. Attribution without a basis is an assertion.",
    ),
    (
        "AG-04",
        "warn",
        re.compile(
            r"\bwidely\s+reported\b|\bindustry\s+sources\b|\bsources\s+(?:say|suggest|indicate)\b"
            r"|\breportedly\b|\bit\s+is\s+(?:believed|thought)\b|\brumou?red\b",
            re.I,
        ),
        "anonymous authority",
        "Three outlets citing one report is one source. Name the primary, or drop the claim.",
    ),
    (
        "AG-05",
        "warn",
        re.compile(
            r"\b(?:state-sponsored|nation-state|state-backed|government-backed)\b"
            r"(?!\s+(?:actor|group|activity|operation)\s+(?:assessed|reported|linked))",
            re.I,
        ),
        "bare state-sponsored label",
        "Say which state, on whose reporting, and at what confidence. The label alone is a "
        "conclusion with the reasoning removed.",
    ),
    (
        "AG-06",
        "block",
        re.compile(
            r"\b(?:unique|distinctive|signature|fingerprint|hallmark|telltale)\b[^.]{0,60}\b(?:"
            + "|".join(re.escape(x) for x in COMMODITY)
            + r")\b|\b(?:"
            + "|".join(re.escape(x) for x in COMMODITY)
            + r")\b[^.]{0,40}\b(?:unique|distinctive|only\s+used\s+by|exclusive\s+to)\b",
            re.I,
        ),
        "commodity tooling treated as a fingerprint",
        "Commodity tooling is shared by dozens of groups. Pivot on it, never attribute with it: "
        "rate it as commodity and require a second, independent dimension.",
    ),
    (
        "AG-07",
        "warn",
        re.compile(r"\b(?:currently|now\s+uses|as\s+of\s+writing|at\s+the\s+time\s+of\s+writing|"
                   r"recently|these\s+days|presently)\b", re.I),
        "undated currency",
        "Date the observation. 'Currently' converts an old finding into a present-tense claim.",
    ),
    (
        "AG-08",
        "warn",
        re.compile(r"\b(?:high|very\s+high)\s+confidence\b", re.I),
        "confidence claim without a stated basis",
        "Confidence must name its basis and cannot exceed the weakest load-bearing claim.",
    ),
    (
        "AG-09",
        "warn",
        re.compile(
            r"\b(?:motivated\s+by|intends?\s+to|aims?\s+to|in\s+order\s+to|for\s+financial\s+gain|"
            r"seeking\s+to)\b",
            re.I,
        ),
        "asserted motive or intent",
        "Intent is inferred from effects. Write 'consistent with' and say what alternative the "
        "same effects would fit.",
    ),
    (
        "AG-10",
        "warn",
        re.compile(r"\b\d{1,3}(?:\.\d+)?\s?%\s+(?:of\s+)?(?:confidence|certainty|likely)\b|\b"
                   r"(?:exactly|precisely)\s+\d+\b", re.I),
        "numeric precision without a source",
        "Give the number a source and a denominator, or drop the false precision.",
    ),
]

URL_RE = re.compile(r"https?://\S+")


def has_citation(sentence: str) -> bool:
    low = sentence.lower()
    if URL_RE.search(sentence):
        return True
    return any(marker in low for marker in CITATION_MARKERS)


def sentences(text: str) -> list[tuple[int, str]]:
    """Yield (line number, sentence) pairs. Line numbers follow the source text."""
    out: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "|", "---", "```")):
            continue
        for part in re.split(r"(?<=[.!?])\s+", stripped):
            if part.strip():
                out.append((lineno, part.strip()))
    return out


def lint(text: str, path: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    for lineno, sentence in sentences(text):
        cited = has_citation(sentence)
        for rule_id, severity, pattern, message, suggestion in RULES:
            match = pattern.search(sentence)
            if not match:
                continue
            # A citation in the same sentence satisfies the basis-dependent rules.
            if rule_id in {"AG-03", "AG-04", "AG-08"} and cited:
                continue
            findings.append(
                {
                    "rule": rule_id,
                    "severity": severity,
                    "file": path,
                    "line": lineno,
                    "match": match.group(0),
                    "message": message,
                    "suggestion": suggestion,
                    "sentence": sentence[:280],
                }
            )
    order = {"block": 0, "warn": 1}
    findings.sort(key=lambda f: (order[str(f["severity"])], str(f["file"]), int(f["line"])))
    return findings


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="guardrails.py",
        description="Lint attribution language against evidence-carrying limits.",
    )
    ap.add_argument("paths", nargs="*", help="files to lint (default: stdin)")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    ap.add_argument(
        "--strict", action="store_true", help="exit 1 when any blocking finding is present"
    )
    ap.add_argument("--max", type=int, default=40, help="findings to print (default 40)")
    args = ap.parse_args(argv)

    sources: list[tuple[str, str]] = []
    if args.paths:
        for raw in args.paths:
            path = Path(raw)
            try:
                sources.append((str(path), path.read_text(encoding="utf-8")))
            except OSError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return EXIT_ARGS
    else:
        data = sys.stdin.read()
        if not data.strip():
            print("error: no input on stdin and no paths given", file=sys.stderr)
            return EXIT_ARGS
        sources.append(("<stdin>", data))

    findings: list[dict[str, object]] = []
    for path, text in sources:
        findings.extend(lint(text, path))

    blocks = [f for f in findings if f["severity"] == "block"]
    warns = [f for f in findings if f["severity"] == "warn"]

    if args.json:
        print(
            json.dumps(
                {
                    "files": [p for p, _ in sources],
                    "summary": {"block": len(blocks), "warn": len(warns), "total": len(findings)},
                    "findings": findings,
                },
                indent=2,
            )
        )
    else:
        print(f"Attribution language check — {len(sources)} file(s)\n")
        if not findings:
            print("  No findings. Claims are hedged, dated and sourced.")
        for finding in findings[: args.max]:
            mark = "BLOCK" if finding["severity"] == "block" else "warn "
            print(f"  {mark} {finding['rule']}  {finding['file']}:{finding['line']}")
            print(f"        match: {finding['match']!r}  ({finding['message']})")
            print(f"        text : {finding['sentence']}")
            print(f"        fix  : {finding['suggestion']}\n")
        if len(findings) > args.max:
            print(f"  ... {len(findings) - args.max} more findings (raise --max)")
        print(f"  {len(blocks)} blocking · {len(warns)} warnings")

    if args.strict and blocks:
        return EXIT_BLOCK
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
