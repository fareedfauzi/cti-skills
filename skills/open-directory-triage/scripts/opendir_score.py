#!/usr/bin/env python3
"""Open directory interest scoring.

Scores an open directory listing on what it contains, not on how it feels: mixed
executables and scripts, suspicious filenames, archives with binaries, recent
inventory. Each rule counts once and the total is capped, so adding noise cannot
manufacture interest.

Standard library only. No network. Never downloads anything.

Usage
  python3 scripts/opendir_score.py --input listing.json
  python3 scripts/opendir_score.py --input listing.json --json --dir-name uploads

Input (JSON)
  {"dir_name": "uploads",
   "files": [
     {"name": "loader.exe", "size": 143360, "modified_at": "2026-11-28T10:11:12Z"},
     {"name": "build.ps1",  "size": 2048},
     {"name": "config.json"}
   ]}

`is_dir: true` entries are ignored for scoring. Discovery time is never used as an
upload time: only a timestamp the server actually listed counts as "recent".

Exit codes
  0  scoring ran
  3  bad arguments or unreadable input
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import posixpath
import sys
from pathlib import Path

EXIT_OK = 0
EXIT_ARGS = 3

FILE_CATEGORIES = {
    "executable": [".exe", ".dll", ".sys", ".elf", ".so", ".bin", ".msi", ".scr"],
    "script": [".ps1", ".bat", ".cmd", ".vbs", ".jse", ".wsf", ".sh", ".py"],
    "archive": [".zip", ".rar", ".7z", ".tar", ".gz", ".tgz"],
    "config_data": [".json", ".xml", ".ini", ".cfg", ".conf", ".dat", ".db", ".sqlite"],
}

# Server-side and browser scripts are on every open directory; they never score as "script".
WEB_SCRIPT_EXTS = {
    ".php", ".php3", ".php4", ".php5", ".phtml", ".asp", ".aspx",
    ".jsp", ".jspx", ".cgi", ".js", ".html", ".htm", ".css",
}

SUSPICIOUS_NAME_PATTERNS = [
    "loader", "payload", "shell", "webshell", "reverse", "stealer", "inject",
    "dropper", "backdoor", "crypt", "miner", "mimikatz", "beacon", "rat",
    "keylog", "grabber", "wallet", "dump", "lsass",
]

WEIGHTS = {
    "suspicious_filename": 15,
    "executable_and_script": 20,
    "multiple_suspicious_filenames": 15,
    "executable_and_config": 10,
    "suspicious_directory_name": 10,
    "archive_and_executable": 10,
    "recent_suspicious_inventory": 10,
    "server_script_with_binaries": 10,
}

THRESHOLDS = {"high": 70, "medium": 40}
RECENT_WINDOW_DAYS = 30


def extension(name: str) -> str:
    return posixpath.splitext(name.lower())[1]


def category(ext: str) -> str:
    if ext in WEB_SCRIPT_EXTS:
        return ""
    for cat, exts in FILE_CATEGORIES.items():
        if ext in exts:
            return cat
    return ""


def parse_ts(value: str) -> dt.datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return dt.datetime.strptime(text, fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def score(files: list[dict], dir_name: str, now: dt.datetime) -> dict:
    real = [f for f in files if not f.get("is_dir")]
    cats: dict[str, list[dict]] = {}
    suspicious: list[dict] = []
    web_scripts: list[dict] = []

    for f in real:
        name = str(f.get("name") or "")
        ext = extension(name)
        if ext in WEB_SCRIPT_EXTS:
            web_scripts.append(f)
        cat = category(ext)
        if cat:
            cats.setdefault(cat, []).append(f)
        if any(p in name.lower() for p in SUSPICIOUS_NAME_PATTERNS):
            suspicious.append(f)

    reasons: list[dict] = []

    def add(rule: str, label: str) -> None:
        reasons.append({"rule": rule, "points": WEIGHTS[rule], "label": label})

    if suspicious:
        add("suspicious_filename", f"suspicious filename pattern: {suspicious[0]['name']}")
    if cats.get("executable") and cats.get("script"):
        add("executable_and_script", "executable and script in the same directory")
    if len(suspicious) >= 2:
        add("multiple_suspicious_filenames", f"{len(suspicious)} files match suspicious name patterns")
    if cats.get("executable") and cats.get("config_data"):
        add("executable_and_config", "executable and configuration/data file in the same directory")
    if any(p in str(dir_name or "").lower() for p in SUSPICIOUS_NAME_PATTERNS):
        add("suspicious_directory_name", f"suspicious directory name: {dir_name}")
    if cats.get("archive") and cats.get("executable"):
        add("archive_and_executable", "archive and executable in the same directory")
    if web_scripts and cats.get("executable"):
        add("server_script_with_binaries", "web script and binary in the same directory")

    cutoff = now - dt.timedelta(days=RECENT_WINDOW_DAYS)
    recent = [f for f in suspicious if parse_ts(f.get("modified_at", "")) and parse_ts(f.get("modified_at", "")) >= cutoff]
    if recent:
        add(
            "recent_suspicious_inventory",
            f"{len(recent)} suspicious file(s) listed as modified in the last {RECENT_WINDOW_DAYS} days",
        )

    total = min(100, sum(r["points"] for r in reasons))
    if total >= THRESHOLDS["high"]:
        verdict, action = "high", "verify passively, then report; do not download anything"
    elif total >= THRESHOLDS["medium"]:
        verdict, action = "medium", "snapshot the listing and watch for change before reporting"
    elif total > 0:
        verdict, action = "low", "index only; most open directories look like this"
    else:
        verdict, action = "none", "no interest signals"

    sizes = [f.get("size") for f in real if isinstance(f.get("size"), int)]
    return {
        "dir_name": dir_name or "",
        "score": total,
        "verdict": verdict,
        "action": action,
        "file_count": len(real),
        "total_bytes": sum(sizes) if sizes else None,
        "categories": {k: len(v) for k, v in sorted(cats.items())},
        "suspicious_files": [f.get("name") for f in suspicious][:10],
        "reasons": reasons,
        "ignored_exts": sorted({extension(str(f.get("name") or "")) for f in web_scripts if extension(str(f.get("name") or ""))}),
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="opendir_score.py", description="Score an open directory listing for analyst interest."
    )
    ap.add_argument("--input", help="listing JSON file (default: stdin)")
    ap.add_argument("--dir-name", default="", help="directory name, if not in the JSON")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    args = ap.parse_args(argv)

    try:
        payload = (
            json.loads(Path(args.input).read_text(encoding="utf-8"))
            if args.input
            else json.loads(sys.stdin.read() or "{}")
        )
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: could not read listing: {exc}", file=sys.stderr)
        return EXIT_ARGS

    files = payload.get("files") if isinstance(payload, dict) else payload
    if not isinstance(files, list) or not files:
        print("error: input needs a non-empty 'files' list", file=sys.stderr)
        return EXIT_ARGS

    dir_name = args.dir_name or (payload.get("dir_name", "") if isinstance(payload, dict) else "")
    result = score(files, dir_name, dt.datetime.now(dt.timezone.utc))

    if args.json:
        print(json.dumps(result, indent=2))
        return EXIT_OK

    print(f"Open directory score — {result['dir_name'] or '(unnamed)'}\n")
    print(f"  {result['verdict'].upper()}  {result['score']}/100   {result['file_count']} files")
    if result["categories"]:
        print(f"  categories: {result['categories']}")
    for r in result["reasons"]:
        print(f"    +{r['points']:>2}  {r['rule']:<32} {r['label']}")
    if not result["reasons"]:
        print("    no scoring rule fired")
    if result["suspicious_files"]:
        print(f"  suspicious: {', '.join(str(x) for x in result['suspicious_files'])}")
    if result["ignored_exts"]:
        print(f"  ignored (web/static, never scorable): {', '.join(result['ignored_exts'])}")
    print(f"\n  next: {result['action']}")
    print("  Listing time is not upload time. Only a timestamp the server listed counts, and")
    print("  a snapshot diff is stronger evidence than any single listing.")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
