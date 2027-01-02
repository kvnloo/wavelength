#!/usr/bin/env python3
"""Fail if hardcoded personal paths, credentials, or blocklisted terms appear in the repo.

Usage:
  python scripts/zero_leak_check.py [--history] [--blocklist-file PATH] [ROOT]

You can also pass a newline-separated regex file via WAVELENGTH_LEAK_BLOCKLIST
to scan for personal/private terms locally without committing them to the repo.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

GENERIC_FORBIDDEN: dict[str, str] = {
    "abs-macos-home": r"/Users/[A-Za-z0-9._-]+/",
    "abs-linux-home": r"/home/[A-Za-z0-9._-]+/",
    "abs-mnt-path": r"/mnt/[A-Za-z0-9._-]+/",
    "github-pat-classic": r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
    "github-pat-fine": r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
    "openai-key": r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b",
    "slack-token": r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
    "aws-access-key": r"\bAKIA[0-9A-Z]{16}\b",
    "private-key-pem": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
    "tailscale-cgnat-ip": r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b",
    "tailscale-magicdns": r"\b[a-z0-9-]+\.[a-z0-9-]+\.ts\.net\b",
    "anthropic-key": r"\bsk-ant-[A-Za-z0-9_-]{20,}\b",
    "telegram-bot-token": r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b",
}

# The maintainer's handle must not reach the Atlas frontend. The only exception is the public engine repo.
ATLAS_FORBIDDEN: dict[str, re.Pattern[str]] = {
    "atlas-personal-handle": re.compile(r"kvnloo(?!/radial-atlas\b)", re.I),
}


def load_patterns(blocklist_file: Path | None = None) -> dict[str, re.Pattern[str]]:
    compiled = {name: re.compile(rx) for name, rx in GENERIC_FORBIDDEN.items()}
    path = blocklist_file
    if path is None and os.environ.get("WAVELENGTH_LEAK_BLOCKLIST"):
        path = Path(os.environ["WAVELENGTH_LEAK_BLOCKLIST"])
    if path and path.is_file():
        for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            compiled[f"blocklist-{idx}"] = re.compile(line, re.I)
    return compiled


def scan_text(
    text: str,
    where: str,
    patterns: dict[str, re.Pattern[str]] | None = None,
    allow: re.Pattern[str] | None = None,
) -> list[str]:
    compiled = patterns if patterns is not None else load_patterns()
    cleaned = allow.sub("", text) if allow else text
    hits: list[str] = []
    for lineno, line in enumerate(cleaned.splitlines(), 1):
        for name, rx in compiled.items():
            if rx.search(line):
                hits.append(f"{where}:{lineno}: {name}")
    return hits


def tracked_files(root: Path) -> list[Path]:
    try:
        out = subprocess.run(
            ["git", "ls-files", "-co", "--exclude-standard"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split("\n")
        return [root / f for f in out if f]
    except (subprocess.CalledProcessError, FileNotFoundError):
        return [p for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]


def scan_tree(
    root: Path,
    patterns: dict[str, re.Pattern[str]] | None = None,
    allow: re.Pattern[str] | None = None,
) -> list[str]:
    compiled = patterns if patterns is not None else load_patterns()
    hits: list[str] = []
    for path in tracked_files(root):
        rel = str(path.relative_to(root))
        if rel == "tests/test_zero_leak.py":
            continue
        hits += scan_text(rel, f"path:{rel}", compiled, allow)
        if path.suffix.lower() in {".db", ".sqlite", ".sqlite3", ".pem", ".key"}:
            hits.append(f"path:{rel}: forbidden-artifact-extension")
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:4096]:
            continue
        text = data.decode("utf-8", "replace")
        hits += scan_text(text, rel, compiled, allow)
        if path.relative_to(root).parts[0] == "atlas":
            hits += scan_text(text, rel, ATLAS_FORBIDDEN, allow)
    return hits


def _git_log(root: Path, *args: str) -> str:
    try:
        return subprocess.run(
            ["git", "log", "--all", "-p", "--no-color", *args],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        return ""


def scan_history(
    root: Path,
    patterns: dict[str, re.Pattern[str]] | None = None,
    allow: re.Pattern[str] | None = None,
) -> list[str]:
    compiled = patterns if patterns is not None else load_patterns()
    log = _git_log(
        root,
        "--format=commit %H%nauthor %an <%ae>%nmsg %B",
        "--",
        ".",
        ":(exclude)tests/test_zero_leak.py",
    )
    # Diffs only: commit authors legitimately carry the maintainer's handle.
    atlas_log = _git_log(root, "--format=", "--", "atlas")
    return scan_text(log, "git-history", compiled, allow) + scan_text(
        atlas_log, "git-history:atlas", ATLAS_FORBIDDEN, allow
    )


def main(argv: list[str]) -> int:
    history = False
    blocklist: Path | None = None
    allow_rx: re.Pattern[str] | None = None
    pos: list[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--history":
            history = True
        elif arg == "--blocklist-file" and i + 1 < len(argv):
            i += 1
            blocklist = Path(argv[i])
        elif arg == "--allow-pattern" and i + 1 < len(argv):
            i += 1
            allow_rx = re.compile(argv[i], re.I)
        else:
            pos.append(arg)
        i += 1

    root = Path(pos[0]) if pos else Path(__file__).resolve().parent.parent
    patterns = load_patterns(blocklist)
    hits = scan_tree(root, patterns, allow_rx) + (scan_history(root, patterns, allow_rx) if history else [])
    if hits:
        print("ZERO-LEAK FAILURE:")
        print("\n".join(hits[:200]))
        return 1
    mode = "tree+history" if history else "tree"
    print(f"zero-leak check passed ({mode}, {len(patterns)} patterns)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
