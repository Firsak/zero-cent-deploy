#!/usr/bin/env python3
"""Fails when the public tree is not English only or mentions the private working docs.

The repository is developed against internal planning documents that are not published. Their
identifiers (decision, milestone, spike or section numbers such as `U17`, `M3.1`, `S7`, `§3.4`)
and file names mean nothing to a reader of the public repository, so code, comments, tests,
CLI output and user docs must state the reason in plain words instead.

It also fails on account data that must not be published, in every public file including the
recorded API answers and this script:

* a Cloud Billing account ID (`XXXXXX-XXXXXX-XXXXXX`) other than the made-up examples below;
* a real GCP identifier of the maintainer (project ID, project number, Cloud Run URL hash,
  budget ID) from the hashed list below. Fixtures use made-up values instead;
* personal identifiers of the maintainer (a private domain, an SSH host alias, a private
  repository name or ID). Use example.com / made-up values instead.

Usage: scripts/check-public-tree.py [--root DIR] [path ...]
Without paths it checks every tracked and untracked, not ignored file outside the private
paths. With --root DIR it works inside DIR (an export of the public tree, which need not be a
git repository): paths are relative to DIR, and without paths it checks every file below DIR.
Prints `path:line: match (kind)` for each hit and exits 1 when there is any.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

# Paths that are never published (a trailing `/` marks a directory). This script names them, so
# it is not checked itself. ANY_DEPTH entries are private in every directory, the rest only at
# the repository root.
PRIVATE = (
    "claude_docs/", "CLAUDE.md", "spikes/", "landing/", ".omc/", ".claude/", "AGENTS.md",
    ".omc-workspace",
)
# Agent instructions and tool state: agents and their tools write these into subdirectories too.
ANY_DEPTH = ("CLAUDE.md", ".claude/", "AGENTS.md", ".omc/", ".omc-workspace")
SELF = "scripts/check-public-tree.py"
# Recorded API answers are kept verbatim (random-looking tokens would match the id patterns).
RECORDED = re.compile(r"^crates/[^/]+/tests/fixtures/recorded/")

# (kind, pattern) pairs; the patterns are case-sensitive on purpose.
PATTERNS = [
    ("Cyrillic", r"[\u0400-\u04FF]+"),
    ("internal doc name", r"claude_docs|implementation-plan|architecture\.md|decisions\.md"
     r"|\bspec\.md|lessons-learned|facts\.md|open-questions|code-samples\.md"),
    ("section number", r"§\s?[0-9]|\bF§"),
    ("decision id", r"\bU[0-9]{1,2}\b"),
    ("assumption id", r"\bA-[0-9]{2}\b"),
    ("delta id", r"Δ[0-9]"),
    ("milestone id", r"\bM[0-9](?:\.[0-9]+[a-z]?)?\b"),
    ("acceptance id", r"\bAC-[A-Z]+[0-9]*\b"),
    ("requirement id", r"\bR[0-9]{1,2}\b"),
    ("spike id", r"\bS[0-9]{1,2}\b"),
    ("issue id", r"\bI-[0-9]+\b|\bDD[0-9]+\b|\bUS-[0-9]+\b|\bADR\b"),
    ("plan or review id", r"\b[BCDGHKLNPQTV][0-9]{1,2}\b"),
    ("internal label", r"RISK-[0-9]+|\bK-b[0-9]|\bL-f[0-9]|\bPhase [AB]\b|\bA[0-9]\b|(?<=[a-z] )\(spec\)"
     r"|the doc's|\brunbook\b|\bscenario_[a-z][0-9]?_|\brun_k[0-9]|\b[ms][0-9]_[a-z]"
     r"|\bthe author\b"),
]
COMPILED = [(kind, re.compile(pattern)) for kind, pattern in PATTERNS]

# Text that matches a pattern but is not an internal identifier.
ALLOWED = [
    re.compile(r"Amazon S3"),
    re.compile(r"\bT0\b"),  # a test's start time
    re.compile(r"\bL(?:0|50|100)\b"),  # kill switch trip levels (`TripLevel::L50`)
]

# Personal but not secret strings of the maintainer. The patterns are written in pieces so that
# this file does not contain them in one piece and passes its own check.
PERSONAL = [
    ("personal domain", re.compile(r"firsov" r"dev", re.IGNORECASE)),
    ("personal SSH host alias", re.compile(r"github-" r"firsak", re.IGNORECASE)),
    ("personal repository name", re.compile(r"assume[-_ ]" r"exposed", re.IGNORECASE)),
    ("personal GitHub ID", re.compile(r"1450" r"214372|3140" r"1457")),
]

BILLING_ACCOUNT = re.compile(r"\b[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}\b")
# Made-up billing account IDs used by tests and docs. Anything else is treated as real.
EXAMPLE_BILLING_ACCOUNTS = {
    "000000-000000-000000",
    "012345-6789AB-CDEF01",
    "01AB23-45CD67-89EF01",
    "111111-111111-111111",
    "111111-222222-333333",
    "222222-222222-222222",
    "AAAAAA-000000-000000",
}

# SHA-256 of the maintainer's real GCP identifiers (test and spike projects: IDs, numbers, Cloud
# Run URL hashes, budget IDs). Hashed so that this list does not spell them out; that is hygiene,
# not secrecy: none of them is a credential. To add one:
#   python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest())' ID
REAL_IDENTIFIERS_SHA256 = {
    "07c59ee547014313997814e4e6f92ad4718cca4af508b569e7cf0bf35fe15c9e",
    "c6198ed61e974be698a191ae700961dd8b8bf0c2521fb53acd92401d0cd444c1",
    "cd5a208f02e8ffd0477748093e2896a51ab5179d8b5f240f81e3285eef6bcdd5",
    "432b7eb54162115c7593cca32d9ee761e574b4a7c2ed0b2223d4f499e1163e77",
    "2b134880677aae67cf2c7b38a7c9def3aa92b9951e71a059b215b238c9d6862e",
    "3b559ce00c97bdc7f0a8724ac8ef1229ee25af8f3c5f2a53b084e964fe948f44",
    "d879043922c8f1ec092c3c3f239309ad0a104867302f267cb466c030b0b1bb3c",
    "0ee1222cf415bd93a6ba0b76714b56d710f52505278412a0bbdf2dafb0b3ee5b",
    "d71e5cbdcc013e45fdc5132b2a0db888fd8674bfdb4370695b02d5be3076f6cb",
    "4bf50a44b98bd32560815212da0a6e13fbbd6e97ddcfe5fa3161090f0ea7faa6",
    "f2e8d9a81464f0b774dbcff4c13db704e033088e062ca7cc16c753683ab247fb",
    "1f4a3304176efaced33692e50f608df2d8f36297fd3c5cadfe622e565e709acd",
    "8e9be831dec25fdfb29c9d13e48cf0349b99ca8eda42e6ff045444d505b14495",
}
# Lowercase words with hyphens (`zcd-state-<number>`, `<service>-<hash>-uc`, UUIDs); every run of
# up to five consecutive hyphen-separated parts is a candidate, so an ID inside a longer name is
# found too.
WORD = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
MAX_PARTS = 5
DIGIT_GROUPS = re.compile(r"\b[0-9]{1,3}(?:_[0-9]{3})+\b")
# Shortest and longest entry of the list (a Cloud Run URL hash, a UUID): skips hashing the rest.
ID_LENGTHS = (10, 36)


def real_identifiers(line: str) -> list[str]:
    found = []
    # Numbers with digit separators (`100_000_000_042` in Rust) are checked without them.
    line = DIGIT_GROUPS.sub(lambda match: match.group(0).replace("_", ""), line)
    for word in WORD.finditer(line):
        parts = word.group(0).split("-")
        for start in range(len(parts)):
            for end in range(start + 1, min(len(parts), start + MAX_PARTS) + 1):
                candidate = "-".join(parts[start:end])
                if not ID_LENGTHS[0] <= len(candidate) <= ID_LENGTHS[1]:
                    continue
                digest = hashlib.sha256(candidate.encode()).hexdigest()
                if digest in REAL_IDENTIFIERS_SHA256:
                    found.append(candidate)
    return found


def is_private(path: str) -> bool:
    """Whether `path` (relative, with `/`; a directory may end in `/`) is or lies in a private path.

    Names are compared as whole path components: a root entry matches the first component, an
    ANY_DEPTH entry any component, so `sub/CLAUDE.md` is private and `CLAUDE.md.txt` is not.
    """
    parts = path.strip("/").split("/")
    if parts[0] in {entry.rstrip("/") for entry in PRIVATE}:
        return True
    return any(entry.rstrip("/") in parts for entry in ANY_DEPTH)


def walk_files() -> list[str]:
    """Every file below the current directory (no git needed), outside the private paths."""
    found = []
    for directory, subdirs, names in os.walk("."):
        subdirs[:] = [name for name in subdirs if name != ".git"]
        for name in names:
            path = os.path.relpath(os.path.join(directory, name), ".").replace(os.sep, "/")
            if not is_private(path) and Path(path).is_file():
                found.append(path)
    return sorted(found)


def public_files() -> list[str]:
    """Every public file, with the recorded API answers and this script."""
    listed = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        check=True,
        capture_output=True,
    ).stdout.decode()
    return sorted(
        path
        for path in set(listed.split("\0"))
        if path and not is_private(path) and Path(path).is_file()
    )


def prose_checked(path: str) -> bool:
    """Whether the identifier patterns of the private docs apply to `path`."""
    return path != SELF and not RECORDED.match(path)


def hits(path: str, prose: bool = True) -> list[str]:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return []  # binary files carry no prose
    found = []
    for number, line in enumerate(text.splitlines(), start=1):
        for match in BILLING_ACCOUNT.finditer(line):
            if match.group(0) not in EXAMPLE_BILLING_ACCOUNTS:
                found.append(f"{path}:{number}: {match.group(0)} (billing account ID)")
        for kind, pattern in PERSONAL:
            for match in pattern.finditer(line):
                found.append(
                    f"{path}:{number}: {match.group(0)} ({kind}; use example.com / made-up values)"
                )
        for identifier in real_identifiers(line):
            found.append(f"{path}:{number}: {identifier} (real GCP identifier)")
        if not prose:
            continue
        cleaned = line
        for allowed in ALLOWED:
            cleaned = allowed.sub("", cleaned)
        for kind, pattern in COMPILED:
            for match in pattern.finditer(cleaned):
                found.append(f"{path}:{number}: {match.group(0)} ({kind})")
    return found


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Check that the public tree is English only and carries no private references."
    )
    parser.add_argument(
        "--root", type=Path, help="check this directory (need not be a git repository) instead"
    )
    parser.add_argument("paths", nargs="*", help="files to check (default: every public file)")
    args = parser.parse_args(argv)
    if args.root is not None:
        if not args.root.is_dir():
            print(f"--root {args.root}: not a directory", file=sys.stderr)
            return 2
        os.chdir(args.root)
        paths = args.paths or walk_files()
    else:
        paths = args.paths or public_files()
    found = [hit for path in paths for hit in hits(path, prose_checked(path))]
    for hit in found:
        print(hit)
    if found:
        print(
            f"\n{len(found)} finding(s) in the public tree: write English, say the reason in "
            "plain words instead of an identifier of the private working docs, and use made-up "
            "account data in fixtures.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
