#!/usr/bin/env python3
"""Fails when a GitHub Actions workflow uses an action that is not pinned by full commit SHA.

A tag such as `@v4` can be moved by whoever controls the action's repository, and the next run
executes the new code with the workflow's permissions. A 40-character commit SHA cannot be
moved. Every `uses:` must therefore be one of:

* `owner/repo[/path]@<40 hex characters> # vX.Y.Z` (the comment names the release, for humans
  and for Dependabot);
* `./local/action` (code of this repository);
* `docker://image@sha256:<64 hex characters>`.

Usage: scripts/check-action-pins.py [file ...]
Without arguments it checks .github/workflows/*.yml and *.yaml, and the workflow template that
`zcd ci` writes into app repositories (templates/workflows/*.yml.tmpl). Prints
`path:line: problem` for each hit and exits 1 when there is any.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<ref>[^\s#]+)\s*(?P<comment>#.*)?$")
PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\s]+)?@[0-9a-f]{40}$")
DOCKER = re.compile(r"^docker://[^@\s]+@sha256:[0-9a-f]{64}$")
VERSION_COMMENT = re.compile(r"^#\s*v?[0-9]+(?:\.[0-9]+){0,2}\S*$")


def problems(path: Path) -> list[str]:
    found = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        match = USES.match(line)
        if match is None:
            continue
        ref = match.group("ref").strip("'\"")
        comment = (match.group("comment") or "").strip()
        where = f"{path}:{number}"
        if ref.startswith("./") or DOCKER.match(ref):
            continue
        if ref.startswith("docker://"):
            found.append(f"{where}: `{ref}` is not pinned by an image digest (@sha256:...)")
        elif not PINNED.match(ref):
            found.append(f"{where}: `{ref}` is not pinned by a full commit SHA")
        elif not VERSION_COMMENT.match(comment):
            found.append(f"{where}: `{ref}` needs a trailing `# vX.Y.Z` comment")
    return found


def main(argv: list[str]) -> int:
    paths = [Path(arg) for arg in argv] or sorted(
        [p for pattern in ("*.yml", "*.yaml") for p in Path(".github/workflows").glob(pattern)]
        + list(Path("templates/workflows").glob("*.yml.tmpl"))
    )
    if not paths:
        print("no workflow files found", file=sys.stderr)
        return 1
    found = [problem for path in paths for problem in problems(path)]
    for problem in found:
        print(problem)
    if found:
        print(f"\n{len(found)} unpinned action reference(s)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
