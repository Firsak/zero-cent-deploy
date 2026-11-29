#!/usr/bin/env python3
"""Exports the public tree of this repository as a new git repository with ONE commit.

The public tree is every file committed at a git ref except the private paths defined in
scripts/check-public-tree.py (this script imports that definition). Files come from the git
object database (`git ls-tree` and `git cat-file`), never from the working tree, and no git
attribute applies: blob bytes and modes are copied verbatim, so uncommitted files cannot leak
and `export-subst`, `export-ignore` or filters cannot change what is published.

Usage:
  scripts/export-public-tree.py --out EMPTY_DIR [--ref REF] [--message TEXT]
                                [--author "Name <email>"] [--allow-no-gitleaks]
  scripts/export-public-tree.py --check-only [--message TEXT]

Checks (any failure exits 1; an export leaves OUT for inspection, without a commit):
  * scripts/check-public-tree.py rules (English only, no internal identifiers, no account data)
  * no Cyrillic in any text file
  * no file larger than 5 MB
  * no file mentions a private path
  * no obvious secret: a built-in scan for private keys and common token formats, and gitleaks
    with the repository config (a local `gitleaks`, else the image pinned in scripts/check.sh
    through docker). Without gitleaks the export is refused, unless --allow-no-gitleaks is given
  * every symlink points to a public file or directory, by its text and by os.path.realpath
  * the commit message passes the same content checks

--check-only runs these checks over the public files of the working tree (tracked, plus
untracked files that are not ignored) and exports nothing: a fast offline gate for
scripts/check.sh and CI. It does not run gitleaks; scripts/check.sh and CI scan the working
tree and the whole history with it.

An export then runs `git init` in OUT and makes one commit (author and committer from the git
config of the current repository, or --author). It never adds a remote and never pushes.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
MAX_BYTES = 5 * 1024 * 1024
DEFAULT_MESSAGE = "Initial public release"
FILE_MODES = {"100644": 0o644, "100755": 0o755}
SYMLINK_MODE = "120000"
SUBMODULE_MODE = "160000"
# Settings for every git command in OUT: no ignore rules, attributes, line-ending conversion,
# hooks, file system monitor or signing from the user's configuration.
SAFE_GIT = ["git"] + [
    arg
    for setting in (
        f"core.excludesFile={os.devnull}",
        f"core.attributesFile={os.devnull}",
        "core.autocrlf=false",
        f"core.hooksPath={os.devnull}",
        "core.fsmonitor=false",
        "commit.gpgsign=false",
    )
    for arg in ("-c", setting)
]

_spec = importlib.util.spec_from_file_location("check_public_tree", SCRIPTS / "check-public-tree.py")
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

CYRILLIC = re.compile("[\u0400-\u04ff]")  # the escape is read by re, not spelled out here
# Patterns are written so that this file does not match them itself.
SECRET_PATTERNS = [
    ("private key", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}")),
]
AUTHOR = re.compile(r"^\s*([^<>]*[^<>\s])\s*<([^<>\s]+)>\s*$")


class ExportError(Exception):
    pass


def run(args: list[str], cwd: Path | None = None, env: dict | None = None) -> str:
    return run_bytes(args, cwd, env).decode(errors="replace")


def run_bytes(
    args: list[str], cwd: Path | None = None, env: dict | None = None, stdin: bytes | None = None
) -> bytes:
    result = subprocess.run(args, cwd=cwd, env=env, input=stdin, capture_output=True)
    if result.returncode != 0:
        error = result.stderr.decode(errors="replace").strip()
        raise ExportError(f"`{' '.join(args)}` failed: {error}")
    return result.stdout


def parse_author(text: str) -> tuple[str, str]:
    match = AUTHOR.match(text)
    if not match:
        raise argparse.ArgumentTypeError(f"{text!r} is not in the form 'Name <email>'")
    return match.group(1), match.group(2)


def private_names() -> list[re.Pattern]:
    """Patterns that match a mention of a private path, built from the shared definition."""
    patterns = []
    for entry in checker.PRIVATE:
        name = entry.rstrip("/")
        suffix = r"/" if entry.endswith("/") else r"(?![\w])"
        patterns.append(re.compile(r"(?<![\w.-])" + re.escape(name) + suffix))
    return patterns


def parent_dirs(paths: set[str]) -> set[str]:
    dirs: set[str] = set()
    for path in paths:
        parent = posixpath.dirname(path)
        while parent and parent not in dirs:
            dirs.add(parent)
            parent = posixpath.dirname(parent)
    return dirs


def walk(root: Path) -> set[str]:
    """Every file and symlink below `root`, relative, with `/`."""
    found = set()
    for directory, subdirs, names in os.walk(root):
        links = [name for name in subdirs if os.path.islink(os.path.join(directory, name))]
        for name in names + links:
            found.add(Path(directory, name).relative_to(root).as_posix())
    return found


def check_out_dir(out: Path, repo: Path) -> None:
    if out.resolve().is_relative_to(repo.resolve()):
        raise ExportError(f"--out {out} is inside the repository {repo}")
    if out.exists():
        if not out.is_dir() or any(out.iterdir()):
            raise ExportError(f"--out {out} exists and is not an empty directory")
    else:
        out.mkdir(parents=True)


def tree_entries(repo: Path, ref: str) -> list[tuple[str, str, str, str]]:
    """(mode, type, object id, path) of every entry of `ref`, read without any git attribute."""
    entries = []
    listing = run_bytes(["git", "ls-tree", "-r", "-z", "--full-tree", ref], cwd=repo)
    for record in listing.split(b"\0"):
        if not record:
            continue
        meta, _, raw_path = record.partition(b"\t")
        mode, kind, oid = meta.decode().split(" ")
        try:
            path = raw_path.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ExportError(f"path {raw_path!r} is not UTF-8") from error
        parts = path.split("/")
        if any(part in ("", ".", "..") or part.lower() == ".git" for part in parts):
            raise ExportError(f"path {path!r} cannot be written safely")
        entries.append((mode, kind, oid, path))
    return entries


def read_blobs(repo: Path, oids: list[str]) -> dict[str, bytes]:
    """The raw bytes of each blob (`git cat-file --batch` applies no filter or conversion)."""
    output = run_bytes(
        ["git", "cat-file", "--batch"], cwd=repo, stdin="".join(f"{oid}\n" for oid in oids).encode()
    )
    blobs = {}
    position = 0
    for oid in oids:
        end = output.index(b"\n", position)
        header = output[position:end].decode().split(" ")
        if len(header) != 3 or header[0] != oid or header[1] != "blob":
            raise ExportError(f"git cat-file: unexpected answer {' '.join(header)!r} for {oid}")
        size = int(header[2])
        blobs[oid] = output[end + 1 : end + 1 + size]
        position = end + 1 + size + 1  # the content is followed by a newline
    return blobs


def extract_public(repo: Path, ref: str, out: Path) -> dict[str, tuple[str, str]]:
    """Writes the public files of `ref` into `out` verbatim; returns {path: (mode, object id)}."""
    public: dict[str, tuple[str, str]] = {}
    for mode, kind, oid, path in tree_entries(repo, ref):
        if checker.is_private(path):
            continue
        if mode == SUBMODULE_MODE:
            raise ExportError(f"{path} is a submodule (mode {mode}): it cannot be exported")
        if kind != "blob" or (mode not in FILE_MODES and mode != SYMLINK_MODE):
            raise ExportError(f"{path}: unsupported tree entry (mode {mode}, type {kind})")
        public[path] = (mode, oid)
    clash = parent_dirs(set(public)) & set(public)
    if clash:
        raise ExportError(f"{sorted(clash)[0]} is both a file and a directory in {ref}")
    blobs = read_blobs(repo, sorted({oid for _, oid in public.values()}))
    # Regular files first: every directory then exists for real before any symlink is made, so
    # no write goes through a symlink.
    try:
        files_first = sorted(public.items(), key=lambda entry: entry[1][0] == SYMLINK_MODE)
        for path, (mode, oid) in files_first:
            target = out / path
            target.parent.mkdir(parents=True, exist_ok=True)
            if mode == SYMLINK_MODE:
                os.symlink(os.fsdecode(blobs[oid]), target)
            else:
                with open(target, "xb") as handle:
                    handle.write(blobs[oid])
                target.chmod(FILE_MODES[mode])
    except OSError as error:
        raise ExportError(f"cannot write the export: {error}") from error
    written = walk(out)
    if written != set(public):
        missing, extra = sorted(set(public) - written), sorted(written - set(public))
        raise ExportError(f"export differs from {ref}: missing {missing[:5]}, extra {extra[:5]}")
    return public


def symlink_problems(root: Path, links: list[str], public: set[str]) -> list[str]:
    """Each symlink must point to a public file or directory below `root`: by its text, and by
    os.path.realpath (which follows every symlink on the way, unlike the text)."""
    known = public | parent_dirs(public)
    base = os.path.realpath(root)
    problems = []
    for rel in links:
        link = os.readlink(root / rel)
        lexical = posixpath.normpath(posixpath.join(posixpath.dirname(rel), link))
        real = os.path.relpath(os.path.realpath(root / rel), base).replace(os.sep, "/")
        for how, target in (("by its text", lexical), ("by realpath", real)):
            if posixpath.isabs(target) or target in (".", "..") or target.startswith("../"):
                problem = "points outside the public tree"
            elif checker.is_private(target):
                problem = "points to a private path"
            elif target not in known:
                problem = "points to nothing in the public tree"
            else:
                continue
            problems.append(f"symlink {rel} -> {link} {problem} ({how})")
            break
    return problems


def text_problems(label: str, text: str, mentions: bool = True) -> list[str]:
    problems = []
    patterns = private_names() if mentions else []
    for number, line in enumerate(text.splitlines(), start=1):
        if CYRILLIC.search(line):
            problems.append(f"{label}:{number}: Cyrillic text")
        for kind, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                problems.append(f"{label}:{number}: possible secret ({kind})")
        if any(pattern.search(line) for pattern in patterns):
            problems.append(f"{label}:{number}: mentions a private path")
    return problems


def content_problems(root: Path, files: list[str]) -> list[str]:
    """Every content check on the regular files `files` (relative to `root`)."""
    problems: list[str] = []
    print("check: public tree rules (check-public-tree.py)")
    if files:
        result = subprocess.run(
            [sys.executable, str(SCRIPTS / "check-public-tree.py"), "--root", str(root), "--"]
            + files,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            problems.append("check-public-tree.py failed:\n" + result.stdout + result.stderr)
    print("check: Cyrillic, size, built-in secret scan, mentions of private paths")
    for rel in files:
        path = root / rel
        if path.stat().st_size > MAX_BYTES:
            problems.append(f"{rel}: larger than 5 MB")
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue  # binary
        # The checker defines the private paths, so only it may name them.
        problems += text_problems(rel, text, mentions=rel != checker.SELF)
    return problems


def message_problems(message: str) -> list[str]:
    """The commit message passes the same content checks as a public file."""
    print("check: commit message")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "message")
        path.write_text(message, encoding="utf-8")
        found = checker.hits(str(path))
    problems = ["commit message" + hit[len(str(path)) :] for hit in found]
    return problems + text_problems("commit message", message)


def gitleaks_image() -> str:
    match = re.search(r"^GITLEAKS_IMAGE=(\S+)$", (SCRIPTS / "check.sh").read_text(), re.MULTILINE)
    if not match:
        raise ExportError("scripts/check.sh does not define GITLEAKS_IMAGE")
    return match.group(1)


def run_gitleaks(out: Path, allow_missing: bool) -> tuple[list[str], bool]:
    """Runs gitleaks over `out`; returns (problems, whether it ran)."""
    print("check: gitleaks")
    config = ["--config", ".gitleaks.toml"] if (out / ".gitleaks.toml").is_file() else []
    scan = ["dir", ".", *config, "--redact", "--no-banner"]
    local, docker = shutil.which("gitleaks"), shutil.which("docker")
    if local:
        command, reason = [local, *scan], None
    elif docker:
        mount = f"{out.resolve()}:/tree:ro"
        command = [docker, "run", "--rm", "--network=none", "-v", mount, "-w", "/tree"]
        command += [gitleaks_image(), *scan]
        reason = None
    else:
        command, reason = None, "neither gitleaks nor docker is installed"
    if command is not None:
        result = subprocess.run(command, cwd=out, capture_output=True, text=True)
        if result.returncode == 0:
            print(f"gitleaks: no leaks found ({'local binary' if local else 'pinned image'})")
            return [], True
        # 125-127: docker itself could not start the container (no daemon, no image).
        if local or result.returncode not in (125, 126, 127):
            found = f"exit {result.returncode}):\n{result.stdout}{result.stderr}"
            return [f"gitleaks found secrets or failed ({found}"], True
        reason = f"docker could not run the gitleaks image: {result.stderr.strip()}"
    if not allow_missing:
        return [f"gitleaks did not run ({reason}); install gitleaks or docker, or pass "
                "--allow-no-gitleaks to export without it"], False
    print(
        "\n" + "!" * 78 + f"\nWARNING: gitleaks did NOT run ({reason}).\n"
        "--allow-no-gitleaks: only the built-in scan for keys and tokens looked for secrets.\n"
        f"Run before publishing: gitleaks dir {out} --config .gitleaks.toml --redact\n" + "!" * 78,
        file=sys.stderr,
    )
    return [], False


def commit(repo: Path, out: Path, message: str, author: tuple[str, str] | None,
           public: dict[str, tuple[str, str]]) -> str:
    if author is None:
        identity = []
        for key in ("name", "email"):
            value = run(["git", "config", f"user.{key}"], cwd=repo).strip()
            if not value:
                raise ExportError(f"git config user.{key} is empty in {repo} (or pass --author)")
            identity.append(value)
        author = (identity[0], identity[1])
    # Variables such as GIT_DIR would point the commands below at another repository.
    local_vars = set(run(["git", "rev-parse", "--local-env-vars"], cwd=repo).split())
    env = {key: value for key, value in os.environ.items() if key not in local_vars}
    env.update(
        GIT_AUTHOR_NAME=author[0], GIT_AUTHOR_EMAIL=author[1],
        GIT_COMMITTER_NAME=author[0], GIT_COMMITTER_EMAIL=author[1],
    )
    object_format = run(["git", "rev-parse", "--show-object-format"], cwd=repo).strip()
    run([*SAFE_GIT, "init", "-q", "--template=", f"--object-format={object_format}", "-b", "main"],
        cwd=out, env=env)
    # -f: a tracked file that the exported .gitignore matches is still committed.
    run([*SAFE_GIT, "add", "-A", "-f"], cwd=out, env=env)
    staged = {}
    for record in run([*SAFE_GIT, "ls-files", "-s", "-z"], cwd=out, env=env).split("\0"):
        if record:
            meta, _, path = record.partition("\t")
            mode, oid, _stage = meta.split(" ")
            staged[path] = (mode, oid)
    if len(staged) != len(public) or staged != public:
        missing = sorted(set(public) - set(staged))[:5]
        extra = sorted(set(staged) - set(public))[:5]
        changed = sorted(path for path in set(staged) & set(public) if staged[path] != public[path])
        raise ExportError(
            f"git ls-files in {out} lists {len(staged)} file(s), the export has {len(public)}: "
            f"missing {missing}, extra {extra}, changed by git add {changed[:5]}"
        )
    run([*SAFE_GIT, "commit", "-q", "-m", message], cwd=out, env=env)
    return run([*SAFE_GIT, "rev-parse", "HEAD"], cwd=out, env=env).strip()


def working_tree_files(repo: Path) -> tuple[list[str], list[str]]:
    """Public files of the working tree (tracked, plus untracked not ignored) and problems."""
    problems, paths = [], set()
    for record in run(["git", "ls-files", "-s", "-z"], cwd=repo).split("\0"):
        meta, _, path = record.partition("\t")
        if not record or checker.is_private(path):
            continue
        if meta.split(" ")[0] == SUBMODULE_MODE:
            problems.append(f"{path} is a submodule: an export refuses it")
            continue
        paths.add(path)
    others = run(["git", "ls-files", "-z", "--others", "--exclude-standard"], cwd=repo)
    paths |= {path for path in others.split("\0") if path and not checker.is_private(path)}
    present = sorted(p for p in paths if (repo / p).is_symlink() or (repo / p).is_file())
    return present, problems


def check_only(repo: Path, message: str) -> int:
    paths, problems = working_tree_files(repo)
    links = [path for path in paths if (repo / path).is_symlink()]
    print("check: symlinks stay inside the public tree")
    problems += symlink_problems(repo, links, set(paths))
    problems += content_problems(repo, sorted(set(paths) - set(links)))
    problems += message_problems(message)
    if problems:
        print("\n".join(problems), file=sys.stderr)
        print(f"\ncheck-only FAILED: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    print(f"check-only: {len(paths)} public files of the working tree pass every export check "
          "(gitleaks is not run here: scripts/check.sh and CI run it)")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Export the public tree as a one-commit repo.")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--out", type=Path, help="empty (or new) directory for the export")
    target.add_argument("--check-only", action="store_true",
                        help="check the public files of the working tree, export nothing")
    parser.add_argument("--ref", help="git ref to export (default HEAD)")
    parser.add_argument("--message", default=DEFAULT_MESSAGE, help="commit message")
    parser.add_argument("--author", type=parse_author, metavar='"NAME <EMAIL>"',
                        help="author and committer (default: user.name and user.email)")
    parser.add_argument("--allow-no-gitleaks", action="store_true",
                        help="export even when gitleaks cannot run (prints a warning)")
    args = parser.parse_args(argv)
    if args.check_only and (args.ref or args.author or args.allow_no_gitleaks):
        parser.error("--ref, --author and --allow-no-gitleaks apply to an export only")
    try:
        repo = Path(run(["git", "rev-parse", "--show-toplevel"]).strip())
        if args.check_only:
            return check_only(repo, args.message)
        ref = args.ref or "HEAD"
        run(["git", "rev-parse", "--verify", ref + "^{commit}"], cwd=repo)
        check_out_dir(args.out, repo)
        public = extract_public(repo, ref, args.out)
        links = [path for path, (mode, _) in public.items() if mode == SYMLINK_MODE]
        print("check: symlinks stay inside the public tree")
        problems = symlink_problems(args.out, links, set(public))
        if problems:
            raise ExportError("\n".join(problems))
        problems = content_problems(args.out, sorted(set(public) - set(links)))
        problems += message_problems(args.message)
        leaks, gitleaks_ran = run_gitleaks(args.out, args.allow_no_gitleaks)
        problems += leaks
        if problems:
            print("\n".join(problems), file=sys.stderr)
            print(
                f"\nexport FAILED: {len(problems)} problem(s); {args.out} is left for inspection",
                file=sys.stderr,
            )
            return 1
        revision = commit(repo, args.out, args.message, args.author, public)
    except ExportError as error:
        print(f"export failed: {error}", file=sys.stderr)
        return 1
    print(f"commit {revision}")
    print(f"files: {len(public)}")
    print(f"exported to {args.out} (no remote added, nothing pushed)")
    if not gitleaks_ran:
        print("WARNING: exported WITHOUT gitleaks (--allow-no-gitleaks)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
