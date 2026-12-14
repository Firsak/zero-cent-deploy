#!/usr/bin/env bash
# Runs the same gates as .github/workflows/ci.yml on this machine, so a push is green before CI
# says so. Exits non-zero on the first failing gate. Never talks to Google Cloud.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

SHELLCHECK_VERSION=0.11.0 # keep in sync with the pinned download in ci.yml
# gitleaks 8.30.1, the release ci.yml downloads, as its official image pinned by digest.
GITLEAKS_IMAGE=zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
LOGS=$(mktemp -d)
TREE=$(mktemp -d)
trap 'rm -rf "$LOGS" "$TREE"' EXIT

step() { printf '\n== %s\n' "$1"; }
skipped=

step "rust: fmt"
cargo fmt --all --check

step "rust: clippy"
cargo clippy --workspace --all-targets -- -D warnings

step "rust: tests (offline)"
ZCD_OFFLINE=1 cargo test --workspace >"$LOGS/rust-test.log" 2>&1 || {
    tail -50 "$LOGS/rust-test.log"
    exit 1
}
grep -E '^test result' "$LOGS/rust-test.log" | awk '{p += $4; f += $6} END {print p " passed, " f " failed"}'

step "rust: MSRV 1.91.1"
cargo +1.91.1 check --workspace --all-targets

step "shellcheck $SHELLCHECK_VERSION"
found=$(shellcheck --version | awk '/^version:/ {print $2}')
if [ "$found" != "$SHELLCHECK_VERSION" ]; then
    echo "shellcheck $found is installed, CI runs $SHELLCHECK_VERSION: install that version" >&2
    exit 1
fi
mapfile -t files < <(git ls-files '*.sh' 'bin/*')
shellcheck "${files[@]}"

step "plugin shell tests"
sh tests/plugin/run.sh

step "secret loader templates (each language installed here; the rest is named as skipped)"
sh tests/secrets/run.sh
# The shim also runs under bash and busybox sh; each one that is installed runs it here.
for test_sh in bash "busybox sh"; do
    if command -v "${test_sh%% *}" >/dev/null 2>&1; then
        echo "shim under $test_sh:"
        ZCD_TEST_SH="$test_sh" sh tests/plugin/run.sh
    fi
done

# Offline and quick, but CI has no Claude Code: without it this gate is skipped, loudly.
step "plugin: claude plugin validate (manifests, hooks, skill)"
if command -v claude >/dev/null 2>&1; then
    validate_status=0
    claude plugin validate --json . >"$LOGS/plugin-validate.json" 2>"$LOGS/plugin-validate.err" ||
        validate_status=$?
    # Every error and warning fails, except a root-level warning about a private development file
    # (scripts/check-public-tree.py decides what is private): the published repository does not
    # carry it; and the warning that claude.ai's plugin directory refuses files in bin/.
    python3 - "$LOGS/plugin-validate.json" "$validate_status" <<'EOF' || {
import importlib.util
import json
import os
import sys

spec = importlib.util.spec_from_file_location("public_tree", "scripts/check-public-tree.py")
public_tree = importlib.util.module_from_spec(spec)
spec.loader.exec_module(public_tree)

report = json.load(open(sys.argv[1], encoding="utf-8"))
found = []
for part in [report.get("manifest") or {}] + list(report.get("contents") or []):
    name = part.get("file") or "?"
    for kind in ("errors", "warnings"):
        for item in part.get(kind) or []:
            rel = os.path.relpath(name) if os.path.isabs(name) else name
            if kind == "warnings" and item.get("path") == "root" and public_tree.is_private(rel):
                continue
            # bin/ is how the plugin puts zcd on PATH in Claude Code; the warning is about
            # publishing in claude.ai's plugin directory, where zcd is not offered.
            if kind == "warnings" and item.get("path") == "bin" and rel == "bin":
                continue
            found.append(f"{kind[:-1]}: {name}: {item.get('path')}: {item.get('message')}")
for line in found:
    print(line)
if found or not report.get("success") or sys.argv[2] != "0":
    sys.exit(1)
print("plugin valid (marketplace, plugin manifest, hooks, skill)")
EOF
        cat "$LOGS/plugin-validate.err"
        echo "claude plugin validate . reports problems (details: claude plugin validate .)" >&2
        exit 1
    }
else
    echo "SKIPPED: claude is not installed (run: claude plugin validate .)"
    skipped="$skipped plugin-validate"
fi

step "python: kill switch tests and coverage"
if [ ! -x killswitch/.venv/bin/python ]; then
    echo "killswitch/.venv is missing: python3.12 -m venv killswitch/.venv && killswitch/.venv/bin/pip install -r killswitch/requirements-dev.txt" >&2
    exit 1
fi
(
    cd killswitch
    .venv/bin/python -m pytest -q >"$LOGS/python-test.log" 2>&1 || {
        tail -30 "$LOGS/python-test.log"
        exit 1
    }
    tail -1 "$LOGS/python-test.log"
    .venv/bin/python -m coverage report --include='zcd_killswitch/reconcile.py' --fail-under=90 >/dev/null
    .venv/bin/python -m coverage report --include='zcd_killswitch/state.py' --fail-under=90 >/dev/null
    .venv/bin/python -m coverage report --include='zcd_killswitch/dispatch.py' --fail-under=90 >/dev/null
    .venv/bin/python -m coverage report --include='zcd_killswitch/prices.py' --fail-under=90 >/dev/null
    .venv/bin/python -m coverage report --include='zcd_killswitch/mirrors.py' --fail-under=90 >/dev/null
    .venv/bin/python -m coverage report --include='zcd_killswitch/probe.py' --fail-under=90 >/dev/null
)

step "no-gcp-guard: test logs never mention googleapis.com"
if grep -n "googleapis.com" "$LOGS"/*.log; then
    echo "a test log mentions googleapis.com" >&2
    exit 1
fi

step "public tree: English only, no identifiers of the private working docs, no account data"
python3 scripts/check-public-tree.py

# The checks of the one-commit public export, over the working tree; gitleaks runs further down.
step "public tree: every export check over the working tree (exports nothing)"
python3 scripts/export-public-tree.py --check-only

step "workflows: every action pinned by commit SHA"
python3 scripts/check-action-pins.py

step "release: versions agree (Cargo.toml, Cargo.lock, plugin manifests, shim)"
python3 scripts/check-versions.py
python3 -m unittest discover -s scripts -p 'test_*.py' >"$LOGS/check-versions-test.txt" 2>&1 || {
    cat "$LOGS/check-versions-test.txt"
    exit 1
}
tail -1 "$LOGS/check-versions-test.txt"

step "secrets: gitleaks over the whole git history and the working tree"
if ! command -v docker >/dev/null 2>&1; then
    echo "docker is missing: the secret scan runs gitleaks from its official image" >&2
    exit 1
fi
nice -n 10 docker run --rm -v "$PWD:/repo:ro" "$GITLEAKS_IMAGE" \
    git /repo --config /repo/.gitleaks.toml --redact --no-banner --log-opts="--all"
# Uncommitted and untracked files too (not the ignored ones: target/, .venv/, ...).
git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf - | tar -xf - -C "$TREE"
nice -n 10 docker run --rm -v "$TREE:/tree:ro" -w /tree "$GITLEAKS_IMAGE" \
    dir . --config .gitleaks.toml --redact --no-banner

# Both need the network (advisory databases), like the CI job `deps`. Without the tools they are
# skipped here, loudly; CI always runs them.
step "dependencies: cargo deny"
if cargo deny --version >/dev/null 2>&1; then
    cargo deny --locked check --hide-inclusion-graph
else
    echo "SKIPPED: cargo-deny is not installed (CI runs it; install: cargo install --locked cargo-deny)"
    skipped="$skipped cargo-deny"
fi

step "dependencies: pip-audit of the kill switch locks"
if command -v pip-audit >/dev/null 2>&1; then
    pip-audit --strict --progress-spinner off --require-hashes --disable-pip -r killswitch/requirements.txt
    pip-audit --strict --progress-spinner off --no-deps --disable-pip -r killswitch/requirements-dev.txt
    pip-audit --strict --progress-spinner off --require-hashes --disable-pip -r killswitch/requirements-audit.txt
else
    echo "SKIPPED: pip-audit is not on PATH (CI runs it; install into a venv with" \
        "pip install --require-hashes -r killswitch/requirements-audit.txt)"
    skipped="$skipped pip-audit"
fi

# What can be checked for Windows without Windows: clippy for the MSVC target. There is no MSVC
# here, so the C build of aws-lc-sys is replaced by its links override (a check only: nothing is
# linked or run). A newer aws-lc-sys has a new links name: rename aws_lc_0_47_0 below.
step "Windows without Windows: clippy for x86_64-pc-windows-msvc (nothing linked)"
if rustup target list --installed | grep -qx x86_64-pc-windows-msvc; then
    cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc \
        --config 'target.x86_64-pc-windows-msvc.aws_lc_0_47_0.rustc-cfg=["x86_64_pc_windows_msvc"]' \
        --config 'target.x86_64-pc-windows-msvc.aws_lc_0_47_0.include="/nonexistent"' \
        -- -D warnings
else
    echo "SKIPPED: the target is not installed (rustup target add x86_64-pc-windows-msvc)"
    skipped="$skipped windows-clippy"
fi

# What can be checked for macOS without a Mac: cross-compiled clippy and bash 3.2 as /bin/sh.
step "macOS without a Mac (scripts/check-macos.sh)"
macos_status=0
bash scripts/check-macos.sh || macos_status=$?
case "$macos_status" in
    0) ;;
    3) skipped="$skipped macos-partial" ;;
    *) exit 1 ;;
esac

if [ -n "$skipped" ]; then
    printf '\nall gates green, but SKIPPED:%s (CI runs them)\n' "$skipped"
else
    printf '\nall gates green\n'
fi
