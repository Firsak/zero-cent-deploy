#!/usr/bin/env bash
# The macOS checks that run without a Mac, before a push spends macOS CI minutes:
#   1. clippy for both macOS targets (aarch64 and x86_64), cross-compiled with cargo-zigbuild:
#      it catches code that does not build on macOS, such as Linux-only APIs. Nothing is linked
#      or run.
#   2. the plugin shell tests with bash 3.2 as /bin/sh, the sh a Mac ships, in Docker.
# What only a real Mac shows (the macOS kernel, BSD sed, tar and stat, the tests themselves)
# stays with the macos workflow.
#
# Exit status: 0 all passed, 1 a check failed, 3 passed but something was skipped (a missing tool).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

# The official bash 3.2 image, pinned by digest.
BASH32_IMAGE=bash:3.2@sha256:2556c2da19c32c1614d318645c73a7bf64d38be21cf69e98e3ca51f053983719
skipped=

printf '\n== macOS: clippy (aarch64-apple-darwin, x86_64-apple-darwin; cargo-zigbuild)\n'
zig_ok=
if [ -n "${CARGO_ZIGBUILD_ZIG_PATH:-}" ] || command -v zig >/dev/null 2>&1 ||
    python3 -c 'import ziglang' >/dev/null 2>&1; then
    zig_ok=1
fi
if ! command -v cargo-zigbuild >/dev/null 2>&1 || [ -z "$zig_ok" ]; then
    echo "SKIPPED: needs cargo-zigbuild and zig (cargo install --locked cargo-zigbuild;" \
        "pip install ziglang, or zig on PATH)"
    skipped="$skipped macos-clippy"
else
    for target in aarch64-apple-darwin x86_64-apple-darwin; do
        if ! rustup target list --installed | grep -qx "$target"; then
            rustup target add "$target"
        fi
        cargo-zigbuild clippy --workspace --all-targets --target "$target" -- -D warnings
    done
fi

printf '\n== macOS: plugin shell tests with bash 3.2 as /bin/sh (Docker)\n'
if ! docker info >/dev/null 2>&1; then
    echo "SKIPPED: Docker is not running"
    skipped="$skipped macos-sh"
else
    # GNU tools, not busybox: busybox tr lacks POSIX forms that macOS's BSD tr has.
    docker build -q -t zcd-check-bash32 - >/dev/null <<EOF
FROM $BASH32_IMAGE
RUN apk add --no-cache python3 git tar xz coreutils && ln -sf /usr/local/bin/bash /bin/sh
EOF
    docker run --rm -v "$PWD":/repo:ro -w /repo zcd-check-bash32 sh tests/plugin/run.sh
fi

if [ -n "$skipped" ]; then
    printf '\nmacOS checks green, but SKIPPED:%s\n' "$skipped"
    exit 3
fi
printf '\nmacOS checks green\n'
