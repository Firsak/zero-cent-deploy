#!/usr/bin/env bash
# Local smoke test of the Dockerfiles zcd generates for each stack: node, python, go, static.
# Never run by CI or scripts/check.sh: it pulls public base images from Docker Hub (and the
# images may fetch packages while they build). It never talks to Google Cloud or GitHub.
#
# For each fixture crates/zcd-core/tests/fixtures/stacks/<stack>:
#   1. copy it into a temporary directory (the checkout is never changed);
#   2. write the generated files there with the zcd library (`cargo run --example dockerize`),
#      which also prints the port the image listens on;
#   3. docker build for linux/amd64, timed;
#   4. docker run with -e PORT=8080 and wait for GET / to answer 200;
#   5. print the image size, the build time and the time to the first 200, then remove the
#      container and the image.
#
# Usage:
#   e2e/smoke-stacks.sh [--timeout 60] [--no-cache] [stack ...]
# Without stacks it checks all four. Needs bash, cargo, docker and curl. cargo and docker run
# under `nice -n 10`; cargo with CARGO_BUILD_JOBS=4 unless set.

set -euo pipefail

TIMEOUT=60
NO_CACHE=()
STACKS=()
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
FIXTURES="$REPO_ROOT/crates/zcd-core/tests/fixtures/stacks"
WORKDIR=""
CONTAINERS=()
IMAGES=()
RESULTS=()
FAILED=0

usage() {
    sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'
}

cleanup() {
    local id
    for id in "${CONTAINERS[@]+"${CONTAINERS[@]}"}"; do
        docker rm --force "$id" >/dev/null 2>&1 || true
    done
    for id in "${IMAGES[@]+"${IMAGES[@]}"}"; do
        docker image rm --force "$id" >/dev/null 2>&1 || true
    done
    if [ -n "$WORKDIR" ]; then
        rm -rf "$WORKDIR"
    fi
}
trap cleanup EXIT

now_ms() {
    echo $(($(date +%s%N) / 1000000))
}

# Milliseconds as seconds with one decimal.
seconds() {
    printf '%d.%d' $(($1 / 1000)) $((($1 % 1000) / 100))
}

while [ $# -gt 0 ]; do
    case "$1" in
        --timeout)
            TIMEOUT="$2"
            shift 2
            ;;
        --no-cache)
            NO_CACHE=(--no-cache)
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        node | python | go | static)
            STACKS+=("$1")
            shift
            ;;
        *)
            echo "unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done
if [ ${#STACKS[@]} -eq 0 ]; then
    STACKS=(node python go static)
fi
for tool in cargo docker curl; do
    if ! command -v "$tool" >/dev/null; then
        echo "$tool is not installed" >&2
        exit 1
    fi
done

WORKDIR="$(mktemp -d)"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
echo "building the dockerize example"
(cd "$REPO_ROOT" && nice -n 10 cargo build --quiet -p zcd-core --example dockerize)

smoke() {
    local stack="$1" dir="$WORKDIR/$1" log="$WORKDIR/$1.log" image port started built
    local id mapping host_port status ready size
    image="zcd-smoke-$stack:$$"
    cp -R "$FIXTURES/$stack" "$dir"

    if ! (cd "$REPO_ROOT" && nice -n 10 cargo run --quiet -p zcd-core --example dockerize -- \
        "$dir") >"$log" 2>&1; then
        cat "$log" >&2
        RESULTS+=("$stack: generating the Dockerfile failed")
        return 1
    fi
    port="$(sed -n 's/^port=//p' "$log")"
    sed 's/^/  /' "$log"

    started="$(now_ms)"
    if ! nice -n 10 docker build "${NO_CACHE[@]+"${NO_CACHE[@]}"}" --platform linux/amd64 \
        --build-arg "ZCD_BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)" --tag "$image" "$dir" \
        >>"$log" 2>&1; then
        tail -30 "$log" >&2
        RESULTS+=("$stack: docker build failed")
        return 1
    fi
    built=$(($(now_ms) - started))
    IMAGES+=("$image")

    if ! id="$(nice -n 10 docker run --detach --platform linux/amd64 --env PORT=8080 \
        --publish "127.0.0.1::$port" "$image")"; then
        RESULTS+=("$stack: docker run failed")
        return 1
    fi
    CONTAINERS+=("$id")
    started="$(now_ms)"
    mapping="$(docker port "$id" "$port/tcp" | head -1)"
    host_port="${mapping##*:}"
    ready=""
    while [ $(($(now_ms) - started)) -lt $((TIMEOUT * 1000)) ]; do
        status="$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 2 \
            "http://127.0.0.1:$host_port/" || true)"
        if [ "$status" = "200" ]; then
            ready=$(($(now_ms) - started))
            break
        fi
        sleep 0.2
    done
    if [ -z "$ready" ]; then
        docker logs "$id" 2>&1 | tail -20 >&2
        RESULTS+=("$stack: no 200 on GET / within ${TIMEOUT} s (last status ${status:-none})")
        return 1
    fi

    size="$(docker image inspect --format '{{.Size}}' "$image")"
    RESULTS+=("$(printf '%-7s build OK in %5s s, GET / 200 after %4s s, image %6.1f MB' \
        "$stack:" "$(seconds "$built")" "$(seconds "$ready")" \
        "$(echo "$size" | awk '{print $1 / 1000000}')")")
    docker rm --force "$id" >/dev/null
    docker image rm --force "$image" >/dev/null
}

for stack in "${STACKS[@]}"; do
    echo "== $stack"
    if ! smoke "$stack"; then
        FAILED=1
    fi
done

echo
echo "results:"
for line in "${RESULTS[@]}"; do
    echo "  $line"
done
if [ "$FAILED" -ne 0 ]; then
    echo "smoke-stacks: FAILED" >&2
    exit 1
fi
echo "smoke-stacks: all stacks answered 200"
