#!/bin/sh
# Offline tests of the plugin's shell parts: the shim bin/zcd (download fallback chain, pinned
# hashes, cache, ZCD_BIN), .github/scripts/pin-shim.sh, the consent hook hooks/zcd-guard.sh and
# the test-project guard of e2e/run.sh.
#
#   sh tests/plugin/run.sh
#
# curl, gh, uname, sysctl and gcloud are stubs placed first on PATH, so nothing touches the
# network: the stubs serve fake release archives built here (Linux musl and both macOS builds). Needs sh, bash, tar with xz, sha256sum (or
# shasum), awk, git, python3.
set -u

root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
passed=0
failed=0

ok() {
    passed=$((passed + 1))
}

fail() {
    failed=$((failed + 1))
    printf 'FAIL: %s\n' "$*"
}

# expect <name> <command...>: the command must succeed.
expect() {
    name="$1"
    shift
    if "$@"; then ok; else fail "$name"; fi
}

contains() { # haystack needle
    case "$1" in *"$2"*) return 0 ;; *) return 1 ;; esac
}

not_contains() { # haystack needle
    if contains "$1" "$2"; then return 1; fi
    return 0
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

# --- Fixtures --------------------------------------------------------------------------------

stubs="$work/stubs"
assets="$work/assets"
mkdir -p "$stubs" "$assets" "$work/release/zcd-cli-x86_64-unknown-linux-musl"

# The musl build names ZCD_DIST_BINARY only when it is set: the shim sets it only on a Mac.
cat >"$work/release/zcd-cli-x86_64-unknown-linux-musl/zcd" <<'EOF'
#!/bin/sh
echo "fake-zcd $*${ZCD_DIST_BINARY:+ dist=$ZCD_DIST_BINARY}"
EOF
chmod +x "$work/release/zcd-cli-x86_64-unknown-linux-musl/zcd"
archive="$assets/zcd-cli-x86_64-unknown-linux-musl.tar.xz"
tar -cJf "$archive" -C "$work/release" zcd-cli-x86_64-unknown-linux-musl
hash="$(sha256_of "$archive")"

# The macOS builds print their target and the ZCD_DIST_BINARY the shim passed them.
for mac in aarch64-apple-darwin x86_64-apple-darwin; do
    mkdir -p "$work/release/zcd-cli-$mac"
    # shellcheck disable=SC2016 # $* and ZCD_DIST_BINARY expand when the fake build runs.
    printf '#!/bin/sh\necho "fake-%s $* dist=${ZCD_DIST_BINARY:-none}"\n' "$mac" >"$work/release/zcd-cli-$mac/zcd"
    chmod +x "$work/release/zcd-cli-$mac/zcd"
    tar -cJf "$assets/zcd-cli-$mac.tar.xz" -C "$work/release" "zcd-cli-$mac"
done
hash_arm="$(sha256_of "$assets/zcd-cli-aarch64-apple-darwin.tar.xz")"
hash_intel="$(sha256_of "$assets/zcd-cli-x86_64-apple-darwin.tar.xz")"

cat >"$work/release.json" <<'EOF'
{"url":"https://api.github.com/repos/Firsak/zero-cent-deploy/releases/77",
 "assets_url":"https://api.github.com/repos/Firsak/zero-cent-deploy/releases/77/assets",
 "tag_name":"v9.9.9-test","name":"9.9.9-test",
 "author":{"login":"someone","url":"https://api.github.com/users/someone"},
 "assets":[
  {"url": "https://api.github.com/repos/Firsak/zero-cent-deploy/releases/assets/4241","id":4241,
   "name": "zcd-cli-x86_64-unknown-linux-gnu.tar.xz",
   "uploader":{"login":"bot","url":"https://api.github.com/users/bot"}},
  {"url": "https://api.github.com/repos/Firsak/zero-cent-deploy/releases/assets/4242","id":4242,
   "name": "zcd-cli-x86_64-unknown-linux-musl.tar.xz",
   "uploader":{"login":"bot","url":"https://api.github.com/users/bot"}},
  {"url": "https://api.github.com/repos/Firsak/zero-cent-deploy/releases/assets/4243","id":4243,
   "name": "zcd-cli-aarch64-apple-darwin.tar.xz",
   "uploader":{"login":"bot","url":"https://api.github.com/users/bot"}}]}
EOF

cat >"$stubs/curl" <<'EOF'
#!/bin/sh
# curl stub: serves the fake release assets from STUB_ASSETS per STUB_PUBLIC / STUB_TOKEN; an
# asset named in STUB_MISSING is never served, one named in STUB_TAMPER is served altered. Logs
# argv and stdin headers.
printf 'curl %s\n' "$*" >>"$STUB_LOG"
out=""
url=""
from_stdin=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -H) [ "$2" = "@-" ] && from_stdin=1; shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
    esac
done
header=""
if [ "$from_stdin" -eq 1 ]; then
    header="$(cat)"
    printf 'curl-stdin %s\n' "$header" >>"$STUB_LOG"
fi
serve() { # asset-name
    [ "$1" != "${STUB_MISSING:-}" ] && [ -f "$STUB_ASSETS/$1" ] || exit 22
    if [ "$1" = "${STUB_TAMPER:-}" ]; then
        printf 'not the release' >"$out"
    else
        cp "$STUB_ASSETS/$1" "$out"
    fi
}
case "$url" in
    https://github.com/*/releases/download/*)
        case "${STUB_PUBLIC:-fail}" in
            ok) serve "${url##*/}" ;;
            tampered) printf 'not the release' >"$out" ;;
            *) exit 22 ;;
        esac ;;
    https://api.github.com/repos/*/releases/tags/*)
        [ "${STUB_TOKEN:-fail}" = ok ] && [ "$header" = "Authorization: Bearer $STUB_EXPECT_TOKEN" ] || exit 22
        cp "$STUB_RELEASE_JSON" "$out" ;;
    https://api.github.com/repos/*/releases/assets/4242)
        [ "$header" = "Authorization: Bearer $STUB_EXPECT_TOKEN" ] || exit 22
        serve zcd-cli-x86_64-unknown-linux-musl.tar.xz ;;
    https://api.github.com/repos/*/releases/assets/4243)
        [ "$header" = "Authorization: Bearer $STUB_EXPECT_TOKEN" ] || exit 22
        serve zcd-cli-aarch64-apple-darwin.tar.xz ;;
    *) exit 22 ;;
esac
EOF

cat >"$stubs/gh" <<'EOF'
#!/bin/sh
# gh stub: `gh release download <tag> -R <repo> -p <name> -D <dir>` per STUB_GH (STUB_MISSING as
# for curl).
printf 'gh %s\n' "$*" >>"$STUB_LOG"
[ "${STUB_GH:-fail}" = ok ] || exit 1
dir=""
name=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -D) dir="$2"; shift 2 ;;
        -p) name="$2"; shift 2 ;;
        *) shift ;;
    esac
done
[ "$name" != "${STUB_MISSING:-}" ] && [ -f "$STUB_ASSETS/$name" ] || exit 1
cp "$STUB_ASSETS/$name" "$dir/$name"
EOF

cat >"$stubs/uname" <<'EOF'
#!/bin/sh
case "${1:-}" in
    -m) echo "${STUB_ARCH:-x86_64}" ;;
    *) echo "${STUB_OS:-Linux}" ;;
esac
EOF

# sysctl stub: `sysctl -in sysctl.proc_translated` is 1 in an x86_64 process under Rosetta and
# prints nothing on an Intel Mac.
cat >"$stubs/sysctl" <<'EOF'
#!/bin/sh
printf 'sysctl %s\n' "$*" >>"$STUB_LOG"
[ -z "${STUB_TRANSLATED:-}" ] || echo "$STUB_TRANSLATED"
EOF
chmod +x "$stubs/curl" "$stubs/gh" "$stubs/uname" "$stubs/sysctl"

# ZCD_TEST_SH runs the shim under another shell (ZCD_TEST_SH=bash, ZCD_TEST_SH="busybox sh"):
# run_shim puts the stubs first on PATH, so a `sh` stub there is the shell under test.
if [ -n "${ZCD_TEST_SH:-}" ]; then
    printf '#!/bin/sh\nexec %s "$@"\n' "$ZCD_TEST_SH" >"$stubs/sh"
    chmod +x "$stubs/sh"
fi

# --- pin-shim.sh -----------------------------------------------------------------------------

pin="$root/.github/scripts/pin-shim.sh"
shim="$work/zcd"
cp "$root/bin/zcd" "$shim"
chmod +x "$shim"
# Only the Linux part of the file: a release before the macOS builds.
printf '%s *zcd-cli-x86_64-unknown-linux-musl.tar.xz\r\n%s  zcd-cli-x86_64-unknown-linux-gnu.tar.xz\n%s  zcd-cli-installer.sh\n' \
    "$hash" "$(printf 'b%.0s' $(seq 64))" "$(printf 'c%.0s' $(seq 64))" >"$work/linux-only.sum"
cp "$shim" "$work/zcd.unpinned"
if sh "$pin" 9.9.9-test "$work/linux-only.sum" "$shim" 2>/dev/null; then
    fail "pin-shim must refuse a release without the macOS builds the shim pins"
else
    ok
fi
expect "a release without the macOS builds leaves the shim unchanged" cmp -s "$shim" "$work/zcd.unpinned"
{
    cat "$work/linux-only.sum"
    printf '%s  zcd-cli-aarch64-apple-darwin.tar.xz\n%s  zcd-cli-x86_64-apple-darwin.tar.xz\n' "$hash_arm" "$hash_intel"
} >"$work/sha256.sum"

expect "pin-shim pins version and hash" sh "$pin" 9.9.9-test "$work/sha256.sum" "$shim" >/dev/null
expect "pinned version" grep -qx 'ZCD_VERSION="9.9.9-test"' "$shim"
expect "pinned musl hash" grep -qx "ZCD_SHA256_x86_64_unknown_linux_musl=\"$hash\"" "$shim"
expect "pinned Apple Silicon hash" grep -qx "ZCD_SHA256_aarch64_apple_darwin=\"$hash_arm\"" "$shim"
expect "pinned Intel Mac hash" grep -qx "ZCD_SHA256_x86_64_apple_darwin=\"$hash_intel\"" "$shim"
expect "shim stays executable" test -x "$shim"
cp "$shim" "$work/zcd.pinned"
expect "pinning again is idempotent" sh "$pin" 9.9.9-test "$work/sha256.sum" "$shim" >/dev/null
expect "idempotent content" cmp -s "$shim" "$work/zcd.pinned"

printf '%s  zcd-cli-aarch64-unknown-linux-musl.tar.xz\n' "$hash" >"$work/other.sum"
if sh "$pin" 9.9.9-other "$work/other.sum" "$shim" 2>/dev/null; then
    fail "pin-shim must refuse a sums file without the pinned target"
else
    ok
fi
expect "a refused pin leaves the shim unchanged" cmp -s "$shim" "$work/zcd.pinned"
if sh "$pin" v9.9.9 "$work/sha256.sum" "$shim" 2>/dev/null; then
    fail "pin-shim must refuse a version with a leading v"
else
    ok
fi

# --- Shim ------------------------------------------------------------------------------------

log="$work/stub.log"

# run_shim <var=value...> <command...>: runs the pinned shim copy with stubs first on PATH;
# sets $out (stdout+stderr) and $status.
run_shim() {
    : >"$log"
    set -- env -u ZCD_BIN -u ZCD_GITHUB_TOKEN -u ZCD_SHIM_VIA_BIN -u ZCD_DIST_BINARY PATH="$stubs:$PATH" STUB_LOG="$log" STUB_ASSETS="$assets" \
        STUB_RELEASE_JSON="$work/release.json" STUB_EXPECT_TOKEN="tok-123" \
        ZCD_CACHE_DIR="$work/cache" "$@"
    out="$("$@" 2>&1)"
    status=$?
}

cached="$work/cache/9.9.9-test/x86_64-unknown-linux-musl/zcd"

run_shim STUB_PUBLIC=fail STUB_GH=fail sh "$shim" --version
expect "all sources failing exits 1" test "$status" -eq 1
expect "the error explains gh login" contains "$out" "gh auth login"
expect "the error explains the token" contains "$out" "ZCD_GITHUB_TOKEN"
expect "the error explains the local build" contains "$out" "export ZCD_BIN="
expect "nothing cached after a failure" test ! -e "$cached"

run_shim STUB_PUBLIC=tampered STUB_GH=ok sh "$shim" --version
expect "a tampered archive is refused" test "$status" -eq 1
expect "the refusal names the mismatch" contains "$out" "sha256 mismatch"
expect "no other source after a mismatch" test "$(grep -c '^gh ' "$log")" -eq 0
expect "nothing cached after a mismatch" test ! -e "$cached"

run_shim STUB_PUBLIC=fail STUB_GH=ok sh "$shim" ls --json
expect "gh is the second source" test "$status" -eq 0
expect "gh download runs zcd with the arguments" test "$out" = "fake-zcd ls --json"
expect "gh was asked for the pinned tag" grep -q '^gh release download v9.9.9-test -R Firsak/zero-cent-deploy -p zcd-cli-x86_64-unknown-linux-musl.tar.xz' "$log"
expect "the binary is cached" test -x "$cached"

expect "the binary's own sha256 is recorded next to it" test "$(cat "$cached.sha256")" = "$(sha256_of "$cached")"
expect "the recorded sha256 is mode 0644" test -n "$(find "$cached.sha256" -perm 0644)"
expect "no partial file is left" test "$(find "$work/cache" -name '*.partial.*' | wc -l)" -eq 0

run_shim STUB_PUBLIC=fail STUB_GH=fail sh "$shim" status
expect "the cache needs no download" test "$out" = "fake-zcd status"
expect "the cache makes no calls" test ! -s "$log"

# Every cached run checks the binary against the recorded sha256; a refusal runs nothing,
# downloads nothing and deletes nothing.
cp "$cached" "$work/cached.good"
cp "$cached.sha256" "$work/cached.sha256"
printf '#!/bin/sh\necho "tampered $*"\n' >"$cached"
run_shim STUB_PUBLIC=ok STUB_GH=ok sh "$shim" status
expect "a changed cached binary is refused" test "$status" -eq 1
expect "a changed cached binary never runs" not_contains "$out" "tampered"
expect "the refusal names the hash file" contains "$out" "recorded in $cached.sha256"
expect "the refusal says how to fix it" contains "$out" "rm -rf \"${cached%/*}\""
expect "a refusal downloads nothing" test ! -s "$log"
expect "a refusal keeps the binary" test -f "$cached"
expect "a refusal keeps the hash file" cmp -s "$cached.sha256" "$work/cached.sha256"

# A cache of an older shim has no hash file: the release is downloaded and verified again,
# and its binary replaces the cached one.
printf '#!/bin/sh\necho "legacy $*"\n' >"$cached"
rm -f "$cached.sha256"
run_shim STUB_PUBLIC=ok STUB_GH=ok sh "$shim" status
expect "a cache without a recorded sha256 downloads again" test "$status" -eq 0
expect "the downloaded binary runs, not the unchecked one" contains "$out" "fake-zcd status"
expect "the unchecked binary never runs" not_contains "$out" "legacy"
expect "one note says why it downloads" contains "$out" "no recorded sha256"
expect "the download was verified against the pin" grep -q 'releases/download' "$log"
expect "the cached binary is replaced" cmp -s "$cached" "$work/cached.good"
expect "the hash is recorded again" cmp -s "$cached.sha256" "$work/cached.sha256"
run_shim STUB_PUBLIC=fail STUB_GH=fail sh "$shim" status
expect "after the new download the cache runs without a note" test "$out" = "fake-zcd status"

# Without a hash file and without a reachable release nothing runs.
rm -f "$cached.sha256"
run_shim STUB_PUBLIC=fail STUB_GH=fail sh "$shim" status
expect "a cache without a hash and no download runs nothing" test "$status" -eq 1
expect "the unchecked cached binary is not run" not_contains "$out" "fake-zcd"
cp "$work/cached.sha256" "$cached.sha256"

for garbled in "not a sha256" "$(sha256_of "$cached")  zcd" "$(sha256_of "$cached" | cut -c1-63)" \
    "$(sha256_of "$cached" | tr 'a-f' 'A-F')" "$(sha256_of "$cached"; sha256_of "$cached")"; do
    printf '%s\n' "$garbled" >"$cached.sha256"
    run_shim STUB_PUBLIC=ok sh "$shim" status
    expect "a garbled hash file is refused ($garbled)" test "$status" -eq 1
    expect "a garbled hash file never runs ($garbled)" not_contains "$out" "fake-zcd"
done
ln -s "$work/cached.sha256" "$cached.sha256.link"
rm -f "$cached.sha256"
mv "$cached.sha256.link" "$cached.sha256"
run_shim STUB_PUBLIC=ok sh "$shim" status
expect "a hash file that is a symbolic link is refused" test "$status" -eq 1
rm -f "$cached.sha256"

cp "$work/cached.sha256" "$cached.sha256"
run_shim STUB_PUBLIC=fail STUB_GH=fail sh "$shim" status
expect "the restored hash runs the cached binary" test "$out" = "fake-zcd status"

# An install cut short between the hash file and the binary downloads again.
rm -f "$cached"
run_shim STUB_PUBLIC=ok sh "$shim" status
expect "a hash without a binary downloads again" test "$out" = "fake-zcd status"
expect "the download records the hash again" test "$(cat "$cached.sha256")" = "$(sha256_of "$cached")"
rm -rf "$work/cache"

run_shim STUB_PUBLIC=ok STUB_GH=ok sh "$shim" deploy
expect "public releases are the first source" test "$out" = "fake-zcd deploy"
expect "public download skips gh" test "$(grep -c '^gh ' "$log")" -eq 0
expect "public URL" grep -q 'https://github.com/Firsak/zero-cent-deploy/releases/download/v9.9.9-test/zcd-cli-x86_64-unknown-linux-musl.tar.xz' "$log"
rm -rf "$work/cache"

run_shim STUB_PUBLIC=fail STUB_GH=fail STUB_TOKEN=ok ZCD_GITHUB_TOKEN=tok-123 sh "$shim" audit
expect "the token is the third source" test "$out" = "fake-zcd audit"
expect "the asset id comes from the release JSON" grep -q 'releases/assets/4242' "$log"
expect "the token never appears in argv" test "$(grep '^curl ' "$log" | grep -c 'tok-123')" -eq 0
expect "the token goes through stdin" grep -q '^curl-stdin Authorization: Bearer tok-123' "$log"
rm -rf "$work/cache"

run_shim STUB_PUBLIC=fail STUB_GH=fail STUB_TOKEN=ok ZCD_GITHUB_TOKEN=wrong sh "$shim" audit
expect "a rejected token falls through to the error" test "$status" -eq 1
rm -rf "$work/cache"

# Cache pruning after a new download: this version and the newest other one stay. The newest
# is told by the binary's own mtime, so folders the prune touched never look new.
musl="x86_64-unknown-linux-musl"
for v in 0.0.1 0.0.2 0.0.3 0.0.4; do
    mkdir -p "$work/cache/$v/$musl"
    printf 'old\n' >"$work/cache/$v/$musl/zcd"
    sha256_of "$work/cache/$v/$musl/zcd" >"$work/cache/$v/$musl/zcd.sha256"
done
printf 'keep me\n' >"$work/cache/0.0.2/notes.txt"
touch -t 202601010000 "$work/cache/0.0.1/$musl/zcd"
touch -t 202602010000 "$work/cache/0.0.2/$musl/zcd"
touch -t 202603010000 "$work/cache/0.0.3/$musl/zcd"
touch -t 202604010000 "$work/cache/0.0.4/$musl/zcd"
touch -t 202605010000 "$work/cache/0.0.1"
mkdir -p "$work/cache/not-a-version/$musl" "$work/outside/$musl" "$work/cache/0.0.7/$musl" \
    "$work/cache/0.0.8/$musl" "$work/cache/0.0.9"
printf 'other\n' >"$work/cache/not-a-version/$musl/zcd"
printf 'outside\n' >"$work/outside/$musl/zcd"
ln -s "$work/outside" "$work/cache/0.0.5"
ln -s "$work/outside/$musl" "$work/cache/0.0.9/$musl"
mkdir -p "$work/cache/0.0.6/$musl"
ln -s "$work/outside/$musl/zcd" "$work/cache/0.0.6/$musl/zcd"
printf 'partial\n' >"$work/cache/0.0.8/$musl/zcd.partial.$$"
printf 'stale\n' >"$work/cache/0.0.8/$musl/zcd.partial.999999999"
printf 'partial\n' >"$work/cache/0.0.8/$musl/zcd.sha256.partial.$$"
printf 'stale\n' >"$work/cache/0.0.8/$musl/zcd.sha256.partial.999999999"
run_shim STUB_PUBLIC=ok sh "$shim" ls
expect "pruning never blocks the run" test "$out" = "fake-zcd ls"
expect "the new version is cached" test -x "$cached"
expect "the newest other binary stays" test -f "$work/cache/0.0.4/$musl/zcd"
expect "the newest other binary keeps its hash file" test -f "$work/cache/0.0.4/$musl/zcd.sha256"
expect "a folder's own mtime does not count" test ! -e "$work/cache/0.0.1"
expect "older versions are removed" test ! -e "$work/cache/0.0.3"
expect "an old binary next to foreign files is removed" test ! -e "$work/cache/0.0.2/$musl/zcd"
expect "its hash file is removed with it" test ! -e "$work/cache/0.0.2/$musl/zcd.sha256"
expect "foreign files stay" test -f "$work/cache/0.0.2/notes.txt"
expect "names that are no version stay" test -f "$work/cache/not-a-version/$musl/zcd"
expect "a symbolic version link is not followed" test -L "$work/cache/0.0.5"
expect "a symbolic target link is not followed" test -L "$work/cache/0.0.9/$musl"
expect "a symbolic binary link is not removed" test -L "$work/cache/0.0.6/$musl/zcd"
expect "nothing outside the cache is touched" test -f "$work/outside/$musl/zcd"
expect "empty folders the shim did not empty stay" test -d "$work/cache/0.0.7/$musl"
expect "a partial file of a running download stays" test -f "$work/cache/0.0.8/$musl/zcd.partial.$$"
expect "a stale partial file is removed" test ! -e "$work/cache/0.0.8/$musl/zcd.partial.999999999"
expect "a partial hash file of a running download stays" test -f "$work/cache/0.0.8/$musl/zcd.sha256.partial.$$"
expect "a stale partial hash file is removed" test ! -e "$work/cache/0.0.8/$musl/zcd.sha256.partial.999999999"

run_shim STUB_PUBLIC=fail STUB_GH=fail sh "$shim" status
expect "a cached run prunes nothing" test -f "$work/cache/0.0.4/$musl/zcd"

# A second upgrade keeps the version that was current before it, not the touched folder 0.0.2.
sed 's/^ZCD_VERSION=.*/ZCD_VERSION="9.9.10-test"/' "$shim" >"$work/zcd.next"
run_shim STUB_PUBLIC=ok sh "$work/zcd.next" ls
expect "the second upgrade runs" test "$out" = "fake-zcd ls"
expect "the previous version stays after a second upgrade" test -x "$cached"
expect "the one before it goes" test ! -e "$work/cache/0.0.4/$musl/zcd"
expect "the one before it goes with its hash file" test ! -e "$work/cache/0.0.4"
expect "foreign files still stay" test -f "$work/cache/0.0.2/notes.txt"
rm -rf "$work/cache" "$work/outside"

# A relative cache path is never pruned (it would prune relative to the current directory).
mkdir -p "$work/rel/cache/0.0.1/$musl"
printf 'old\n' >"$work/rel/cache/0.0.1/$musl/zcd"
# Not in a subshell: expect counts in this shell.
here="$(pwd)"
cd "$work/rel" || exit 1
run_shim STUB_PUBLIC=ok ZCD_CACHE_DIR=cache sh "$shim" ls
cd "$here" || exit 1
expect "a relative cache still runs" test "$out" = "fake-zcd ls"
expect "a relative cache is not pruned" test -f "$work/rel/cache/0.0.1/$musl/zcd"
rm -rf "$work/rel"

printf '#!/bin/sh\necho "local-zcd $*"\n' >"$work/local-zcd"
chmod +x "$work/local-zcd"
run_shim ZCD_BIN="$work/local-zcd" STUB_PUBLIC=ok sh "$shim" down blog
expect "ZCD_BIN runs a local build" test "$out" = "local-zcd down blog"
expect "ZCD_BIN downloads nothing" test ! -s "$log"

run_shim ZCD_BIN="$work/release.json" sh "$shim" ls
expect "ZCD_BIN must be executable" contains "$out" "is not an executable file"

run_shim ZCD_BIN="$shim" sh "$shim" ls
expect "ZCD_BIN pointing at the shim stops" contains "$out" "runs the shim again"

for platform in Linux:aarch64 FreeBSD:amd64 Darwin:i386; do
    run_shim STUB_OS="${platform%%:*}" STUB_ARCH="${platform#*:}" STUB_PUBLIC=ok sh "$shim" ls
    expect "unsupported platform $platform is refused" test "$status" -eq 1
    expect "the refusal for $platform points at ZCD_BIN" contains "$out" "ZCD_BIN"
    expect "an unsupported platform $platform downloads nothing" test "$(grep -Ec '^(curl|gh) ' "$log")" -eq 0
done

sed 's/^ZCD_SHA256_x86_64_unknown_linux_musl=.*/ZCD_SHA256_x86_64_unknown_linux_musl="abc"/' "$shim" >"$work/zcd.bad"
run_shim STUB_PUBLIC=ok sh "$work/zcd.bad" ls
expect "a malformed pinned hash is refused" contains "$out" "malformed"
expect "a malformed pin downloads nothing" test ! -s "$log"

# --- Shim on macOS -----------------------------------------------------------------------------

arm="$work/cache/9.9.9-test/aarch64-apple-darwin/zcd"
intel="$work/cache/9.9.9-test/x86_64-apple-darwin/zcd"
rm -rf "$work/cache"

# A first run on Apple Silicon installs the macOS build and the musl build that `zcd init`
# uploads for CI, both verified against their pins, and passes the musl path to zcd.
run_shim STUB_OS=Darwin STUB_ARCH=arm64 STUB_PUBLIC=ok sh "$shim" init
expect "Apple Silicon runs the arm64 build" test "$out" = "fake-aarch64-apple-darwin init dist=$cached"
expect "the arm64 build is cached with its hash" test "$(cat "$arm.sha256")" = "$(sha256_of "$arm")"
expect "the musl build is cached with its hash" test "$(cat "$cached.sha256")" = "$(sha256_of "$cached")"
expect "both archives come from the release" test "$(grep -c 'releases/download/v9.9.9-test/zcd-cli-' "$log")" -eq 2
expect "no Intel build on Apple Silicon" test ! -e "$intel"

run_shim STUB_OS=Darwin STUB_ARCH=arm64 STUB_PUBLIC=fail STUB_GH=fail sh "$shim" ls
expect "a cached Mac run downloads nothing" test ! -s "$log"
expect "a cached Mac run passes the musl build" test "$out" = "fake-aarch64-apple-darwin ls dist=$cached"

# The macOS binary is checked against its recorded hash on every run, like the Linux one.
cp "$arm" "$work/arm.good"
printf '#!/bin/sh\necho "tampered $*"\n' >"$arm"
run_shim STUB_OS=Darwin STUB_ARCH=arm64 STUB_PUBLIC=ok sh "$shim" ls
expect "a changed cached macOS binary is refused" test "$status" -eq 1
expect "a changed cached macOS binary never runs" not_contains "$out" "tampered"
cp "$work/arm.good" "$arm"

# ZCD_DIST_BINARY set by the user wins, and the shim then fetches no musl build.
rm -rf "${cached%/*}"
run_shim STUB_OS=Darwin STUB_ARCH=arm64 STUB_PUBLIC=ok ZCD_DIST_BINARY=/own/zcd sh "$shim" init
expect "a ZCD_DIST_BINARY of the user is kept" test "$out" = "fake-aarch64-apple-darwin init dist=/own/zcd"
expect "with ZCD_DIST_BINARY set no musl build is fetched" test ! -e "$cached"
expect "with ZCD_DIST_BINARY set nothing is downloaded" test ! -s "$log"

# Without the musl build zcd still runs, says why, and the next run tries again.
run_shim STUB_OS=Darwin STUB_ARCH=arm64 STUB_PUBLIC=ok STUB_GH=ok \
    STUB_MISSING=zcd-cli-x86_64-unknown-linux-musl.tar.xz sh "$shim" ls
expect "a Mac without the musl build still runs zcd" contains "$out" "fake-aarch64-apple-darwin ls dist=none"
expect "the missing musl build is named" contains "$out" "zcd-cli-x86_64-unknown-linux-musl.tar.xz"
expect "the missing musl build is not cached" test ! -e "$cached"
run_shim STUB_OS=Darwin STUB_ARCH=arm64 STUB_PUBLIC=ok sh "$shim" ls
expect "the next run installs the musl build" test "$out" = "fake-aarch64-apple-darwin ls dist=$cached"
expect "only the musl build was downloaded again" test "$(grep -c 'releases/download' "$log")" -eq 1

# A musl build without its hash file is fetched and verified again.
rm -f "$cached.sha256"
printf '#!/bin/sh\necho unchecked\n' >"$cached"
run_shim STUB_OS=Darwin STUB_ARCH=arm64 STUB_PUBLIC=ok sh "$shim" ls
expect "a musl build without a hash file is replaced" test "$(cat "$cached.sha256")" = "$(sha256_of "$cached")"
expect "the replaced musl build is the release" cmp -s "$cached" "$work/release/zcd-cli-x86_64-unknown-linux-musl/zcd"

# A tampered musl archive stops everything, as for the binary that runs.
rm -rf "${cached%/*}"
run_shim STUB_OS=Darwin STUB_ARCH=arm64 STUB_PUBLIC=ok STUB_GH=ok \
    STUB_TAMPER=zcd-cli-x86_64-unknown-linux-musl.tar.xz sh "$shim" ls
expect "a tampered musl archive is refused" test "$status" -eq 1
expect "a tampered musl archive runs nothing" not_contains "$out" "fake-"
expect "the refusal names the musl archive" contains "$out" "sha256 mismatch for zcd-cli-x86_64-unknown-linux-musl.tar.xz"
expect "nothing is cached from a tampered archive" test ! -e "$cached"
rm -rf "$work/cache"

# Intel Macs get the Intel build; an x86_64 shell under Rosetta gets the arm64 one.
run_shim STUB_OS=Darwin STUB_ARCH=x86_64 STUB_PUBLIC=ok sh "$shim" ls
expect "an Intel Mac runs the Intel build" test "$out" = "fake-x86_64-apple-darwin ls dist=$cached"
expect "the Intel build is cached" test -x "$intel"
run_shim STUB_OS=Darwin STUB_ARCH=x86_64 STUB_TRANSLATED=1 STUB_PUBLIC=ok sh "$shim" ls
expect "Rosetta runs the native arm64 build" test "$out" = "fake-aarch64-apple-darwin ls dist=$cached"
rm -rf "$work/cache"

# The token source finds the macOS asset too.
run_shim STUB_OS=Darwin STUB_ARCH=arm64 STUB_PUBLIC=fail STUB_GH=fail STUB_TOKEN=ok ZCD_GITHUB_TOKEN=tok-123 sh "$shim" ls
expect "the token downloads both builds" test "$out" = "fake-aarch64-apple-darwin ls dist=$cached"
expect "the arm64 asset id comes from the release JSON" grep -q 'releases/assets/4243' "$log"
rm -rf "$work/cache"

# A Linux run never fetches a macOS build and passes no ZCD_DIST_BINARY.
run_shim STUB_PUBLIC=ok sh "$shim" ls
expect "Linux fetches only the musl build" test "$(grep -c 'releases/download' "$log")" -eq 1
expect "Linux passes no ZCD_DIST_BINARY" test "$out" = "fake-zcd ls"

# Pruning removes every build of an old version.
for t in aarch64-apple-darwin x86_64-unknown-linux-musl; do
    for v in 0.0.1 0.0.2; do
        mkdir -p "$work/cache/$v/$t"
        printf 'old\n' >"$work/cache/$v/$t/zcd"
        sha256_of "$work/cache/$v/$t/zcd" >"$work/cache/$v/$t/zcd.sha256"
    done
done
touch -t 202601010000 "$work/cache/0.0.1/aarch64-apple-darwin/zcd"
touch -t 202602010000 "$work/cache/0.0.2/aarch64-apple-darwin/zcd"
rm -rf "$work/cache/9.9.9-test"
run_shim STUB_OS=Darwin STUB_ARCH=arm64 STUB_PUBLIC=ok sh "$shim" ls
expect "a Mac download prunes the old version with both builds" test ! -e "$work/cache/0.0.1"
expect "the newest other version keeps both builds" test -f "$work/cache/0.0.2/x86_64-unknown-linux-musl/zcd"
rm -rf "$work/cache"

# ZCD_SHIM_CACHE_ONLY (the consent hook's plan summaries) never downloads.
run_shim STUB_PUBLIC=ok ZCD_SHIM_CACHE_ONLY=1 sh "$shim" plan show x
expect "cache only without a cache stops" test "$status" -eq 1
expect "cache only without a cache downloads nothing" test ! -s "$log"
expect "cache only without a cache says why" contains "$out" "ZCD_SHIM_CACHE_ONLY"
run_shim STUB_PUBLIC=ok sh "$shim" ls
run_shim STUB_PUBLIC=ok ZCD_SHIM_CACHE_ONLY=1 sh "$shim" plan show x
expect "cache only runs the cached zcd" test "$out" = "fake-zcd plan show x"
rm -rf "$work/cache"
run_shim STUB_OS=Darwin STUB_ARCH=arm64 STUB_PUBLIC=ok STUB_MISSING=zcd-cli-x86_64-unknown-linux-musl.tar.xz sh "$shim" ls
run_shim STUB_OS=Darwin STUB_ARCH=arm64 STUB_PUBLIC=ok ZCD_SHIM_CACHE_ONLY=1 sh "$shim" plan show x
expect "cache only on a Mac skips the missing musl build" test "$out" = "fake-aarch64-apple-darwin plan show x dist=none"
expect "cache only on a Mac downloads nothing" test ! -s "$log"
rm -rf "$work/cache"

# curl gives up on a stuck network instead of hanging every command.
run_shim STUB_PUBLIC=ok sh "$shim" ls
expect "downloads have a connect timeout" grep -q -e '--connect-timeout 20' "$log"
expect "downloads give up when the transfer stalls" grep -q -e '--speed-limit 1024 --speed-time 60' "$log"
rm -rf "$work/cache"

# The shim as committed may pin a release without macOS builds: a Mac is told so, nothing downloads.
cp "$root/bin/zcd" "$work/zcd.repo"
sed -e 's/^ZCD_SHA256_aarch64_apple_darwin=.*/ZCD_SHA256_aarch64_apple_darwin=""/' "$work/zcd.repo" >"$work/zcd.nomac"
run_shim STUB_OS=Darwin STUB_ARCH=arm64 STUB_PUBLIC=ok sh "$work/zcd.nomac" ls
expect "a shim without a macOS pin refuses on a Mac" test "$status" -eq 1
expect "the refusal says the release has no macOS build" contains "$out" "pins no zcd"
expect "the refusal points at ZCD_BIN" contains "$out" "ZCD_BIN"
expect "a missing macOS pin downloads nothing" test ! -s "$log"

# --- Consent hook ----------------------------------------------------------------------------

hook="$root/hooks/zcd-guard.sh"
nl='
'

# run_hook <raw hook JSON> [var=value...]: runs the hook without the caller's plugin root; sets
# $hook_out (its stdout) and $reason (the decoded permissionDecisionReason of a valid "ask"
# answer, else empty).
run_hook() {
    json="$1"
    shift
    hook_out="$(printf '%s' "$json" | env -u CLAUDE_PLUGIN_ROOT "$@" sh "$hook")"
    reason="$(printf '%s' "$hook_out" | python3 -c '
import json, sys
answer = json.load(sys.stdin)["hookSpecificOutput"]
assert answer["hookEventName"] == "PreToolUse"
assert answer["permissionDecision"] == "ask"
sys.stdout.write(answer["permissionDecisionReason"])' 2>/dev/null)" || reason=""
}

bash_call() { # the hook JSON of a Bash call; $1 (and $2) are already JSON-escaped
    printf '{"session_id":"s","tool_name":"Bash","tool_input":{"command":"%s","description":"%s"}}' "$1" "${2:-run it}"
}

decision() { # JSON-escaped command -> ask | pass | broken
    run_hook "$(bash_call "$1")"
    if [ -z "$hook_out" ]; then
        echo pass
    elif [ -n "$reason" ]; then
        echo ask
    else
        echo broken
    fi
}

# Each line: expected decision, then the raw JSON "command" value (already JSON-escaped); lines
# starting with # are comments. Only what changes something in that same process is asked;
# planning commands pass silently.
while IFS='|' read -r expected command; do
    case "$expected" in "" | "#"*) continue ;; esac
    got="$(decision "$command")"
    if [ "$got" = "$expected" ]; then ok; else fail "hook: '$command' gave $got, expected $expected"; fi
done <<'EOF'
ask|zcd apply 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ask|zcd apply 0123abcd
ask|FOO=1 /home/u/.local/share/zcd/0.1.0/x86_64-unknown-linux-musl/zcd apply 0123abcd --project p
ask|cd examples/static\nzcd apply 0123abcd
ask|zcd plan show 0123abcd && zcd apply 0123abcd
ask|zcd down example-static --confirm=example-static
ask|zcd down --confirm example-static example-static
ask|sh -c \"zcd down blog --confirm=blog\"
ask|bash -lc 'cd ~/blog && zcd down blog --confirm=blog'
ask|zcd killswitch test --level 50 --project p
ask|zcd killswitch \"test\" --level 100
ask|zcd doctor --repair-state --project p
ask|zcd deploy --adopt
ask|zcd deploy --preview --rotate-password
ask|cd examples/static && zcd deploy --preview --rotate-password --project p
ask|zcd ci --set-github-token
ask|cd ~/blog && zcd ci --project p --set-github-token
ask|printf '%s' tok | zcd ci --set-github-token
ask|zcd $(cat args.txt)
ask|zcd `cat args.txt`
ask|zcd \"$SUB\" 0123abcd
ask|xargs zcd < args.txt
ask|eval zcd ap\"\"ply 0123abcd
ask|zcd \u0061pply 0123abcd
ask|\\zcd down blog --confirm=blog
ask|z''cd apply 0123abcd
ask|\"z\"cd killswitch test --level 50
ask|zc\\d down blog --confirm=blog
ask|ZCD=zc; ${ZCD}d down blog
ask|zcd down blog --con\"\"firm=blog
ask|zcd killswitch t\\est --level 100
ask|cd ~/blog && \\zcd ci --set-github-token
ask|$'z'cd down blog --confirm=blog
ask|$\"z\"cd killswitch test --level 50
ask|$'\\x7acd' apply 0123abcd
ask|$'\\172cd' down blog --confirm=blog
ask|$(printf '\\x7acd') down blog --confirm=blog
ask|zcd>/dev/null down blog --confirm=blog
ask|zcd</dev/null apply 0123abcd
ask|~/.local/bin/zc? down blog --confirm=blog
ask|z[c]d apply 0123abcd
ask|z*d apply 0123abcd
ask|{z,}cd apply 0123abcd
ask|z{c..c}d down blog --confirm=blog
ask|z\\\ncd down blog --confirm=blog
ask|ZCD apply 0123abcd
ask|zcd apply 0123abcd
pass|\\zcd down blog
pass|z''cd deploy
pass|zcd>/dev/null down blog
pass|ls *
pass|ls src/*.rs && cat docs/*.md
pass|mkdir -p src/{a,b} && echo {a..z}
pass|[ -f x ] && echo ok
pass|find . -name '*.rs' -exec grep -n apply {} \;
pass|printf '%s\\n' apply
pass|zcd down example-static
pass|zcd down example-static --project zcd-e2e-0a1b2c
pass|FOO=1 zcd down blog
pass|sh -c \"zcd down blog\"
pass|/home/u/.local/share/zcd/0.1.0/x86_64-unknown-linux-musl/zcd revive --project p
pass|zcd revive --project p --resume
pass|zcd revive --project p --raise-budget 3
ask|zcd revive --project p --restore-earlier-episodes
ask|zcd revive --restore-earlier-episodes --project p --resume
pass|cd examples/static && zcd route --rebuild
pass|zcd domain example.com --apply-dns
pass|zcd domain example.com --cutover
pass|zcd domain example.com --rollback
pass|zcd init --accept-hard-stop=zcd-e2e-0a1b2c
pass|zcd plan show 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
pass|zcd deploy
pass|cd examples/static && zcd deploy
pass|zcd deploy; echo \"EXIT=$?\"
pass|zcd deploy --project p --trigger schedule --preview --no-cache
pass|zcd ls --json
pass|zcd audit
pass|zcd route
pass|zcd ci
pass|zcd killswitch status
pass|zcdown
pass|git commit -m \"apply the plan\"
pass|echo zcd-down
# Every command that changes something itself, with its flags in other orders and positions.
ask|zcd apply 0123abcd --project p
ask|timeout 60 zcd apply 0123abcd
ask|zcd killswitch test --level=100 --project p
ask|zcd killswitch test --project p --level 50
ask|zcd killswitch test --level 50 2>&1
ask|zcd doctor --project p --repair-state
ask|zcd down blog --repo ~/blog --confirm blog
ask|zcd down blog --confirm=blog --project p
ask|zcd down blog --delete-data=blog
ask|zcd down blog --delete-data blog --project p
ask|zcd down blog --confirm=blog --delete-data=blog
ask|zcd ci --dir ~/blog --set-github-token
ask|zcd deploy --adopt --project p
ask|zcd deploy --project p --preview --rotate-password
ask|zcd deploy --preview --print-password
ask|cat ~/.config/zcd/preview-zcd-home-4f2a1c-blog.password
ask|less /home/u/.config/zcd/preview-p-blog.password
ask|head -1 \"$HOME/.config/zcd/preview-p-blog.password\"
ask|cat ~/.config/zcd/preview-*.password
ask|cat ~/.config/zcd/preview-*
ask|cd ~/.config/zcd && cat preview-p-blog.password | head
ask|cat ~/.config/zcd/*
ask|find ~/.config -name *.password -exec cat {} +
ask|less ~/.config/zcd/preview-p-blog.password
ask|head -n1 ~/.config/zcd/*.password
ask|grep -r . ~/.config/zcd
ask|cat \"$XDG_CONFIG_HOME/zcd/preview-p-blog.password\"
ask|cat ${XDG_CONFIG_HOME}/zcd/*
ask|cd /tmp && cat */zcd/*
pass|cat ~/.config/other/settings.json
pass|grep -r token ~/.config/other
ask|zcd deploy --project p --preview --rotate-password --print-password
ask|cd examples/static && zcd deploy --print-password --preview > out.txt
ask|zcd neon login
ask|NEON_API_KEY=x zcd neon login
ask|cd ~/todo && zcd \"neon\" login
ask|NEON_API_KEY=napi_abc zcd ls
ask|NEON_API_KEY='napi_abc' zcd neon link quiet-river-12345678
ask|export NEON_API_KEY=napi_abc; zcd ls
ask|zcd secret set todo API_KEY
ask|zcd secret set todo API_KEY --accept-cost --project p --dir ~/todo
ask|printf %s value | zcd secret set todo API_KEY
ask|zcd secret set todo API_KEY < key.txt
ask|cd ~/todo && zcd \"secret\" set todo API_KEY
ask|zcd secret set todo API_KEY --mode bundle
# Read-only commands.
pass|zcd
pass|zcd --version
pass|zcd --help
pass|zcd schema
pass|zcd ls --project p
pass|zcd ls --json | head -50
pass|zcd audit --json
pass|zcd audit --project p --profile ci --fail-on error
pass|zcd plan show 0123abcd
pass|zcd dashboard
pass|zcd doctor
pass|zcd doctor --project p
pass|zcd debug whoami
pass|zcd debug whoami --project p
pass|zcd killswitch status --project p
# Commands that only print a plan (it runs through `zcd apply`, which is asked).
pass|zcd init
pass|zcd init --project p --billing-account 012345-6789AB-CDEF01 --region europe-west1
pass|zcd init --isolated blog
pass|zcd init --tripwire 25 --fast-alerts
pass|zcd init --tripwire off
pass|zcd revive --project p --billing-account 012345-6789AB-CDEF01
pass|zcd route --preview
pass|zcd route --remove --project p --site s --manifest zcd.toml
pass|zcd domain blog.example.com --project p --site s
pass|zcd domain --preview
pass|zcd domain --preview --apply-dns
pass|zcd ci --dir ~/blog --github-repo o/r
pass|zcd ci --github-owner-id 1 --github-repository-id 2
pass|zcd deploy --preview
pass|zcd deploy --dir ~/blog --trigger push
pass|zcd down blog --repo ~/blog
pass|zcd neon link quiet-river-12345678
pass|zcd neon link quiet-river-12345678 --branch br-main-1 --project p --dir ~/todo
pass|zcd firestore init
pass|zcd firestore init --accept-location europe-west1
pass|zcd firestore init --accept-location=eur3 --keep-rules --project p --dir ~/todo
pass|zcd firestore init --replace-rules
pass|zcd postgres init
pass|zcd postgres init --accept-free-tier-vm
pass|zcd postgres init --accept-free-tier-vm --disk-size 15 --project p --dir ~/todo
pass|zcd secret rm todo API_KEY
pass|zcd secret rm todo API_KEY --project p --dir ~/todo
pass|zcd secret rm todo API_KEY --mode bundle
# Local and reversible: deletes zcd's own copy of the key.
pass|zcd neon logout
# Read-only: names and versions, never values.
pass|zcd secret ls todo
pass|zcd secret ls todo --project p
pass|zcd secret snippet python
pass|zcd secret snippet rust > src/zcd_secrets.rs
pass|NEON_API_KEY= zcd ls
pass|MY_NEON_API_KEY=x zcd ls
EOF

# The command of hooks.json runs the hook from a plugin root with a space in its path.
spaced="$work/plugin root"
mkdir -p "$spaced/hooks"
cp "$hook" "$spaced/hooks/zcd-guard.sh"
chmod +x "$spaced/hooks/zcd-guard.sh"
hook_cmd="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["hooks"]["PreToolUse"][0]["hooks"][0]["command"])' "$root/hooks/hooks.json")"
hook_out="$(bash_call 'zcd down blog --confirm=blog' | CLAUDE_PLUGIN_ROOT="$spaced" sh -c "$hook_cmd")"
expect "hooks.json works from a path with a space" contains "$hook_out" '"permissionDecision":"ask"'

# Words of the description are not the command.
run_hook "$(bash_call 'zcd down blog' 'plan it, then apply --confirm')"
expect "the description is not matched" test -z "$hook_out"
# Pretty-printed hook JSON is read as well.
run_hook "{
  \"tool_name\": \"Bash\",
  \"tool_input\": {
    \"command\": \"zcd down blog --confirm=blog\"
  }
}"
expect "multi-line hook JSON" contains "$reason" "deletes app blog at once"
# No command field: a zcd mention is asked.
run_hook '{"tool_name":"Bash","tool_input":{"cmd":"zcd down blog"}}'
expect "an unreadable command is asked" contains "$reason" "could not read the command"

# Reasons. A stub plugin binary answers `zcd plan show <id>` per STUB_SHOW.
plugin="$work/plugin"
mkdir -p "$plugin/bin"
cat >"$plugin/bin/zcd" <<'EOF'
#!/bin/sh
[ "$1 $2" = "plan show" ] || exit 2
# The hook must never let the shim download while it waits for a summary.
[ "${ZCD_SHIM_CACHE_ONLY:-}" = 1 ] || exit 3
case "${STUB_SHOW:-ok}" in
    ok)
        printf 'DOWN (irreversible) in zcd-e2e-0a1b2c: removes app "blog", 1 changes\n'
        printf 'warning: C:\\temp\tand a tab\n'
        printf 'plan %s\n' "$3"
        printf '   1. delete Cloud Run service blog (europe-west1)\n' ;;
    hang)
        exec sleep 30 ;;
    child-hang)
        # Like a shim whose download hangs: a child process keeps the output open.
        sleep 30
        echo late ;;
    long)
        i=1
        while [ "$i" -le 200 ]; do
            printf '%4d. remove something rather long from the project, step %d of 200\n' "$i" "$i"
            i=$((i + 1))
        done ;;
    *)
        echo "zcd: plan $3 not found" >&2
        exit 1 ;;
esac
EOF
chmod +x "$plugin/bin/zcd"
id="f5bc94f6$(printf '0%.0s' $(seq 52))a6c4"
generic="zero-cent-deploy: this zcd command is destructive or irreversible. Read the plan above and approve only if it is what you want."

run_hook "$(bash_call "zcd apply $id")" CLAUDE_PLUGIN_ROOT="$plugin"
want="zero-cent-deploy: \`zcd apply\` runs this plan:${nl}DOWN (irreversible) in zcd-e2e-0a1b2c: removes app \"blog\", 1 changes${nl}warning: C:\\temp and a tab${nl}plan $id${nl}   1. delete Cloud Run service blog (europe-west1)${nl}Approve only if this is what you want."
expect "apply: the reason is the plan summary (valid JSON)" test "$reason" = "$want"
expect "apply: newlines and backslashes are escaped" contains "$hook_out" '1 changes\nwarning: C:\\temp and a tab\nplan'
expect "apply: quotes are escaped" contains "$hook_out" 'removes app \"blog\"'

run_hook "$(bash_call "zcd apply ${id}00")" CLAUDE_PLUGIN_ROOT="$plugin"
expect "apply: a longer hex string is no plan id" test "$reason" = "$generic"
run_hook "$(bash_call "zcd apply $id")" CLAUDE_PLUGIN_ROOT="$plugin" STUB_SHOW=fail
expect "apply: a failing summary keeps the generic reason" test "$reason" = "$generic"
run_hook "$(bash_call "zcd apply $id")"
expect "apply: no plugin root keeps the generic reason" test "$reason" = "$generic"
run_hook "$(bash_call "zcd apply $id")" CLAUDE_PLUGIN_ROOT="$work/no-such-plugin"
expect "apply: no plugin binary keeps the generic reason" test "$reason" = "$generic"

started="$(date +%s)"
run_hook "$(bash_call "zcd apply $id")" CLAUDE_PLUGIN_ROOT="$plugin" STUB_SHOW=hang ZCD_GUARD_SHOW_TIMEOUT=1
elapsed=$(($(date +%s) - started))
expect "apply: a hanging summary keeps the generic reason" test "$reason" = "$generic"
expect "apply: a hanging summary is cut off by the timeout" test "$elapsed" -lt 10

# macOS has no timeout(1): the hook's own watcher stops the summary instead. PATH here holds only
# the tools the hook uses, without timeout.
notimeout="$work/no-timeout"
mkdir -p "$notimeout"
for tool in sh cat awk tr grep sed head sleep mktemp rm; do
    ln -s "$(command -v "$tool")" "$notimeout/$tool"
done
run_hook "$(bash_call "zcd apply $id")" PATH="$notimeout" CLAUDE_PLUGIN_ROOT="$plugin"
expect "apply without timeout(1): the summary is still read" test "$reason" = "$want"
started=$(date +%s)
run_hook "$(bash_call "zcd apply $id")" PATH="$notimeout" CLAUDE_PLUGIN_ROOT="$plugin" STUB_SHOW=hang ZCD_GUARD_SHOW_TIMEOUT=1
elapsed=$(($(date +%s) - started))
expect "apply without timeout(1): a hanging summary keeps the generic reason" test "$reason" = "$generic"
expect "apply without timeout(1): a hanging summary is cut off" test "$elapsed" -lt 10
for hook_path in "$PATH" "$notimeout"; do
    started=$(date +%s)
    run_hook "$(bash_call "zcd apply $id")" PATH="$hook_path" CLAUDE_PLUGIN_ROOT="$plugin" STUB_SHOW=child-hang ZCD_GUARD_SHOW_TIMEOUT=1
    elapsed=$(($(date +%s) - started))
    expect "apply: a hanging child of the summary keeps the generic reason ($hook_path)" test "$reason" = "$generic"
    expect "apply: a hanging child of the summary does not hold the hook ($hook_path)" test "$elapsed" -lt 10
done

run_hook "$(bash_call "ZCD_DIST_BINARY=/tmp/x zcd apply $id")" CLAUDE_PLUGIN_ROOT="$plugin"
expect "apply with ZCD_DIST_BINARY still shows the plan" contains "$reason" "DOWN (irreversible)"
expect "apply with ZCD_DIST_BINARY says what the file becomes" contains "$reason" "sets ZCD_DIST_BINARY"
run_hook "$(bash_call "zcd apply $id")" CLAUDE_PLUGIN_ROOT="$plugin"
expect "apply without ZCD_DIST_BINARY has no such note" not_contains "$reason" "ZCD_DIST_BINARY"

for bad in 0 -5 99 abc; do
    run_hook "$(bash_call "zcd apply $id")" CLAUDE_PLUGIN_ROOT="$plugin" ZCD_GUARD_SHOW_TIMEOUT="$bad"
    expect "apply: timeout '$bad' falls back to the default and still summarizes" test "$reason" = "$want"
done

run_hook "$(bash_call "zcd apply $id")" CLAUDE_PLUGIN_ROOT="$plugin" STUB_SHOW=long
expect "apply: a long summary is shortened" contains "$reason" "… (shortened)"
expect "apply: a long summary stays short" test "${#reason}" -lt 1800
expect "apply: a long summary keeps its first step" contains "$reason" "   1. remove something"

run_hook "$(bash_call "zcd apply $id && zcd killswitch test --level 100")" CLAUDE_PLUGIN_ROOT="$plugin"
expect "combined: the plan" contains "$reason" "DOWN (irreversible)"
expect "combined: the kill-switch test" contains "$reason" "level 100"
expect "combined: one closing sentence" contains "$reason" "unlinks billing.${nl}Approve only if this is what you want."

run_hook "$(bash_call "zcd down blog --confirm=blog")"
expect "down --confirm names the app" contains "$reason" "\`zcd down blog --confirm\` deletes app blog at once"
expect "down --confirm cannot be undone" contains "$reason" "cannot be restored"
run_hook "$(bash_call "zcd down --confirm my-blog my-blog")"
expect "down --confirm before the name" contains "$reason" "deletes app my-blog at once"
run_hook "$(bash_call "zcd killswitch test --level 50 --project p")"
expect "killswitch test 50" contains "$reason" "closes every service of the project until \`zcd revive\`"
run_hook "$(bash_call "zcd deploy --preview --rotate-password")"
expect "rotate-password" contains "$reason" "the old one stops working"
expect "rotate-password alone does not warn about printing" not_contains "$reason" "transcript"

run_hook "$(bash_call "cat ~/.config/zcd/preview-p-blog.password")"
expect "a password file read names the transcript" contains "$reason" "lands in this chat's transcript"
expect "a password file read points at the user's own terminal" contains "$reason" "your own terminal"

run_hook "$(bash_call "zcd deploy --preview --rotate-password --print-password")"
expect "print-password" contains "$reason" "prints the new preview password"
expect "print-password names the transcript" contains "$reason" "transcript"
expect "print-password and rotate-password are both named" contains "$reason" "the old one stops working"
run_hook "$(bash_call "zcd doctor --repair-state --project p")"
expect "repair-state" contains "$reason" "accepts the kill-switch state"
run_hook "$(bash_call "zcd ci --set-github-token")"
expect "set-github-token stores a token" contains "$reason" "stores a GitHub token for scheduled rebuilds"
expect "set-github-token: never through the chat" contains "$reason" "must never pass through this chat"
run_hook "$(bash_call "zcd down blog --confirm=blog")"
expect "down --confirm names scheduled rebuilds" contains "$reason" "Cloud Scheduler jobs, GitHub token secret"
run_hook "$(bash_call "zcd deploy --adopt")"
expect "adopt" contains "$reason" "takes over an existing Cloud Run service"
run_hook "$(bash_call "zcd neon login")"
expect "neon login stores a key" contains "$reason" "stores it in your config directory"
expect "neon login: never through the chat" contains "$reason" "must never pass through this chat"
run_hook "$(bash_call "zcd secret set todo API_KEY")"
expect "secret set stores a value" contains "$reason" "stores the value of an app secret in Secret Manager"
expect "secret set: never through the chat" contains "$reason" "must never pass through this chat"
run_hook "$(bash_call "zcd down blog --confirm=blog")"
expect "down --confirm names app secrets" contains "$reason" "database and app secrets"
run_hook "$(bash_call "NEON_API_KEY=napi_abc zcd ls")"
expect "a literal Neon key is named" contains "$reason" "holds a Neon API key"
expect "a literal Neon key: revoke it" contains "$reason" "Revoke that key in the Neon console"
run_hook "$(bash_call "NEON_API_KEY=\\\"\$KEY\\\" zcd ls")"
expect "a key in a variable is asked as a run-time command" contains "$reason" "builds its zcd command"
expect "a key in a variable is not called literal" not_contains "$reason" "holds a Neon API key"
run_hook "$(bash_call "zcd down blog --confirm=blog")"
expect "down --confirm keeps the Neon database" contains "$reason" "never the Neon database itself"
expect "down --confirm keeps the Firestore data" contains "$reason" "the Firestore data stays unless --delete-data"
run_hook "$(bash_call "zcd revive --project p --restore-earlier-episodes")"
expect "restore-earlier-episodes names what it reopens" contains "$reason" "reopen services and start VMs"
run_hook "$(bash_call "zcd down blog --delete-data=blog")"
expect "delete-data names the data loss" contains "$reason" "Firestore database (default) with ALL its data"
expect "delete-data cannot be undone" contains "$reason" "this cannot be undone"
expect "delete-data names the Postgres disk" contains "$reason" "the Postgres data disk with ALL its data"
run_hook "$(bash_call "zcd down blog --confirm=blog --delete-data=blog")"
expect "confirm with delete-data: both reasons" contains "$reason" "deletes app blog at once"
expect "confirm with delete-data: the data" contains "$reason" "with ALL its data"
expect "every reason ends with the approval sentence" contains "$reason" "Approve only if this is what you want."

# --- e2e/run.sh guard ------------------------------------------------------------------------

cat >"$stubs/gcloud" <<'EOF'
#!/bin/sh
# gcloud stub: answers `projects describe` with the zcd-purpose label from STUB_PURPOSE.
printf 'gcloud %s\n' "$*" >>"$STUB_LOG"
case "$1 $2" in
    "projects describe") echo "${STUB_PURPOSE:-}" ;;
    *) exit 1 ;;
esac
EOF
chmod +x "$stubs/gcloud"
e2e() { # <var=value...> <command...>: sets $out and $status
    : >"$log"
    out="$(env PATH="$stubs:$PATH" STUB_LOG="$log" "$@" </dev/null 2>&1)"
    status=$?
}

e2e STUB_PURPOSE="" bash "$root/e2e/run.sh" static --project zcd-home-4f2a1c --zcd "$work/local-zcd" --yes
expect "e2e refuses a project without zcd-purpose=test" test "$status" -eq 2
expect "e2e names the missing label" contains "$out" "has no label zcd-purpose=test"
expect "e2e asked only for the label" test "$(grep -vc '^gcloud projects describe zcd-home-4f2a1c --project zcd-home-4f2a1c' "$log")" -eq 0

e2e STUB_PURPOSE=prod bash "$root/e2e/run.sh" static --project blog-prod --zcd "$work/local-zcd" --yes
expect "e2e refuses any other zcd-purpose" test "$status" -eq 2

e2e STUB_PURPOSE=test bash "$root/e2e/run.sh" static --project zcd-e2e-0a1b2c --zcd "$work/local-zcd"
expect "e2e in a test project still needs a terminal or --yes" contains "$out" "not a terminal"
expect "e2e made no change before the confirmation" test "$(grep -c -v 'projects describe' "$log")" -eq 0

e2e bash "$root/e2e/run.sh" static --zcd "$work/local-zcd"
expect "e2e needs --project" contains "$out" "--project <test-project> is required"

printf 'plugin shell tests: %d passed, %d failed\n' "$passed" "$failed"
[ "$failed" -eq 0 ]
