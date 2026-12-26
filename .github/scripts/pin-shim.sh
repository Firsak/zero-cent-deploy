#!/bin/sh
# Pins the plugin shim to a release: rewrites ZCD_VERSION and every ZCD_SHA256_<target>
# line of bin/zcd from the release's sha256.sum, and sets the version of the plugin manifest.
#
#   .github/scripts/pin-shim.sh <version> <sha256.sum> [<shim> <plugin.json>]
#
# The last two default to bin/zcd and .claude-plugin/plugin.json. They change together: Claude Code
# updates a plugin only when its version changes, so whoever got a new version with the old pin
# would keep the old zcd until the next release.
#
# sha256.sum lines look like `<64 hex>  zcd-cli-<target>.tar.xz` (`*` before the name is
# accepted too). Every target pinned in the shim must be in the file, otherwise nothing changes:
# a stale hash would make the shim refuse the new archive. Other lines are ignored.
set -eu

die() {
    echo "pin-shim: $*" >&2
    exit 1
}

if [ "$#" -ne 2 ] && [ "$#" -ne 4 ]; then
    die "usage: pin-shim.sh <version> <sha256.sum> [<shim> <plugin.json>]"
fi
version="$1"
sums="$2"
shim="${3:-bin/zcd}"
plugin="${4:-.claude-plugin/plugin.json}"

printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' ||
    die "version '$version' is not <major>.<minor>.<patch>[-pre] (no leading v)"
[ -f "$sums" ] || die "no such file: $sums"
[ -f "$shim" ] || die "no such file: $shim"
grep -q '^ZCD_VERSION="' "$shim" || die "$shim has no ZCD_VERSION line"
[ -f "$plugin" ] || die "no such file: $plugin"
[ "$(grep -c '^ *"version": "[^"]*",*$' "$plugin")" -eq 1 ] || die "$plugin has no single \"version\" line"

out="$shim.pin.$$"
plugin_out="$plugin.pin.$$"
trap 'rm -f "$out" "$plugin_out"' EXIT

# awk reads the sums first (target -> hash), then rewrites the shim. No regex intervals: older
# mawk does not support them.
if ! awk -v version="$version" '
    FNR == NR {
        sub(/\r$/, "")
        if (NF != 2) next
        hash = $1
        name = $2
        sub(/^\*/, "", name)
        if (length(hash) != 64 || hash ~ /[^0-9a-f]/) next
        if (name !~ /^zcd-cli-[A-Za-z0-9_.-]+\.tar\.xz$/) next
        sub(/^zcd-cli-/, "", name)
        sub(/\.tar\.xz$/, "", name)
        gsub(/-/, "_", name)
        sums[name] = hash
        next
    }
    /^ZCD_VERSION="/ { print "ZCD_VERSION=\"" version "\""; next }
    /^ZCD_SHA256_[A-Za-z0-9_]+="/ {
        key = $0
        sub(/^ZCD_SHA256_/, "", key)
        sub(/=.*/, "", key)
        if (!(key in sums)) {
            print "pin-shim: no zcd-cli-<" key "> archive in the sums file" > "/dev/stderr"
            missing = 1
            next
        }
        print "ZCD_SHA256_" key "=\"" sums[key] "\""
        pinned++
        next
    }
    { print }
    END {
        if (missing) exit 1
        if (pinned == 0) { print "pin-shim: the shim pins no target" > "/dev/stderr"; exit 1 }
    }
' "$sums" "$shim" >"$out"; then
    die "nothing changed"
fi

sed 's/^\( *"version": \)"[^"]*"/\1"'"$version"'"/' "$plugin" >"$plugin_out" || die "nothing changed"

# Keep the shim executable: copy the new content over it instead of replacing the file.
cat "$out" >"$shim"
cat "$plugin_out" >"$plugin"
echo "pin-shim: $shim and $plugin set to $version"
