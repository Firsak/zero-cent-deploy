#!/bin/sh
# Tests of the loader templates of bundle-mode app secrets (templates/secrets/), each run by its
# own interpreter or compiler when it is installed here; a missing one is skipped and named.
# Ruby and PHP fall back to their official images in Docker (pinned by digest, no network inside,
# the templates mounted read-only) when the interpreter is missing and Docker runs.
# The Rust template is compiled and tested by `cargo test` (zcd-cli, tests/secret_templates.rs).
#
#   sh tests/secrets/run.sh
#
# Each loader gets ZCD_SECRETS with escapes and a variable that is already set, and must load the
# values, replacing that variable (a Dockerfile `ENV` must not hide a secret); invalid JSON or a
# value that is not a string must fail without printing the value.
# Nothing here touches the network, except Docker pulling those two images the first time.
set -u

root="$(cd "$(dirname "$0")/../.." && pwd)"
templates="$root/templates/secrets"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
passed=0
failed=0
skipped=""

ok() { passed=$((passed + 1)); }
fail() {
    failed=$((failed + 1))
    printf 'FAIL: %s\n' "$*"
}
skip() { skipped="$skipped $1"; }

# The value of MARKER is a marker: it must never appear when the JSON is invalid.
good='{"MARKER": "plain-LEAKMARK", "NEXT": "a\"b\u0041", "KEEP": "new"}'
bad='{"MARKER": plain-LEAKMARK}'
list='["plain-LEAKMARK"]'
number='{"MARKER": "plain-LEAKMARK", "COUNT": 1}'
# Keys that are not names zcd allows: skipped, only their names reported.
reserved='{"ZCD_X": "hidden-LEAKMARK", "bad-name": "hidden-LEAKMARK", "PORT": "hidden-LEAKMARK"}'
# What an env-setting loader prints after loading `good` with KEEP=old: MARKER|NEXT|KEEP|whether
# ZCD_SECRETS is still set.
env_expected='plain-LEAKMARK|a"bA|new|no'
# What a map-returning loader prints: the three values from the map.
map_expected='plain-LEAKMARK|a"bA|new'

# check <language> <expected> <command...>: run the loader three times.
check() {
    lang="$1"
    expected="$2"
    shift 2
    out="$(ZCD_SECRETS="$good" KEEP=old "$@" 2>&1)"
    if [ "$out" = "$expected" ]; then ok; else fail "$lang: loads the values (got: $out)"; fi
    for input in "$bad" "$list" "$number"; do
        out="$(ZCD_SECRETS="$input" KEEP=old "$@" 2>&1)"
        status=$?
        if [ "$status" -ne 0 ]; then ok; else fail "$lang: invalid input $input is refused"; fi
        case "$out" in
            *LEAKMARK*) fail "$lang: an error printed the value: $out" ;;
            *ZCD_SECRETS*) ok ;;
            *) fail "$lang: the error names ZCD_SECRETS (got: $out)" ;;
        esac
    done
    out="$(ZCD_SECRETS="$reserved" KEEP=old "$@" 2>&1)"
    status=$?
    if [ "$status" -eq 0 ]; then ok; else fail "$lang: keys zcd does not allow are skipped, not fatal (got: $out)"; fi
    case "$out" in
        *LEAKMARK*) fail "$lang: a skipped key printed its value: $out" ;;
        *ZCD_X*bad-name*PORT* | *ZCD_X*PORT*bad-name* | *bad-name*ZCD_X*PORT* | *bad-name*PORT*ZCD_X* | *PORT*ZCD_X*bad-name* | *PORT*bad-name*ZCD_X*) ok ;;
        *) fail "$lang: each skipped key is named (got: $out)" ;;
    esac
    out="$(env -u ZCD_SECRETS KEEP=old "$@" 2>&1)"
    case "$out" in
        *LEAKMARK*) fail "$lang: without ZCD_SECRETS nothing is loaded (got: $out)" ;;
        *) ok ;;
    esac
}

# Python
if command -v python3 >/dev/null 2>&1; then
    check python "$env_expected" python3 -B -c '
import os, sys
sys.path.insert(0, sys.argv[1])
from zcd_secrets import load_zcd_secrets
load_zcd_secrets()
print("|".join([os.environ.get("MARKER", ""), os.environ.get("NEXT", ""), os.environ.get("KEEP", ""), "yes" if "ZCD_SECRETS" in os.environ else "no"]))
' "$templates"
else
    skip python
fi

# Node.js and TypeScript (compiled with tsc, run by node)
node_driver='
const { loadZcdSecrets } = require(process.argv[1]);
loadZcdSecrets();
const e = process.env;
console.log([e.MARKER || "", e.NEXT || "", e.KEEP || "", e.ZCD_SECRETS === undefined ? "no" : "yes"].join("|"));
'
if command -v node >/dev/null 2>&1; then
    check node "$env_expected" node -e "$node_driver" "$templates/zcd-secrets.js"
    if command -v tsc >/dev/null 2>&1; then
        mkdir -p "$work/ts"
        cp "$templates/zcd-secrets.ts" "$work/ts/"
        # The types of `process` without @types/node.
        printf '%s\n' 'declare const process: { env: Record<string, string | undefined> };' >"$work/ts/node.d.ts"
        if tsc --strict --target es2019 --module commonjs --outDir "$work/ts/out" "$work/ts/zcd-secrets.ts" "$work/ts/node.d.ts" >"$work/ts/tsc.log" 2>&1; then
            ok
            check typescript "$env_expected" node -e "$node_driver" "$work/ts/out/zcd-secrets.js"
        else
            fail "typescript: tsc --strict: $(cat "$work/ts/tsc.log")"
        fi
    else
        skip typescript
    fi
else
    skip node
    skip typescript
fi

# Go
if command -v go >/dev/null 2>&1; then
    mkdir -p "$work/go"
    cp "$templates/zcd_secrets.go" "$work/go/"
    cat >"$work/go/main.go" <<'EOF'
package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	if err := loadZcdSecrets(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_, still := os.LookupEnv("ZCD_SECRETS")
	set := "no"
	if still {
		set = "yes"
	}
	fmt.Println(strings.Join([]string{os.Getenv("MARKER"), os.Getenv("NEXT"), os.Getenv("KEEP"), set}, "|"))
}
EOF
    printf 'module zcdsecrets\n\ngo 1.21\n' >"$work/go/go.mod"
    if (cd "$work/go" && GOFLAGS=-mod=mod GOTOOLCHAIN=local go vet . && go build -o loader .) >"$work/go/build.log" 2>&1; then
        ok
        check go "$env_expected" "$work/go/loader"
    else
        fail "go: vet and build: $(cat "$work/go/build.log")"
    fi
else
    skip go
fi

# The official images used when ruby or php is not installed here.
RUBY_IMAGE=ruby:3.3-alpine@sha256:218e5df19efda62fdee39a6f9b016d277a5f0c6e3e89345047ac83c88b97b203
PHP_IMAGE=php:8.3-cli-alpine@sha256:6af812ec8035623727a7a9bfa41c6e8838e93dcad82e9119f33d9da130c5a472
docker_ok=
case "$templates" in
    *[[:space:]]*) ;; # the docker command below is split into words
    *) if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then docker_ok=1; fi ;;
esac
# interpreter <name> <image>: the command that runs <name>, installed or in Docker; empty if none.
interpreter() {
    if command -v "$1" >/dev/null 2>&1; then
        echo "$1"
    elif [ -n "$docker_ok" ]; then
        echo "docker run --rm -i --network none -e ZCD_SECRETS -e KEEP -v $templates:$templates:ro $2 $1"
    fi
}

# Ruby
ruby_cmd="$(interpreter ruby "$RUBY_IMAGE")"
if [ -n "$ruby_cmd" ]; then
    # shellcheck disable=SC2086 # the command is split into words on purpose
    check ruby "$env_expected" $ruby_cmd -e '
require File.join(ARGV[0], "zcd_secrets")
ZcdSecrets.load
puts [ENV["MARKER"].to_s, ENV["NEXT"].to_s, ENV["KEEP"].to_s, ENV.key?("ZCD_SECRETS") ? "yes" : "no"].join("|")
' "$templates"
else
    skip ruby
fi

# PHP
php_cmd="$(interpreter php "$PHP_IMAGE")"
if [ -n "$php_cmd" ]; then
    # shellcheck disable=SC2016,SC2086 # $argv is PHP's, not the shell's; the command splits on purpose
    check php "$env_expected" $php_cmd -r '
require $argv[1] . "/zcd_secrets.php";
zcd_load_secrets();
echo implode("|", [getenv("MARKER") ?: "", getenv("NEXT") ?: "", getenv("KEEP") ?: "", getenv("ZCD_SECRETS") === false ? "no" : "yes"]), "\n";
' "$templates"
else
    skip php
fi

# Java
if command -v javac >/dev/null 2>&1 && command -v java >/dev/null 2>&1; then
    mkdir -p "$work/java"
    cp "$templates/ZcdSecrets.java" "$work/java/"
    cat >"$work/java/Driver.java" <<'EOF'
import java.util.Map;

public class Driver {
    public static void main(String[] args) {
        Map<String, String> values = ZcdSecrets.load();
        System.out.println(String.join("|", values.getOrDefault("MARKER", ""),
                values.getOrDefault("NEXT", ""), values.getOrDefault("KEEP", "")));
        // A JSON surrogate pair escape decodes to one code point (`\\u` in Java source: a
        // single backslash would be a Java escape).
        String pair = ZcdSecrets.parse("{\"P\": \"\\ud83d\\ude00\"}").get("P");
        if (pair.codePointCount(0, pair.length()) != 1 || pair.codePointAt(0) != 0x1F600) {
            System.exit(3);
        }
    }
}
EOF
    if javac -Xlint:all -Werror -d "$work/java/out" "$work/java/ZcdSecrets.java" "$work/java/Driver.java" >"$work/java/build.log" 2>&1; then
        ok
        check java "$map_expected" java -cp "$work/java/out" Driver
    else
        fail "java: javac: $(cat "$work/java/build.log")"
    fi
else
    skip java
fi

printf 'secret loader templates: %s passed, %s failed\n' "$passed" "$failed"
if [ -n "$skipped" ]; then
    printf 'SKIPPED (not installed here):%s\n' "$skipped"
fi
[ "$failed" -eq 0 ]
