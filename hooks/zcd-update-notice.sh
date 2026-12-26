#!/bin/sh
# zcd update notice: SessionStart hook. Claude Code does not update plugins of third-party
# marketplaces unless the user turns auto-update on, so once a day this compares the plugin's
# version with the published one and, when that is newer, says how to update. It changes nothing.
#
# The published version is plugin.json on main. A release raises it together with the pin of the
# shim bin/zcd, in one commit, so an announced version always brings its zcd.
#
# One plain GET of that public file, once per UTC day (sessions that start at the same moment may
# each send one). GitHub sees what any download shows it, the IP address and curl's User-Agent;
# nothing about you or your projects is sent. ZCD_NO_UPDATE_CHECK=1 turns it off, and so does
# Claude Code's own CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC. Every failure is silent: a session
# never waits longer than the time limit below and never sees an error from here.
set -u

[ -z "${ZCD_NO_UPDATE_CHECK:-}" ] || exit 0
[ -z "${CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC:-}" ] || exit 0

url="https://raw.githubusercontent.com/Firsak/zero-cent-deploy/main/.claude-plugin/plugin.json"

# The "version" of the plugin.json on stdin, only when it is a plain version: the text goes into
# the session, so nothing else from the network may get through.
version_of() {
    sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 |
        grep -E '^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-[0-9A-Za-z.]{1,32})?$'
}

installed="$(version_of 2>/dev/null <"${CLAUDE_PLUGIN_ROOT:-}/.claude-plugin/plugin.json")" || exit 0

# The day of the last check is saved before the request, so a day offline costs one wait. Without
# a place to save it there is no check, or it would run in every session.
[ -n "${XDG_STATE_HOME:-}${HOME:-}" ] || exit 0
state="${XDG_STATE_HOME:-${HOME:-}/.local/state}/zcd"
case "$state" in /*) ;; *) exit 0 ;; esac
today="$(date -u +%Y-%m-%d)"
[ "$(cat "$state/update-check" 2>/dev/null)" != "$today" ] || exit 0
{ mkdir -p "$state" && printf '%s\n' "$today" >"$state/update-check"; } 2>/dev/null || exit 0

# -q first: the user's ~/.curlrc could add credentials to the request, retry past the time limit or
# write the answer to a file in the project.
latest="$(curl -q -fsS --proto '=https' --connect-timeout 2 --max-time 4 "$url" 2>/dev/null | version_of)" || exit 0

# Newer: a higher major.minor.patch, or the release of an installed pre-release. A published
# pre-release is never announced.
printf '%s %s\n' "$installed" "$latest" | awk '
    {
        if ($2 ~ /-/) exit 1
        pre = ($1 ~ /-/)
        sub(/-.*/, "", $1)
        split($1, a, ".")
        split($2, b, ".")
        for (i = 1; i <= 3; i++) if (a[i] + 0 != b[i] + 0) exit !(b[i] + 0 > a[i] + 0)
        exit !pre
    }' || exit 0

update="claude plugin update zero-cent-deploy@zero-cent-deploy"
printf '{"systemMessage":"%s","hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"%s"}}\n' \
    "Zero Cent Deploy $latest is out (you have $installed). Update: run $update in a terminal, then restart Claude Code. To get updates by themselves: /plugin, Marketplaces, zero-cent-deploy, enable auto-update." \
    "The zero-cent-deploy plugin $installed is installed and $latest is out. If the user works with zcd in this session, tell them once that they can update with: $update (then restart Claude Code). Do not update it without their yes."
