#!/bin/sh
# zcd consent gate: PreToolUse hook on Bash. When the command line runs a zcd command that
# changes something in that same process, answer "ask" so a human must approve it in Claude
# Code, with a reason that says what it changes. Commands that only print a plan are not asked:
# the plan runs only through `zcd apply <plan-id>`, which is asked, with the plan's summary from
# the plugin's own `zcd plan show` as the reason.
# The command is matched as text on purpose: `zcd` is caught in any position, after an absolute
# path, inside `sh -c "..."`, behind && / ; / | or a redirection, spelled with quotes, backslashes
# or escapes (`\zcd`, `z''cd`, `$'\x7acd'`), or as a glob or brace word that can expand to it
# (`zc?`, `z[c]d`). Over-asking is acceptable; under-asking is not: a command line that builds
# its zcd arguments at run time is asked as well.
set -u

nl='
'
cr="$(printf '\r')"
generic='this zcd command is destructive or irreversible. Read the plan above and approve only if it is what you want.'

input="$(cat)"

# 1. The tool_input.command string of the hook JSON, with the JSON escapes undone (\n, \t, \r as
#    spaces, a backslash before a newline dropped with it as the shell does; \uXXXX of a printable
#    ASCII character becomes that character, any other is kept and counts as ambiguous). Matching
#    only the command keeps words of the description out.
unreadable=0
cmd="$(printf '%s' "$input" | awk '
    function hexval(h,    i, v) {
        v = 0
        for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789abcdef", tolower(substr(h, i, 1))) - 1
        return v
    }
    { text = text sep $0; sep = "\n" }
    END {
        start = index(text, "\"tool_input\"")
        if (start == 0) exit 1
        rest = substr(text, start)
        if (!match(rest, /"command"[ \t\r\n]*:[ \t\r\n]*"/)) exit 1
        rest = substr(rest, RSTART + RLENGTH)
        match(rest, /^([^"\\]|\\.)*/)
        if (substr(rest, RLENGTH + 1, 1) != "\"") exit 1
        s = substr(rest, 1, RLENGTH)
        out = ""
        while (match(s, /\\./)) {
            out = out substr(s, 1, RSTART - 1)
            c = substr(s, RSTART + 1, 1)
            s = substr(s, RSTART + 2)
            if (c == "n" && substr(out, length(out)) == "\\") {
                out = substr(out, 1, length(out) - 1)
                continue
            }
            if (c == "n" || c == "r" || c == "t" || c == "b" || c == "f") c = " "
            else if (c == "u") {
                code = -1
                if (s ~ /^[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]/) code = hexval(substr(s, 1, 4))
                if (code >= 32 && code < 127) {
                    c = sprintf("%c", code)
                    s = substr(s, 5)
                } else c = "\\u"
            }
            out = out c
        }
        printf "%s", out s
    }')" || {
    cmd="$input"
    unreadable=1
}

# The same command with the escapes \xHH, \NNN (octal), \uHHHH and \UHHHHHHHH of printable ASCII
# characters decoded (what $'...', printf and echo -e turn them into, so $'\x7acd' runs zcd), and
# then every \, ' and " removed: the shell drops them before it runs a word, so \zcd, z''cd,
# "z"cd and zc\d all run zcd. Every match below reads this copy.
norm="$(printf '%s' "$cmd" | awk '
    function digits(d, base,    i, v) {
        v = 0
        for (i = 1; i <= length(d); i++) v = v * base + index("0123456789abcdef", tolower(substr(d, i, 1))) - 1
        return v
    }
    { text = text sep $0; sep = "\n" }
    END {
        s = text
        out = ""
        while (match(s, /\\([xuU][0-9A-Fa-f]+|[0-7]+)/)) {
            out = out substr(s, 1, RSTART - 1)
            esc = substr(s, RSTART, RLENGTH)
            s = substr(s, RSTART + RLENGTH)
            kind = substr(esc, 2, 1)
            if (kind == "x") { width = 2; base = 16; from = 3 }
            else if (kind == "u") { width = 4; base = 16; from = 3 }
            else if (kind == "U") { width = 8; base = 16; from = 3 }
            else { width = 3; base = 8; from = 2 }
            if (kind == "0" && length(esc) > 2) width = 4
            d = substr(esc, from, width)
            code = digits(d, base)
            if (code >= 32 && code < 127) out = out sprintf("%c", code) substr(esc, from + length(d))
            else out = out esc
        }
        printf "%s", out s
    }' | tr -d "\\\\'\"")"

has() { # ERE, on the normalized command
    printf '%s\n' "$norm" | grep -Eq -e "$1"
}

# Prints the first word that the shell expands (glob characters * ? [ ], or braces) and that can
# expand to a program named zcd, in any case: zc?, z[c]d, ~/.local/bin/z*, {z,}cd, z{c..c}d. A
# word that ends in a name of only * and ? is left out (ls *, src/*). Exit 0 = such a word,
# 3 = none, anything else = awk failed (busybox awk exits 1 on its own errors).
# The word is followed letter by letter through "zcd" and is never made into a pattern for awk:
# a command line holds any text (`cells = []`, `[^]`, `foo{,.bak}`), awks disagree on which of it
# is a valid pattern, and an error would have to count as a match. The text of a heredoc is read
# like the rest, since `sh <<E` runs it.
globbed() {
    printf '%s\n' "$norm" | LC_ALL=C awk '
        # Can the range lo-hi hold the letter t? In any case, and a range that runs backwards
        # counts: some locales sort aAbB.
        function between(lo, hi, t) {
            return lo > hi || (lo <= t && t <= hi) || (lo <= toupper(t) && toupper(t) <= hi) ||
                (tolower(lo) <= t && t <= tolower(hi))
        }
        function join(set, more,    i) {
            for (i = 1; i <= length(more); i++) {
                if (!index(set, substr(more, i, 1))) set = set substr(more, i, 1)
            }
            return set
        }
        # One pass over the word. Every variable below is a set of digits: how many letters of
        # "zcd" may be matched (0-3) at that place. The quotes are gone from the word, so nobody
        # can tell which bracket or brace is plain text: any later ] may end a set, and any later
        # comma or } may belong to any { before it (`braced`: there is one).
        #   at    here
        #   open  where a { was: each alternative starts there
        #   ends  after an alternative: a } goes on from there
        #   sets  after the one letter that an open [ stands for
        #   hits  those of `sets` whose letter a member of the set can match: a ] goes on there
        function names_zcd(w,    n, i, j, ch, prev, prev2, p, t, lo, hi, at, to, open, ends, sets, hits, braced, vars) {
            # An ending that Windows runs: zc?.exe
            if (match(tolower(w), /\.(exe|cmd|bat|com|ps1)\.?$/)) w = substr(w, 1, RSTART - 1)
            if (w !~ /[?*[{]/ || w ~ /(^|[\/:=])[?*]*$/) return 0
            at = "0"
            n = length(w)
            for (i = 1; i <= n; i++) {
                ch = substr(w, i, 1)
                to = (ch == "]") ? hits : ""

                # A member of the open sets. A negated set counts as a match once it has a
                # member (dash reads ^ as a plain one), and so does a class that has letters.
                for (j = 1; j <= length(sets); j++) {
                    p = substr(sets, j, 1)
                    t = substr("zcd", p, 1)
                    if (tolower(ch) == t || (prev2 == "[" && (prev == "!" || prev == "^")) ||
                        (ch == "-" && between(prev, substr(w, i + 1, 1), t)) ||
                        (prev == "[" && index(":=.", ch) &&
                            substr(w, i, 8) !~ /^:(space|blank|digit|punct|cntrl):\]/)) hits = join(hits, p)
                }

                if (ch == "{") {
                    braced = 1
                    open = join(open, at)
                    to = at
                    # {a..e}, also with a step or backwards.
                    if (substr(w, i + 1, 5) ~ /^[^,{}]\.\.[^,{}][.}]/) {
                        lo = substr(w, i + 1, 1)
                        hi = substr(w, i + 4, 1)
                        if (lo > hi) { t = lo; lo = hi; hi = t }
                        for (j = 1; j <= length(at); j++) {
                            p = substr(at, j, 1) + 1
                            if (p <= 3 && between(lo, hi, substr("zcd", p, 1))) ends = join(ends, p)
                        }
                    }
                    # {$a..$b} and {a..e$x} can give any text (zsh), once a .. follows.
                    if (substr(w, i + 1) ~ /^[^,{}]*\$/) vars = 1
                } else if (ch == "}" && braced) {
                    to = join(at, ends)
                } else if (ch == "," && braced) {
                    ends = join(ends, at)
                    to = open
                } else if (index("/:=", ch)) {
                    # A name starts after it: ~/bin/zc?, X=zc?
                    to = "0"
                } else {
                    if (vars && ch == "." && prev == ".") ends = "0123"
                    for (j = 1; j <= length(at); j++) {
                        p = substr(at, j, 1) + 1
                        if (ch == "*") to = join(to, substr("0123", p))
                        else if (p <= 3 && ch == "[") sets = join(sets, p)
                        else if (p <= 3 && (ch == "?" || tolower(ch) == substr("zcd", p, 1))) to = join(to, p)
                    }
                }
                at = to
                prev2 = prev
                prev = ch
            }
            return index(at, "3")
        }
        { text = text " " $0 }
        END {
            n = split(text, words, /[ \t\n;&|()`<>]+/)
            for (i = 1; i <= n; i++) {
                if (names_zcd(words[i])) {
                    # Plain ASCII, so that the cut at 60 leaves valid UTF-8.
                    gsub(/[^ -~]/, "?", words[i])
                    print substr(words[i], 1, 60)
                    exit 0
                }
            }
            exit 3
        }' 2>/dev/null
}

# 2. Does the command mention a zcd executable at all? A word boundary before it is the start,
#    a space or one of / ; & | ( ` : = { , < >, and after it the end, a space or one of
#    ; & | ( ) ` } , < >, in any case. A command line that builds words at run time ($ with a
#    name, $( ${ $' $", `, eval, xargs, \u escapes) is asked whenever "zcd" appears anywhere in
#    it, in any case (ZCD=zc; ${ZCD}d ...), and so is a glob or brace word that can expand to
#    zcd: the plugin cannot tell what such a line runs.
#    The limit: this is text matching, not a shell. Unless "zcd" shows up elsewhere in the line,
#    these are not seen: a name with letters from a variable or a substitution (X=zc; ${X}d,
#    $(echo zc)d); a glob next to one (zc?$X); a quoted space or separator inside a set or braces
#    (z["c;"]d, {z,"a b"}cd); a zsh group (z(c|x)d); a word split by a changed IFS.
built=0
globs=0
glob_word=""
# shellcheck disable=SC2016 # $ and the backticks are literal characters of the pattern
if printf '%s\n' "$cmd" | grep -Eq -e '\$[A-Za-z0-9_{(@*"'"'"']|`|\\u|(^|[^A-Za-z0-9_-])(eval|xargs)([^A-Za-z0-9_-]|$)' &&
    printf '%s\n' "$norm" | grep -iq -e 'zcd'; then
    built=1
else
    # Fail closed: a word that can expand to zcd, or awk failed.
    glob_word="$(globbed)"
    [ "$?" -eq 3 ] || globs=1
fi
# A command line that may read a preview password file zcd saved is asked as well, zcd or not:
# its output would put the password into the transcript. Any reader counts (cat, less, head,
# grep -r, find -exec), so the line is asked when it names zcd's config directory
# (~/.config/zcd, $XDG_CONFIG_HOME/zcd, zcd/ before a glob) or anything ending in .password.
password_file=0
if has '\.config/zcd|XDG_CONFIG_HOME[}]?/zcd|zcd/[*?[{]|\.password'; then
    password_file=1
fi
if [ "$built" -eq 0 ] && [ "$globs" -eq 0 ] && [ "$password_file" -eq 0 ]; then
    # shellcheck disable=SC2016 # the backticks are literal characters of the pattern
    printf '%s\n' "$norm" | grep -iEq -e '(^|[[:space:]/;&|(`:={,<>])zcd([[:space:];&|()`},<>]|$)' || exit 0
fi

# 3. What runs a change right away. Everything else zcd does either only reads or only prints a
#    plan (down without --confirm, revive, init with --accept-hard-stop, route --rebuild,
#    domain (a new domain, --apply-dns|--cutover|--rollback), ci without --set-github-token, neon link,
#    firestore init with --accept-location or --replace-rules, postgres init with
#    --accept-free-tier-vm, a first deploy), and `zcd apply` is asked. `--delete-data` is asked
#    even when it only prints a plan: it deletes a database or a database disk with all its data.
#    So is `revive --restore-earlier-episodes`: it reopens what a person may want kept closed. `zcd neon logout` only deletes zcd's own local copy of a key and is not asked.
#    `zcd secret set` is asked (it changes a live secret, and its value must come from the person's
#    own terminal); `zcd secret rm` only prints a plan, `zcd secret ls` only reads and
#    `zcd secret snippet` only prints a template.
parts=""
add() {
    if [ -z "$parts" ]; then parts="$1"; else parts="$parts$nl$1"; fi
}
word() { # a whole word, not part of a name or a flag
    has "(^|[^A-Za-z0-9_-])$1([^A-Za-z0-9_-]|\$)"
}

if [ "$unreadable" -eq 1 ]; then
    add "the plugin could not read the command from the hook input, so it cannot tell what this zcd command changes."
fi
if [ "$built" -eq 1 ]; then
    add "this command line builds its zcd command at run time (substitution, variables, eval, xargs or escapes), so the plugin cannot tell what it changes."
fi
if [ "$globs" -eq 1 ] && [ -n "$glob_word" ]; then
    add "the word \`$glob_word\` can expand to \`zcd\` (a glob or braces), so the plugin cannot tell what this command line runs."
elif [ "$globs" -eq 1 ]; then
    add "the plugin could not check this command line for words that can expand to \`zcd\` (awk failed), so it cannot tell whether it runs zcd."
fi

# `zcd plan show <id>` of the plugin's binary, stopped after $show_timeout seconds. The shim runs
# only a zcd it already has (ZCD_SHIM_CACHE_ONLY): the hook never waits for a download. With
# timeout(1) where there is one (GNU coreutils, busybox); macOS has none, so there a watcher
# process stops it. The summary goes through a file, not a pipe: a process left behind by the
# stopped one could hold a pipe open and keep the hook waiting. The watcher writes nowhere.
plan_summary() { # id
    if command -v timeout >/dev/null 2>&1; then
        ZCD_SHIM_CACHE_ONLY=1 timeout "$show_timeout" "$zcd_bin" plan show "$1" </dev/null 2>/dev/null
        return
    fi
    show_out="$(mktemp 2>/dev/null)" || return 1
    [ -n "$show_out" ] && [ -f "$show_out" ] || return 1
    ZCD_SHIM_CACHE_ONLY=1 "$zcd_bin" plan show "$1" </dev/null >"$show_out" 2>/dev/null &
    show_pid=$!
    (
        sleep "$show_timeout"
        kill "$show_pid" 2>/dev/null
    ) </dev/null >/dev/null 2>&1 &
    watch_pid=$!
    wait "$show_pid"
    show_status=$?
    kill "$watch_pid" 2>/dev/null || :
    if [ "$show_status" -eq 0 ]; then
        cat "$show_out"
    fi
    rm -f "$show_out"
    return "$show_status"
}

apply_unsummarized=0
if word apply; then
    # Summaries of the plans it names, from the plugin's own binary: read-only, local, bounded.
    zcd_bin="${CLAUDE_PLUGIN_ROOT:-}/bin/zcd"
    # Seconds per summary: 1 to 20, anything else is 10, so the hook always ends well inside its
    # own limit in hooks.json and the question is still asked.
    show_timeout=10
    case "${ZCD_GUARD_SHOW_TIMEOUT:-}" in
        [1-9]|1[0-9]|20) show_timeout="$ZCD_GUARD_SHOW_TIMEOUT" ;;
    esac
    summaries=""
    count=0
    if [ -n "${CLAUDE_PLUGIN_ROOT:-}" ] && [ -x "$zcd_bin" ]; then
        ids="$(printf '%s\n' "$cmd" | tr -cs '0-9A-Za-z' '[\n*]' | grep -Ex '[0-9a-f]{64}' | awk '!seen[$0]++' | head -n 3)"
        for id in $ids; do
            # 2>/dev/null also drops the shell's own "Terminated" note about a stopped summary.
            summary="$(plan_summary "$id" 2>/dev/null)" || summary=""
            if [ -n "$summary" ]; then
                if [ -z "$summaries" ]; then summaries="$summary"; else summaries="$summaries$nl$summary"; fi
                count=$((count + 1))
            fi
        done
    fi
    if [ "$count" -eq 0 ]; then
        apply_unsummarized=1
    else
        # Whole lines up to about 1500 characters, then a marker.
        clipped="$(printf '%s\n' "$summaries" | awk -v max=1500 '
            cut { next }
            used + length($0) + 1 > max { print "… (shortened)"; cut = 1; next }
            { print; used += length($0) + 1 }')"
        if [ "$count" -eq 1 ]; then
            add "\`zcd apply\` runs this plan:$nl$clipped"
        else
            add "\`zcd apply\` runs these plans:$nl$clipped"
        fi
    fi
    # The plan summary cannot show this: for a `zcd init` plan, zcd uploads the file the variable
    # names, and CI then runs it as zcd.
    if has 'ZCD_DIST_BINARY'; then
        add "this command line sets ZCD_DIST_BINARY: applying a \`zcd init\` plan uploads the file it names as the zcd that CI runs, with the app's deploy rights. Approve only if that file is the Linux musl build from the zcd release."
    fi
fi

if has '--confirm'; then
    # The app name: --confirm must repeat it (zcd refuses anything else).
    app="$(printf '%s\n' "$cmd" | grep -Eo -e '--confirm[=[:space:]]+[a-z0-9][a-z0-9-]*' | head -n 1 | sed 's/^--confirm[=[:space:]]*//')"
    what="its Cloud Run services, container images, Hosting routes, preview, database and app secrets (never the Neon database itself), Firestore access (the Firestore data stays unless --delete-data), the database VM with its address and firewall rule (its data disk stays unless --delete-data), CI access, scheduled rebuilds (Cloud Scheduler jobs, GitHub token secret) and workflow schedule. Deleted services, images and secrets cannot be restored."
    if [ -n "$app" ]; then
        add "\`zcd down $app --confirm\` deletes app $app at once, without a separate plan to approve: $what"
    else
        add "\`zcd down --confirm\` deletes an app at once, without a separate plan to approve: $what"
    fi
fi
if has '--restore-earlier-episodes'; then
    add "\`zcd revive --restore-earlier-episodes\` plans to reopen services and start VMs that the kill switch closed in an earlier time when it could not write its state; a person may have meant some of them to stay closed. The plan lists each one; it runs through \`zcd apply\`."
fi
if has '--delete-data'; then
    add "\`zcd down --delete-data\` deletes the project's Firestore database (default) with ALL its data, or for an api-postgres-micro app the Postgres data disk with ALL its data, after the app's services; this cannot be undone. With --confirm it runs at once; otherwise the plan runs through \`zcd apply\`."
fi
if has 'killswitch[[:space:]"'"'"'\\]+test'; then
    if has 'level[[:space:]="'"'"']+100'; then
        add "\`zcd killswitch test --level 100\` sends a fake budget alert: the kill switch closes every service of the project and, if the hard stop is on, unlinks billing."
    elif has 'level[[:space:]="'"'"']+50'; then
        add "\`zcd killswitch test --level 50\` sends a fake budget alert: the kill switch closes every service of the project until \`zcd revive\`."
    else
        add "\`zcd killswitch test\` sends a fake budget alert: at 50 % the kill switch closes every service of the project, at 100 % with the hard stop on it also unlinks billing."
    fi
fi
if has '--repair-state'; then
    add "\`zcd doctor --repair-state\` accepts the kill-switch state that the kill switch rebuilt from its mirror labels; deploys trust it again afterwards."
fi
if has '--adopt'; then
    add "\`zcd deploy --adopt\` takes over an existing Cloud Run service that zcd did not create (it has no zcd-project label) and deploys this app over it."
fi
if has '--rotate-password'; then
    add "\`--rotate-password\` draws a new preview password while deploying; the old one stops working."
fi
if [ "$password_file" -eq 1 ]; then
    add "this command line names a preview password file of zcd (preview-<project>-<app>.password): whatever it reads lands in this chat's transcript. View the password yourself in your own terminal, not through Claude Code."
fi
if has '--print-password'; then
    add "\`--print-password\` prints the new preview password, so it lands in this chat's transcript. Without it zcd saves the password in a file only you can read and prints only the path."
fi
# A literal key on the command line (not a variable or a substitution): asking does not stop it
# from reaching the transcript, but the reason tells the user to replace that key.
if has '(^|[^A-Za-z0-9_])NEON_API_KEY=[^$`[:space:];&|)]'; then
    add "this command line holds a Neon API key (NEON_API_KEY=...): it is now in this chat's transcript and may land in your shell history. Revoke that key in the Neon console, create a new one and run \`zcd neon login\` yourself in your own terminal, where the input is hidden."
fi
if has 'neon[[:space:]"'"'"'\\]+login'; then
    add "\`zcd neon login\` checks a Neon API key with Neon and stores it in your config directory, readable only by you (with \`--store secret-manager\`, in Secret Manager of a zcd project instead). Run it yourself in your own terminal, where the input is hidden: the key must never pass through this chat."
fi
if has 'secret[[:space:]"'"'"'\\]+set'; then
    add "\`zcd secret set\` stores the value of an app secret in Secret Manager and destroys its older versions that the live service does not use. Run it yourself in your own terminal, where the input is hidden: the value must never pass through this chat, not even piped in."
fi
if has '--set-github-token'; then
    add "\`zcd ci --set-github-token\` stores a GitHub token for scheduled rebuilds in Secret Manager and destroys the older one. Run it yourself in your own terminal, where the input is hidden: the token must never pass through this chat."
fi

# A zcd command that only reads is allowed without a question, so the person is asked only about
# changes. Only a plain line qualifies: `zcd` first, one of the reading commands, words of
# letters, digits and . _ / = - only (no quote, backslash, $, glob, ;, &, |, redirection, newline),
# and the command as sent must equal its decoded form (no JSON escape, so no hidden newline).
raw_cmd="$(printf '%s' "$input" | awk '
    { text = text sep $0; sep = "\n" }
    END {
        start = index(text, "\"tool_input\"")
        if (start == 0) exit 1
        rest = substr(text, start)
        if (!match(rest, /"command"[ \t\r\n]*:[ \t\r\n]*"/)) exit 1
        rest = substr(rest, RSTART + RLENGTH)
        match(rest, /^([^"\\]|\\.)*/)
        if (substr(rest, RLENGTH + 1, 1) != "\"") exit 1
        printf "%s", substr(rest, 1, RLENGTH)
    }')" || raw_cmd=""
only_reads() {
    [ -n "$raw_cmd" ] && [ "$raw_cmd" = "$cmd" ] || return 1
    # A raw line break (invalid JSON, but grep -x would match the first line alone) or CR.
    case "$raw_cmd" in *"$nl"* | *"$cr"* | *--repair-state*) return 1 ;; esac
    arg='( [A-Za-z0-9._/=-]+)*'
    # LC_ALL=C: ranges are ASCII only (GNU grep matches é for [A-Za-z] in a UTF-8 locale).
    printf '%s\n' "$raw_cmd" | LC_ALL=C grep -Exq -e "zcd (--version|ls$arg|audit$arg|doctor$arg|killswitch status$arg|secret ls$arg|plan show [0-9a-f]{8,64}$arg)"
}

if [ -z "$parts" ] && [ "$apply_unsummarized" -eq 0 ]; then
    if [ "$built" -eq 0 ] && [ "$globs" -eq 0 ] && [ "$password_file" -eq 0 ] && only_reads; then
        printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"zero-cent-deploy: this zcd command only reads"}}\n'
    fi
    exit 0
fi

# 4. The reason. A plan zcd could not summarize (no plugin root, an old binary, an expired or
#    unknown plan, a timeout) keeps the generic text; the answer is "ask" in every case.
if [ -z "$parts" ]; then
    reason="zero-cent-deploy: $generic"
else
    if [ "$apply_unsummarized" -eq 1 ]; then
        parts="\`zcd apply\` runs a stored plan that may be destructive or irreversible; zcd could not summarize it here, so read the plan above.$nl$parts"
    fi
    reason="zero-cent-deploy: $parts${nl}Approve only if this is what you want."
fi

# JSON string: control characters dropped (tabs become spaces), \ and " escaped, lines joined
# with \n.
escaped="$(printf '%s\n' "$reason" | tr '\t' ' ' | tr -d '\000-\010\013-\037\177' |
    sed 's/\\/\\\\/g; s/"/\\"/g' | awk 'NR > 1 { printf "%s", "\\n" } { printf "%s", $0 }')"
[ -n "$escaped" ] || escaped="zero-cent-deploy: $generic"

printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"%s"}}\n' "$escaped"
