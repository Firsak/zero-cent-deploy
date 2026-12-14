#!/bin/sh
# zcd consent gate: PreToolUse hook on Bash and PowerShell (Windows; its `tool_input.command` is
# read the same way). When the command line runs a zcd command that
# changes something in that same process, answer "ask" so a human must approve it in Claude
# Code, with a reason that says what it changes. Commands that only print a plan are not asked:
# the plan runs only through `zcd apply <plan-id>`, which is asked, with the plan's summary from
# the plugin's own `zcd plan show` as the reason.
# The command is matched as text on purpose: `zcd` is caught in any position, after an absolute
# path, inside `sh -c "..."`, behind && / ; / | or a redirection, spelled with quotes, backslashes
# or escapes (`\zcd`, `z''cd`, `$'\x7acd'`), or as a glob or brace word that can expand to it
# (`zc?`, `z[c]d`), and as zcd.exe (or .cmd, .bat, .com, .ps1) or behind a Windows path
# (`& "C:\Users\me\bin\zcd.exe"`), with PowerShell's escapes (z`cd) or joined strings ('z'+'cd').
# Over-asking is acceptable; under-asking is not: a command line that builds its zcd arguments at
# run time is asked as well.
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
# The command as PowerShell and Windows read it: each backslash a path separator instead of an
# escape (`& "C:\tools\zcd.exe" apply` names zcd.exe after a /, which the copy above,
# C:toolszcd.exe, does not show), PowerShell's escapes `u{HEX} of printable ASCII characters
# decoded, and the quotes and PowerShell's escape character ` removed (z`cd runs zcd there).
norm_win="$(printf '%s' "$cmd" | tr "\\\\" '/' | awk '
    { text = text sep $0; sep = "\n" }
    END {
        s = text
        out = ""
        while (match(s, /`u[{][0-9A-Fa-f]+[}]/)) {
            out = out substr(s, 1, RSTART - 1)
            esc = substr(s, RSTART, RLENGTH)
            s = substr(s, RSTART + RLENGTH)
            code = 0
            for (i = 4; i < length(esc); i++) code = code * 16 + index("0123456789abcdef", tolower(substr(esc, i, 1))) - 1
            if (code >= 32 && code < 127) out = out sprintf("%c", code)
            else out = out esc
        }
        printf "%s", out s
    }' | tr -d "'\"" | tr -d '`')"

has() { # ERE, on both normalized copies of the command
    printf '%s\n%s\n' "$norm" "$norm_win" | grep -Eq -e "$1"
}

# A word that the shell expands (glob characters * ? [ ], or braces) and that can expand to a
# program named zcd, in any case: zc?, z[c]d, ~/.local/bin/z*, {z,}cd, z{c..c}d. A word of only
# * and ? is left out (ls *). Exit 0 = such a word, 1 = none; anything else (awk could not read a
# pattern) counts as such a word.
globbed() {
    printf '%s\n' "$norm" | awk '
        function lit(ch) {
            if (ch == "*") return ".*"
            if (ch == "?") return "."
            if (index(".^$+|()[]{}\\/", ch)) return "\\" ch
            return ch
        }
        { text = text " " tolower($0) }
        END {
            n = split(text, words, /[ \t\n;&|()`<>=:]+/)
            for (i = 1; i <= n; i++) {
                w = words[i]
                if (w !~ /[?*[{]/) continue
                sub(/.*\//, "", w)
                if (w == "" || w ~ /^[?*]+$/) continue
                re = ""
                for (j = 1; j <= length(w); j++) {
                    ch = substr(w, j, 1)
                    rest = substr(w, j + 1)
                    k = (ch == "[") ? index(rest, "]") : (ch == "{") ? index(rest, "}") : 0
                    if (k == 0) {
                        re = re ((ch == "[" || ch == "{") ? "\\" ch : lit(ch))
                        continue
                    }
                    inner = substr(rest, 1, k - 1)
                    j += k
                    if (ch == "[") {
                        sub(/^!/, "^", inner)
                        re = re "[" inner "]"
                    } else if (inner ~ /^[a-z]\.\.[a-z]$/) {
                        lo = substr(inner, 1, 1); hi = substr(inner, 4, 1)
                        re = re ((lo < hi) ? "[" lo "-" hi "]" : "[" hi "-" lo "]")
                    } else if (inner ~ /\.\./) {
                        re = re ".*"
                    } else {
                        m = split(inner, alts, ",")
                        group = ""
                        for (a = 1; a <= m; a++) {
                            one = ""
                            for (b = 1; b <= length(alts[a]); b++) one = one lit(substr(alts[a], b, 1))
                            group = group ((a > 1) ? "|" : "") one
                        }
                        re = re "(" group ")"
                    }
                }
                if ("zcd" ~ ("^(" re ")$")) exit 0
            }
            exit 1
        }' 2>/dev/null
    [ "$?" -ne 1 ]
}

# 2. Does the command mention a zcd executable at all? A word boundary before it is the start,
#    a space or one of / ; & | ( ` : = { , < >, then zcd with or without an extension Windows
#    runs (.exe .cmd .bat .com .ps1) and a trailing dot (Windows drops it), and after it the
#    end, a space or one of ; & | ) ` } , < >, in any case. A command line that builds words at
#    run time ($ with a name, $( ${ $' $", `, eval, xargs, \u escapes; in PowerShell also
#    iex / Invoke-Expression and strings joined with +) is asked whenever "zcd" appears in it,
#    in any case (ZCD=zc; ${ZCD}d ...), also once empty or command substitutions inside the
#    name are taken out (zc$()d, z`true`cd) or the + of joined strings is ('z'+'cd'), and when
#    a substitution stands for one letter of it (z$(echo c)d). So is a glob or brace word that
#    can expand to zcd, and an encoded PowerShell command (-EncodedCommand), which cannot be
#    read at all: the plugin cannot tell what such a line runs.
#    The limit: this is text matching, not a shell. A name with two or more of its letters
#    coming from a substitution or a variable ($(echo zc)d, X=zc; ${X}d, [char]122+'cd') is not
#    seen unless "zcd" shows up elsewhere in the line.
built=0
encoded=0
# The command with substitutions $(...) and `...` (not nested) and every $ taken out, and the
# PowerShell copy with the + of joined strings taken out: where they glue a name together.
# shellcheck disable=SC2016 # $ and the backticks are literal characters of the sed script
stripped="$(printf '%s\n' "$norm" | sed 's/\$([^()]*)//g; s/`[^`]*`//g; s/\$//g')"
joined="$(printf '%s\n' "$norm_win" | sed 's/[[:space:]]*+[[:space:]]*//g')"
# shellcheck disable=SC2016 # $ and the backticks are literal characters of the patterns
sub='(\$\([^()]*\)|`[^`]*`)'
# shellcheck disable=SC2016 # $ and the backticks are literal characters of the pattern
if { printf '%s\n' "$cmd" | grep -Eq -e '\$[A-Za-z0-9_{(@*"'"'"']|`|\\u|(^|[^A-Za-z0-9_-])(eval|xargs)([^A-Za-z0-9_-]|$)' ||
    printf '%s\n' "$cmd" | grep -iEq -e '(^|[^A-Za-z0-9_-])(iex|invoke-expression)([^A-Za-z0-9_-]|$)' ||
    printf '%s\n' "$cmd" | grep -Eq -e "[\"'][[:space:]]*[+]|[+][[:space:]]*[\"']"; } &&
    { printf '%s\n%s\n%s\n%s\n' "$norm" "$norm_win" "$stripped" "$joined" | grep -iq -e 'zcd' ||
        printf '%s\n' "$norm" | grep -iEq -e "${sub}cd|z${sub}d|zc${sub}"; }; then
    built=1
elif globbed; then
    built=1
fi
if printf '%s\n' "$cmd" | grep -iEq -e '(^|[^A-Za-z0-9_-])(powershell|pwsh)(\.exe)?([[:space:]].*)?[[:space:]](-|--|/)(e|ec|enc[a-z]*)([[:space:]:]|$)'; then
    encoded=1
fi
# A command line that may read a file zcd saved a secret in is asked as well, zcd or not: its
# output would put a preview password or a key into the transcript. Any reader counts (cat,
# less, head, grep -r, find -exec, Get-Content, type), so the line is asked when it names zcd's
# config directory (~/.config/zcd, $XDG_CONFIG_HOME/zcd, zcd/ before a glob, with / or a Windows
# \) or anything ending in .password.
password_file=0
if has '\.config/zcd|XDG_CONFIG_HOME[}]?/zcd|zcd/[*?[{]|\.password'; then
    password_file=1
fi
if [ "$built" -eq 0 ] && [ "$encoded" -eq 0 ] && [ "$password_file" -eq 0 ]; then
    # shellcheck disable=SC2016 # the backticks are literal characters of the pattern
    printf '%s\n%s\n' "$norm" "$norm_win" |
        grep -iEq -e '(^|[[:space:]/;&|(`:={,<>])zcd(\.(exe|cmd|bat|com|ps1))?\.?([[:space:];&|)`},<>]|$)' || exit 0
fi

# 3. What runs a change right away. Everything else zcd does either only reads or only prints a
#    plan (down without --confirm, revive, init with --accept-hard-stop, route --rebuild,
#    domain (a new domain, --apply-dns|--cutover|--rollback), ci without --set-github-token, neon link,
#    firestore init with --accept-location or --replace-rules, postgres init with
#    --accept-free-tier-vm, a first deploy), and `zcd apply` is asked. `--delete-data` is asked
#    even when it only prints a plan: it deletes a database or a database disk with all its data.
#    So is `revive --restore-earlier-episodes`: it reopens what a person may want kept closed. `zcd neon logout` only deletes zcd's own local copy of a key and is not asked.
#    `zcd graduate` and `zcd downgrade` only print the plan of a stage. Their consent flags are
#    asked even so, because each one names something that cannot be taken back or that puts
#    writes or money at risk: --confirm, --delete-data, --abort, --accept-hard-stop (with
#    graduate), --accept-downtime, --no-maintenance, --no-maintenance-filter; so is
#    `revive --lift-spend-cap`. A plain stage plan is not asked: for an app with Postgres,
#    planning the data stage runs one job in the old project that only lists the tables and the
#    size of the database and is deleted right after; it writes nothing, changes nothing users
#    see, and the plan says it ran.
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
    add "this command line builds its zcd command at run time (substitution, variables, eval, xargs, Invoke-Expression, joined strings, escapes or a glob), so the plugin cannot tell what it changes."
fi
if [ "$encoded" -eq 1 ]; then
    add "this command line runs an encoded PowerShell command (-EncodedCommand), which the plugin cannot read: it may run any zcd command."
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

# A move between projects (`zcd graduate`, `zcd downgrade`): its flags get their own reasons.
# `zcd down` is still read as down when the same line also moves an app.
moving=0
if word graduate || word downgrade; then
    moving=1
fi
removing=1
if [ "$moving" -eq 1 ] && ! word down; then
    removing=0
fi

if [ "$moving" -eq 1 ] && has '--confirm'; then
    add "\`--confirm\` consents to the cleanup stage of the move: its plan deletes what the app left in the project it moved away from (services, images, secrets, CI access, scheduled rebuilds), and with \`zcd graduate\` on the app's own domain it makes the redirect from the old address permanent (301: browsers keep it forever and it cannot be withdrawn). After that apply \`--abort\` no longer works. The plan runs through \`zcd apply\`."
fi
if [ "$moving" -eq 1 ] && has '--abort'; then
    add "\`--abort\` plans to take the move back: the app's service in the project it is moving away from returns to its own database and address, and what the move made in the other project is deleted (services, secrets, images, CI access; with \`zcd graduate\` also the spend cap, while the paid project, its budget and its kill switch stay). A Cloud SQL instance that already holds a copy is deleted only with --delete-data. The plan runs through \`zcd apply\`."
fi
if [ "$moving" -eq 1 ] && has '--delete-data'; then
    add "\`--delete-data\` on a move deletes data that cannot be restored: the app's own documents in a shared Firestore database, or the Cloud SQL instance after an export. The plan runs through \`zcd apply\`."
fi
if word graduate && has '--accept-hard-stop'; then
    add "\`zcd graduate --accept-hard-stop\` consents to on_ceiling = \"unlink\": at the ceiling the kill switch unlinks billing of the app's paid project, which stops everything in it."
fi
if has '--accept-downtime'; then
    add "\`--accept-downtime\` allows the fallback domain move: about 35 minutes of errors (\"Site Not Found\", then certificate errors) while the domain and its certificate move, with the app in maintenance mode all that time."
fi
if has '--no-maintenance-filter'; then
    add "\`--no-maintenance-filter\` keeps the database read-only while the data moves but shows no maintenance page: users see the app's own errors when they save."
fi
if has '--no-maintenance([=[:space:]]|$)'; then
    add "\`--no-maintenance\` skips maintenance mode while the data moves: what users write during the copy may be lost, the copy is not compared with the old database, and \`--abort\` stops working as soon as the old service points at the new database."
fi
if has '--lift-spend-cap'; then
    add "\`zcd revive --lift-spend-cap\` plans to lift Google's spend cap on Cloud Run of the app's paid project until the next billing month: until then only zcd's kill switch, which acts on billing data that can be 10-12 hours late, limits the spend. The plan runs through \`zcd apply\`."
fi

if [ "$removing" -eq 1 ] && has '--confirm'; then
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
if [ "$removing" -eq 1 ] && has '--delete-data'; then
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
    add "this command line names zcd's config directory, where zcd keeps saved keys, or a preview password file of zcd (preview-<project>-<app>.password): whatever it reads lands in this chat's transcript. View them yourself in your own terminal, not through Claude Code."
fi
if has '--print-password'; then
    add "\`--print-password\` prints the new preview password, so it lands in this chat's transcript. Without it zcd saves the password in a file only you can read and prints only the path."
fi
# A literal key on the command line (not a variable or a substitution): asking does not stop it
# from reaching the transcript, but the reason tells the user to replace that key. Read on the
# first copy only: the PowerShell copy drops backticks, so NEON_API_KEY=`cat f` would look literal.
# shellcheck disable=SC2016 # $ and the backtick are literal characters of the pattern
if printf '%s\n' "$norm" | grep -Eq -e '(^|[^A-Za-z0-9_])NEON_API_KEY=[^$`[:space:];&|)]'; then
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
    printf '%s\n' "$raw_cmd" | LC_ALL=C grep -Exq -e "zcd(\.exe)? (--version|ls$arg|audit$arg|doctor$arg|killswitch status$arg|secret ls$arg|plan show [0-9a-f]{8,64}$arg)"
}

if [ -z "$parts" ] && [ "$apply_unsummarized" -eq 0 ]; then
    if [ "$built" -eq 0 ] && [ "$password_file" -eq 0 ] && only_reads; then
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
