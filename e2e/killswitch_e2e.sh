#!/usr/bin/env bash
# Kill-switch end-to-end checks against REAL Google Cloud (budget alerts to the kill
# switch, revive). Never run by CI: it publishes fake budget alerts that close
# every service of the project, and with --allow-unlink it lets the kill switch unlink billing.
#
#   ks-50-closes    `zcd killswitch test --level 50`, RUNS times: time until every Cloud Run service
#                   of the project has ingress `internal` (INGRESS_TRAFFIC_INTERNAL_ONLY); the
#                   maximum must be <= 60 s. `zcd revive` + `zcd apply` between the runs.
#   revive-ingress  after each revive the ingress snapshot equals the one taken before the
#                   first run.
#   ks-mirror       after each 50 % trip the kill switch's own service carries zcd-ks-level=50
#                   (the mirror CI reads). Writing that label is a services.patch of its own
#                   service, which needs actAs on its runtime SA zcd-killswitch@; without it the
#                   label stays 0.
#   ks-100-unlinks  (only with --allow-unlink) `--level 100` until billingEnabled=false, then the
#                   recorded intent must carry billing_account (read from state.json, or from the
#                   revive archive killswitch/trips/*.json when the state bucket is unreadable
#                   without billing).
#   ks-isolated     (only with --isolated and --shared) a 50 % alert in the isolated project
#                   closes its services and leaves every service of the shared project unchanged.
#
# Usage:
#   e2e/killswitch_e2e.sh --project <test-project> [--runs 3] [--timeout 120] [--zcd <path>]
#       [--allow-unlink] [--billing-account <id>]
#       [--isolated <isolated-test-project> --shared <shared-project>] [--yes]
#
# Preconditions (checked where possible):
#   * every project passed to `zcd killswitch test` carries the label zcd-purpose=test and was
#     set up with `zcd init` (kill switch, budget, topic, state);
#   * each tested project runs at least one Cloud Run service besides zcd-killswitch whose
#     ingress is not internal;
#   * ks-100-unlinks needs the hard stop on in that project (`zcd init --accept-hard-stop=<project>`);
#   * `gcloud` is logged in, `python3` is available, gcloud property run/region is unset (so
#     `gcloud run services list` covers every region).
#
# Every gcloud and zcd call runs without GOOGLE_APPLICATION_CREDENTIALS (it may point at another
# account's key) and passes an explicit --project. Ingress is read from the Knative annotation run.googleapis.com/ingress
# that `gcloud run services list` prints: `internal` there is INGRESS_TRAFFIC_INTERNAL_ONLY.

set -euo pipefail

PROJECT=""
RUNS=3
TIMEOUT=120
ZCD="zcd"
ALLOW_UNLINK=0
BILLING_ACCOUNT=""
ISOLATED=""
SHARED=""
ASSUME_YES=0
LIMIT_MS=60000
KILLSWITCH_SERVICE="zcd-killswitch"
KILLSWITCH_REGION="us-central1"

RESULT_IDS=()
RESULT_NAMES=()
RESULT_STATUS=()
RESULT_DETAILS=()

usage() {
    sed -n '2,35p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
    printf 'killswitch_e2e: %s\n' "$*" >&2
    exit 2
}

log() {
    printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"
}

record() {
    RESULT_IDS+=("$1")
    RESULT_NAMES+=("$2")
    RESULT_STATUS+=("$3")
    RESULT_DETAILS+=("$4")
    log "$1 $2: $3 ($4)"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --project) PROJECT="${2:?--project needs a value}"; shift 2 ;;
        --runs) RUNS="${2:?--runs needs a value}"; shift 2 ;;
        --timeout) TIMEOUT="${2:?--timeout needs a value}"; shift 2 ;;
        --zcd) ZCD="${2:?--zcd needs a value}"; shift 2 ;;
        --allow-unlink) ALLOW_UNLINK=1; shift ;;
        --billing-account) BILLING_ACCOUNT="${2:?--billing-account needs a value}"; shift 2 ;;
        --isolated) ISOLATED="${2:?--isolated needs a value}"; shift 2 ;;
        --shared) SHARED="${2:?--shared needs a value}"; shift 2 ;;
        --yes) ASSUME_YES=1; shift ;;
        -h | --help) usage; exit 0 ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
done

[ -n "$PROJECT" ] || die "--project <test-project> is required"
case "$RUNS" in '' | *[!0-9]*) die "--runs must be a number" ;; esac
case "$TIMEOUT" in '' | *[!0-9]*) die "--timeout must be a number of seconds" ;; esac
if { [ -n "$ISOLATED" ] && [ -z "$SHARED" ]; } || { [ -z "$ISOLATED" ] && [ -n "$SHARED" ]; }; then
    die "--isolated and --shared go together"
fi

# --- Wrappers: no GOOGLE_APPLICATION_CREDENTIALS; callers always pass --project. -------

gc() {
    env -u GOOGLE_APPLICATION_CREDENTIALS gcloud "$@"
}

zcd_run() {
    env -u GOOGLE_APPLICATION_CREDENTIALS "$ZCD" "$@"
}

now_ms() {
    printf '%s' "$(($(date +%s%N) / 1000000))"
}

# Runs the command every $1 seconds until it succeeds (status 0) or --timeout passes (status 1).
poll() { # seconds command...
    local every="$1" deadline=$(($(now_ms) + TIMEOUT * 1000))
    shift
    while [ "$(now_ms)" -lt "$deadline" ]; do
        "$@" && return 0
        sleep "$every"
    done
    return 1
}

# --- Reads -----------------------------------------------------------------------------------

project_label() { # project key
    gc projects describe "$1" --project "$1" --format="value(labels.$2)"
}

project_number() { # project
    gc projects describe "$1" --project "$1" --format='value(projectNumber)'
}

# "name<TAB>ingress" of every service of the project, sorted.
ingress_snapshot() { # project
    gc run services list --project "$1" \
        --format='value(metadata.name,metadata.annotations."run.googleapis.com/ingress")' |
        LC_ALL=C sort
}

# Number of services that are not internal (zcd-killswitch is internal by construction).
open_services() { # project
    ingress_snapshot "$1" | awk -F '\t' '$2 != "internal" { n++ } END { print n + 0 }'
}

app_services() { # project
    ingress_snapshot "$1" | awk -F '\t' -v ks="$KILLSWITCH_SERVICE" '$1 != ks { n++ } END { print n + 0 }'
}

# The zcd-ks-level label of the kill-switch service, empty when it cannot be read.
ks_level_label() { # project
    gc run services describe "$KILLSWITCH_SERVICE" --region "$KILLSWITCH_REGION" --project "$1" \
        --format='value(metadata.labels."zcd-ks-level")' 2>/dev/null || true
}

billing_enabled() { # project
    gc billing projects describe "$1" --project "$1" --format='value(billingEnabled)'
}

# Prints the state object, or nothing when it cannot be read.
read_state() { # project
    local number
    number="$(project_number "$1")"
    gc storage cat "gs://zcd-state-${number}/killswitch/state.json" --project "$1" 2>/dev/null || true
}

# Newest revive archive (killswitch/trips/<ts>.json), or nothing.
read_latest_trip() { # project
    local number latest
    number="$(project_number "$1")"
    latest="$(gc storage ls "gs://zcd-state-${number}/killswitch/trips/" --project "$1" 2>/dev/null |
        LC_ALL=C sort | tail -n 1 || true)"
    [ -n "$latest" ] || return 0
    gc storage cat "$latest" --project "$1" 2>/dev/null || true
}

# Reads JSON on stdin and prints a field path such as hard_stop.mode (empty if absent).
json_field() { # dotted.path
    python3 -c '
import json, sys
try:
    value = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
for key in sys.argv[1].split("."):
    value = value.get(key) if isinstance(value, dict) else None
print("" if value is None else value)
' "$1"
}

# Reads JSON on stdin; prints the first non-empty "billing_account" found at any depth.
json_billing_account() {
    python3 -c '
import json, sys
def find(node):
    if isinstance(node, dict):
        value = node.get("billing_account")
        if isinstance(value, str) and value:
            return value
        nodes = node.values()
    elif isinstance(node, list):
        nodes = node
    else:
        return None
    for child in nodes:
        found = find(child)
        if found:
            return found
    return None
try:
    print(find(json.load(sys.stdin)) or "")
except ValueError:
    print("")
'
}

# --- Conditions for poll ---------------------------------------------------------------------

all_internal() { # project
    [ "$(open_services "$1")" -eq 0 ]
}

ks_level_is() { # project level
    [ "$(ks_level_label "$1")" = "$2" ]
}

snapshot_is() { # project snapshot
    [ "$(ingress_snapshot "$1")" = "$2" ]
}

billing_disabled() { # project
    [ "$(billing_enabled "$1")" = "False" ]
}

# --- Actions ---------------------------------------------------------------------------------

publish() { # project level
    log "zcd killswitch test --level $2 --project $1"
    zcd_run killswitch test --level "$2" --project "$1"
}

# Waits until no service of the project is open; prints the milliseconds since $2.
wait_closed() { # project start_ms
    poll 1 all_internal "$1" || return 1
    printf '%s' "$(($(now_ms) - $2))"
}

# Waits until the kill switch mirrors level $2 on its own service; prints the ms since $3.
wait_ks_level() { # project level start_ms
    poll 2 ks_level_is "$1" "$2" || return 1
    printf '%s' "$(($(now_ms) - $3))"
}

# `zcd revive` + `zcd apply <plan-id>`; then waits until the snapshot equals $2.
revive_and_wait() { # project expected_snapshot
    local args=(revive --project "$1") out id
    if [ -n "$BILLING_ACCOUNT" ]; then
        args+=(--billing-account "$BILLING_ACCOUNT")
    fi
    log "zcd ${args[*]}"
    out="$(zcd_run "${args[@]}" 2>&1)" || {
        printf '%s\n' "$out" >&2
        return 1
    }
    printf '%s\n' "$out"
    id="$(printf '%s\n' "$out" | grep -oE 'zcd apply [0-9a-f]{64}' | head -n 1 | awk '{ print $3 }' || true)"
    if [ -n "$id" ]; then
        log "zcd apply $id --project $1"
        zcd_run apply "$id" --project "$1"
    else
        log "revive planned no change"
    fi
    poll 2 snapshot_is "$1" "$2"
}

precheck_test_project() { # project
    local purpose
    purpose="$(project_label "$1" zcd-purpose)"
    [ "$purpose" = "test" ] || die "$1 has no label zcd-purpose=test; zcd refuses killswitch test there"
    [ "$(app_services "$1")" -gt 0 ] || die "$1 runs no service besides $KILLSWITCH_SERVICE; deploy one first"
    [ "$(open_services "$1")" -gt 0 ] || die "every service of $1 is already internal; run zcd revive first"
}

confirm() {
    [ "$ASSUME_YES" -eq 1 ] && return 0
    [ -t 0 ] || die "not a terminal: pass --yes to run without confirmation"
    printf 'This closes every service of %s%s%s. Type the project id to continue: ' \
        "$PROJECT" "${ISOLATED:+ and of $ISOLATED}" \
        "$([ "$ALLOW_UNLINK" -eq 1 ] && printf ' and UNLINKS its billing')"
    local answer
    read -r answer
    [ "$answer" = "$PROJECT" ] || die "aborted"
}

# --- Checks ----------------------------------------------------------------------------------

run_close_and_revive() {
    local baseline run start elapsed max=0 all_restored=1 times="" mirrored mirror_ok=1 mirror_times=""
    baseline="$(ingress_snapshot "$PROJECT")"
    log "baseline ingress of $PROJECT:"
    printf '%s\n' "$baseline"
    for run in $(seq 1 "$RUNS"); do
        start="$(now_ms)"
        publish "$PROJECT" 50
        if ! elapsed="$(wait_closed "$PROJECT" "$start")"; then
            record ks-50-closes "run $run: 50 % closes every service" FAIL "not internal after ${TIMEOUT} s"
            return 0
        fi
        times="${times}${times:+, }$((elapsed / 1000)).$(printf '%03d' $((elapsed % 1000))) s"
        [ "$elapsed" -gt "$max" ] && max="$elapsed"
        log "run $run: every service internal after ${elapsed} ms"
        if mirrored="$(wait_ks_level "$PROJECT" 50 "$start")"; then
            mirror_times="${mirror_times}${mirror_times:+, }$((mirrored / 1000)) s"
            log "run $run: $KILLSWITCH_SERVICE carries zcd-ks-level=50 after ${mirrored} ms"
        else
            mirror_ok=0
            log "run $run: zcd-ks-level is '$(ks_level_label "$PROJECT")', not 50, after ${TIMEOUT} s"
        fi
        if ! revive_and_wait "$PROJECT" "$baseline"; then
            all_restored=0
            record revive-ingress "run $run: ingress after revive = before" FAIL "snapshot differs after ${TIMEOUT} s"
            log "current ingress:"
            ingress_snapshot "$PROJECT"
            break
        fi
    done
    if [ "$max" -le "$LIMIT_MS" ]; then
        record ks-50-closes "50 % → all internal, max of $RUNS runs ≤ 60 s" PASS "$times"
    else
        record ks-50-closes "50 % → all internal, max of $RUNS runs ≤ 60 s" FAIL "$times"
    fi
    if [ "$all_restored" -eq 1 ]; then
        record revive-ingress "ingress snapshot after revive = before (x$RUNS)" PASS "$(printf '%s\n' "$baseline" | wc -l | tr -d ' ') services"
    fi
    if [ "$mirror_ok" -eq 1 ] && [ -n "$mirror_times" ]; then
        record ks-mirror "kill switch mirrors zcd-ks-level=50 on its own service" PASS "$mirror_times"
    else
        record ks-mirror "kill switch mirrors zcd-ks-level=50 on its own service" FAIL "label not 50 within ${TIMEOUT} s (actAs on zcd-killswitch@?)"
    fi
}

run_unlink() {
    local state mode account start elapsed baseline
    state="$(read_state "$PROJECT")"
    mode="$(printf '%s' "$state" | json_field hard_stop.mode)"
    if [ "$mode" != "on" ]; then
        record ks-100-unlinks "100 % → billing unlinked, intent had billing_account" SKIP "hard stop is '${mode:-unknown}' (zcd init --accept-hard-stop=$PROJECT)"
        return 0
    fi
    baseline="$(ingress_snapshot "$PROJECT")"
    start="$(now_ms)"
    publish "$PROJECT" 100
    if ! poll 2 billing_disabled "$PROJECT"; then
        record ks-100-unlinks "100 % → billing unlinked" FAIL "billingEnabled still true after ${TIMEOUT} s"
        return 0
    fi
    elapsed=$(($(now_ms) - start))
    log "billing unlinked after ${elapsed} ms"
    account="$(read_state "$PROJECT" | json_billing_account)"
    if [ -z "$account" ]; then
        log "state unreadable or without billing_account; reviving to read the archive"
        revive_and_wait "$PROJECT" "$baseline" || log "revive did not restore the snapshot in time"
        account="$(read_state "$PROJECT" | json_billing_account)"
        [ -n "$account" ] || account="$(read_latest_trip "$PROJECT" | json_billing_account)"
    else
        revive_and_wait "$PROJECT" "$baseline" || log "revive did not restore the snapshot in time"
    fi
    if [ -n "$account" ]; then
        record ks-100-unlinks "100 % → billing unlinked, intent had billing_account" PASS "unlinked after $((elapsed / 1000)) s, account $account"
    else
        record ks-100-unlinks "100 % → billing unlinked, intent had billing_account" FAIL "no billing_account in state or trips archive"
    fi
}

run_isolated() {
    local shared_before shared_after iso_before start elapsed
    precheck_test_project "$ISOLATED"
    shared_before="$(ingress_snapshot "$SHARED")"
    iso_before="$(ingress_snapshot "$ISOLATED")"
    start="$(now_ms)"
    publish "$ISOLATED" 50
    if ! elapsed="$(wait_closed "$ISOLATED" "$start")"; then
        record ks-isolated "50 % in isolated project closes only it" FAIL "$ISOLATED not internal after ${TIMEOUT} s"
        return 0
    fi
    # Give a misdirected kill switch time to reach the shared project too.
    sleep 15
    shared_after="$(ingress_snapshot "$SHARED")"
    if [ "$shared_after" = "$shared_before" ]; then
        record ks-isolated "50 % in isolated project leaves the shared one unchanged" PASS "$ISOLATED closed in $((elapsed / 1000)) s; $SHARED unchanged"
    else
        record ks-isolated "50 % in isolated project leaves the shared one unchanged" FAIL "$SHARED ingress changed"
        log "shared before:"
        printf '%s\n' "$shared_before"
        log "shared after:"
        printf '%s\n' "$shared_after"
    fi
    revive_and_wait "$ISOLATED" "$iso_before" || log "revive of $ISOLATED did not restore the snapshot in time"
}

summary() {
    local i failed=0
    printf '\n%-16s %-60s %-6s %s\n' "id" "check" "result" "details"
    printf '%-16s %-60s %-6s %s\n' "----------------" "------------------------------------------------------------" "------" "-------"
    for i in "${!RESULT_IDS[@]}"; do
        printf '%-16s %-60s %-6s %s\n' "${RESULT_IDS[$i]}" "${RESULT_NAMES[$i]}" "${RESULT_STATUS[$i]}" "${RESULT_DETAILS[$i]}"
        [ "${RESULT_STATUS[$i]}" = "FAIL" ] && failed=1
    done
    return "$failed"
}

main() {
    command -v gcloud >/dev/null || die "gcloud is not installed"
    command -v python3 >/dev/null || die "python3 is not installed"
    command -v "$ZCD" >/dev/null || die "zcd not found: $ZCD (pass --zcd <path>)"
    if [ -n "$(gc config get-value run/region --project "$PROJECT" 2>/dev/null || true)" ]; then
        die "gcloud property run/region is set; unset it so all regions are listed"
    fi
    precheck_test_project "$PROJECT"
    if [ -n "$SHARED" ]; then
        [ "$SHARED" != "$ISOLATED" ] || die "--shared and --isolated must differ"
    fi
    confirm
    zcd_run killswitch status --project "$PROJECT"
    run_close_and_revive
    if [ "$ALLOW_UNLINK" -eq 1 ]; then
        run_unlink
    else
        record ks-100-unlinks "100 % → billing unlinked" SKIP "pass --allow-unlink"
    fi
    if [ -n "$ISOLATED" ]; then
        run_isolated
    else
        record ks-isolated "isolated project leaves the shared one unchanged" SKIP "pass --isolated and --shared"
    fi
    summary
}

main
