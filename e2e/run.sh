#!/usr/bin/env bash
# Recipe end-to-end test against REAL Google Cloud (and, for api-neon, the real Neon API).
# Never run by CI. Recipes with an example: static, api-neon, api-firestore, api-postgres-micro.
#
# One run:
#   1. refuse unless the project carries the label zcd-purpose=test;
#   2. the project is empty: no Cloud Run service besides zcd-killswitch, and Asset Search finds
#      no resource labelled zcd-project;
#   3. examples/<recipe> is copied into a temporary git repository (the zcd checkout is never
#      changed) and its zcd.toml is pointed at the project and at <project>.web.app;
#   4. api-neon only: zcd neon link <neon-project> (its plan applied), then once more, which must
#      print "0 changes"; the app's own runtime account zcd-run-<hash> exists, the secret
#      zcd-<name>-database-url has exactly one enabled version, which is its newest, and only that
#      account on its access policy (read with gcloud; the value is never accessed);
#      api-firestore only: zcd firestore init without --accept-location, which must refuse and
#      name the location while the project has no database (and plan at once when the database
#      already sits in the region), then with that flag (its plan applied), then once more, which
#      must print "0 changes"; the app's own runtime account exists and holds
#      roles/datastore.user on the project, and (default) is a native database with delete
#      protection;
#      api-postgres-micro only: zcd postgres init without --accept-free-tier-vm, which must
#      refuse, then with it (its plan applied), then once more, which must print "0 changes";
#      the VM zcd-pg-<name>-vm runs as an e2-micro without an external address and with deletion
#      protection, and its data disk is pd-standard (read with gcloud; the password and the
#      connection string are never accessed);
#   5. zcd deploy (applying the plans it prints: the generated Dockerfile, then the first deploy
#      that creates the public service), zcd route (its plan applied);
#   6. 200 through Hosting at https://<site>.web.app<path>/ with the example's marker, plus:
#      static: the about page, the redirect of <path> to <path>/ and a `public` Cache-Control;
#      api-neon, api-firestore and api-postgres-micro: /health 200 (SELECT 1 in Neon, a
#      one-document query in Firestore, SELECT 1 on the database VM), then create, read and delete
#      one item, every answer with `no-store`;
#   7. zcd audit exits 0 (no findings);
#   8. zcd down <name> --confirm=<name>; Asset Search is polled until nothing carries
#      zcd-project=<name>, the service is gone and the Hosting URL no longer serves the app;
#      api-neon: the database secret and the app's own runtime account are gone, and the plan said
#      the Neon database stays (the Neon project is never touched);
#      api-firestore: the app's own runtime account and its role on the project are gone, the plan
#      said the database and its data stay, and (default) still exists (never deleted here);
#      api-postgres-micro: down runs with --delete-data=<name>, so the VM, its data disk, the
#      database secret and the app's own runtime account are all gone; the zcd subnet is gone
#      too, or (SKIP) Cloud Run still holds it for 1-2 h after the service is deleted and the
#      down reports it for a later `zcd down <name>`;
#   9. costAmount, the largest real spend the kill switch recorded this billing month, did not
#      grow during the run (nor above --cost-baseline when given).
#
# Usage:
#   e2e/run.sh static --project <test-project> [--runs 2] [--timeout 300] [--zcd <path>]
#       [--site <hosting-site>] [--cost-baseline <amount>] [--keep] [--yes]
#   e2e/run.sh api-neon --project <test-project> --neon-project <neon-project-id>
#       [--neon-branch <branch>] [other options as above]
#   e2e/run.sh api-firestore --project <test-project> [other options as above]
#   e2e/run.sh api-postgres-micro --project <test-project> --timeout 600 [other options as above]
#
# Preconditions: `zcd init` ran in the project (kill switch, budget, state bucket); gcloud is
# logged in; curl and python3 are installed. api-neon: a Neon API key is set up (`zcd neon
# login` ran, or NEON_API_KEY is set; the script never reads it), the Neon project's branch holds
# exactly one database and sits near the test project's region (aws-eu-central-1 for
# europe-west1). The test adds rows to the table `items` there and deletes them again.
# api-firestore: the first run creates the project's Firestore (default) database in the project
# region; its location can never change, and the database stays after the run (the test adds
# documents to the collection `items` and deletes them again). api-postgres-micro: the run creates
# an e2-micro VM in us-central1-a, free only while it is the billing account's one e2-micro (no
# other project on that billing account may run one), and docker must be able to push to
# us-central1-docker.pkg.dev (the image copy); the VM's first start takes minutes, hence a longer
# --timeout. Every gcloud and zcd call runs without
# GOOGLE_APPLICATION_CREDENTIALS (it may point at another account's key); gcloud always gets an
# explicit --project.
#
# The zcd command contract this script relies on:
#   * `zcd neon link`, `zcd firestore init`, `zcd postgres init`, `zcd deploy`, `zcd route`,
#     `zcd audit`, `zcd down <name>` and `zcd apply <id>` run in the app directory, read its
#     zcd.toml (the script writes `project = "<project>"` there) and all get `--project
#     <project>` (apply then refuses a plan made for another project);
#   * a command that needs approval prints `apply it with: zcd apply <64 hex>`; the script runs
#     that apply (the human started the script and confirmed the test project);
#   * an applied repository change plan (the generated Dockerfile) prints a line starting with
#     `next:`: the planning command runs again; any other apply finishes the command;
#   * `zcd neon link` prints "0 changes" when the secret already holds the connection string;
#   * `zcd firestore init` without --accept-location exits non-zero with "--accept-location
#     <location>" and "Nothing was changed" when it would create the database, and prints
#     "0 changes" when everything is in place;
#   * `zcd postgres init` without --accept-free-tier-vm exits non-zero with
#     "--accept-free-tier-vm" and "Nothing was changed" when it would create the VM, and prints
#     "0 changes" when everything is in place;
#   * `zcd down <name> --confirm=<name>` plans and applies at once;
#   * `zcd audit` exits 0 only without any finding (`--fail-on warning`, the default);
#   * an applied `zcd route` prints `https://<site>.web.app<path>/`; [route].domain is set to
#     `<project>.web.app`, which names the project's default site.
# The e2e deploys as a person: `zcd ci` (workflow, WIF) is not needed here; CI deploys are checked
# from a test repository.

set -euo pipefail

RECIPE=""
PROJECT=""
RUNS=1
TIMEOUT=300
ZCD="zcd"
SITE=""
COST_BASELINE=""
KEEP=0
ASSUME_YES=0
NEON_PROJECT=""
NEON_BRANCH=""
KILLSWITCH_SERVICE="zcd-killswitch"
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
WORKDIR=""
APP_NAME=""
ROUTE_PATH=""
BASE_URL=""
LAST_OUTPUT=""
DB_SECRET=""
APP_ACCOUNT=""
# api-postgres-micro: the zone of the database VM (the recipe's only zone).
PG_ZONE="us-central1-a"
# Text of a 200 answer that only the example app gives (set per recipe below).
MARKER=""

RESULT_IDS=()
RESULT_NAMES=()
RESULT_STATUS=()
RESULT_DETAILS=()

usage() {
    sed -n '2,89p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
    printf 'e2e: %s\n' "$*" >&2
    exit 2
}

log() {
    printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"
}

record() { # id name status details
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
        --site) SITE="${2:?--site needs a value}"; shift 2 ;;
        --cost-baseline) COST_BASELINE="${2:?--cost-baseline needs a value}"; shift 2 ;;
        --neon-project) NEON_PROJECT="${2:?--neon-project needs a value}"; shift 2 ;;
        --neon-branch) NEON_BRANCH="${2:?--neon-branch needs a value}"; shift 2 ;;
        --keep) KEEP=1; shift ;;
        --yes) ASSUME_YES=1; shift ;;
        -h | --help) usage; exit 0 ;;
        -*) die "unknown option: $1 (see --help)" ;;
        *)
            [ -z "$RECIPE" ] || die "one recipe per run (got $RECIPE and $1)"
            RECIPE="$1"
            shift
            ;;
    esac
done

[ -n "$RECIPE" ] || die "name a recipe: e2e/run.sh static --project <test-project>"
case "$RECIPE" in
    static) MARKER="zcd-example-static" ;;
    api-neon)
        MARKER='"app": "example-api-neon"'
        [ -n "$NEON_PROJECT" ] || die "api-neon needs --neon-project <neon-project-id>"
        ;;
    api-firestore) MARKER='"app": "example-api-firestore"' ;;
    api-postgres-micro) MARKER='"app": "example-api-postgres-micro"' ;;
    *) die "unknown recipe: $RECIPE" ;;
esac
if [ "$RECIPE" != "api-neon" ] && [ -n "$NEON_PROJECT$NEON_BRANCH" ]; then
    die "--neon-project and --neon-branch are for api-neon only"
fi
[ -n "$PROJECT" ] || die "--project <test-project> is required"
case "$RUNS" in '' | *[!0-9]* | 0) die "--runs must be a positive number" ;; esac
case "$TIMEOUT" in '' | *[!0-9]*) die "--timeout must be a number of seconds" ;; esac
EXAMPLE="$REPO_ROOT/examples/$RECIPE"
[ -f "$EXAMPLE/zcd.toml" ] || die "no example at $EXAMPLE"

# --- Wrappers: no GOOGLE_APPLICATION_CREDENTIALS; gcloud always with --project. --------

gc() {
    env -u GOOGLE_APPLICATION_CREDENTIALS gcloud "$@"
}

zcd_raw() {
    env -u GOOGLE_APPLICATION_CREDENTIALS "$ZCD" "$@"
}

# `zcd <command> <args> --project <project>` (every command the script runs accepts it).
zcd_cmd() { # command args...
    zcd_raw "$@" --project "$PROJECT"
}

# Runs a zcd command in the work directory and prints its output. When it prints a plan
# (`zcd apply <id>`), applies it; when that apply says `next:` (a repository change plan), runs
# the command again, at most 4 times. LAST_OUTPUT is the output of the last command or apply.
zcd_until_applied() { # command args...
    local round out status id applied
    for round in 1 2 3 4; do
        log "zcd $* (round $round)"
        set +e
        out="$(cd "$WORKDIR" && zcd_cmd "$@" 2>&1)"
        status=$?
        set -e
        printf '%s\n' "$out"
        LAST_OUTPUT="$out"
        id="$(printf '%s\n' "$out" | grep -oE 'zcd apply [0-9a-f]{64}' | head -n 1 | awk '{ print $3 }' || true)"
        [ -n "$id" ] || return "$status"
        log "zcd apply $id"
        set +e
        applied="$(cd "$WORKDIR" && zcd_cmd apply "$id" 2>&1)"
        status=$?
        set -e
        printf '%s\n' "$applied"
        LAST_OUTPUT="$applied"
        [ "$status" -eq 0 ] || return "$status"
        printf '%s\n' "$applied" | grep -q '^next:' || return 0
    done
    log "zcd $1 still prints a plan after 4 applies"
    return 1
}

now() {
    date +%s
}

# Runs the command every $1 seconds until it succeeds or --timeout passes.
poll() { # seconds command...
    local every="$1" deadline=$(($(now) + TIMEOUT))
    shift
    while [ "$(now)" -lt "$deadline" ]; do
        "$@" && return 0
        sleep "$every"
    done
    return 1
}

# --- Reads -----------------------------------------------------------------------------------

project_label() { # key
    gc projects describe "$PROJECT" --project "$PROJECT" --format="value(labels.$1)"
}

project_number() {
    gc projects describe "$PROJECT" --project "$PROJECT" --format='value(projectNumber)'
}

# Cloud Run services of the project except the kill switch, one name per line.
app_services() {
    gc run services list --project "$PROJECT" --format='value(metadata.name)' |
        grep -vx "$KILLSWITCH_SERVICE" || true
}

# Names of resources whose labels match the Asset Search query $1.
labelled() { # query
    gc asset search-all-resources --scope="projects/$PROJECT" --query="$1" \
        --project "$PROJECT" --format='value(name)' 2>/dev/null || true
}

# Largest real (non-test) cost the kill switch recorded this billing month (Pacific months,
# history/<YYYY-MM>.jsonl in the state bucket); 0 when nothing is recorded.
cost_amount() {
    local month number
    month="$(TZ=America/Los_Angeles date +%Y-%m)"
    number="$(project_number)"
    { gc storage cat "gs://zcd-state-${number}/history/${month}.jsonl" --project "$PROJECT" 2>/dev/null || true; } |
        python3 -c '
import json, sys
from decimal import Decimal
best = Decimal(0)
for line in sys.stdin:
    try:
        entry = json.loads(line)
    except ValueError:
        continue
    if not entry.get("test") and entry.get("cost") is not None:
        best = max(best, Decimal(str(entry["cost"])))
print(best)
'
}

# GET $1 without following redirects. Prints "<status>|<cache-control>|<location>" ("000||" when
# there is no response); the body is left in $WORKDIR.body.
fetch() { # url
    rm -f "$WORKDIR.headers" "$WORKDIR.body"
    curl -sS -o "$WORKDIR.body" -D "$WORKDIR.headers" --max-time 20 "$1" >/dev/null 2>&1 || true
    if [ ! -s "$WORKDIR.headers" ]; then
        echo "000||"
        return 0
    fi
    awk '
        /^HTTP\// { status = $2 }
        tolower($1) == "cache-control:" { sub(/\r$/, ""); $1 = ""; cache = substr($0, 2) }
        tolower($1) == "location:" { sub(/\r$/, ""); location = $2 }
        END { printf "%s|%s|%s\n", status, cache, location }' "$WORKDIR.headers"
}

serves_marker() { # url marker
    [ "$(fetch "$1" | cut -d'|' -f1)" = "200" ] && grep -qF "$2" "$WORKDIR.body"
}

# `curl -X <method>` with an optional JSON body; prints the status ("000" without a response),
# the body is left in $WORKDIR.body.
request() { # method url [json]
    local data=()
    if [ "$#" -ge 3 ]; then
        data=(-H 'Content-Type: application/json' --data "$3")
    fi
    rm -f "$WORKDIR.body"
    curl -sS -o "$WORKDIR.body" -w '%{http_code}' --max-time 30 -X "$1" \
        "${data[@]+"${data[@]}"}" "$2" 2>/dev/null || echo "000"
}

# Field $1 of the JSON object in $WORKDIR.body (empty when there is none).
body_field() { # key
    python3 -c '
import json, sys
try:
    value = json.load(open(sys.argv[1], encoding="utf-8")).get(sys.argv[2], "")
except (ValueError, AttributeError, OSError):
    value = ""
print(value)
' "$WORKDIR.body" "$1"
}

health_ok() { # url
    [ "$(fetch "$1" | cut -d'|' -f1)" = "200" ] && grep -qF '"ok": true' "$WORKDIR.body"
}

nothing_labelled() { # query
    [ -z "$(labelled "$1")" ]
}

# --- Steps -----------------------------------------------------------------------------------

precheck() {
    command -v gcloud >/dev/null || die "gcloud is not installed"
    command -v curl >/dev/null || die "curl is not installed"
    command -v python3 >/dev/null || die "python3 is not installed"
    command -v git >/dev/null || die "git is not installed"
    command -v "$ZCD" >/dev/null || die "zcd not found: $ZCD (pass --zcd <path>)"
    if [ "$RECIPE" = "api-neon" ] && [ -z "${NEON_API_KEY:-}" ] &&
        [ ! -f "${XDG_CONFIG_HOME:-$HOME/.config}/zcd/neon-api-key" ]; then
        # Only whether a key exists; the script never reads it.
        die "no Neon API key: run \`zcd neon login\` in your own terminal first"
    fi
    local purpose
    purpose="$(project_label zcd-purpose)"
    [ "$purpose" = "test" ] ||
        die "$PROJECT has no label zcd-purpose=test; e2e runs only in test projects"
}

check_empty() { # run
    local services resources
    services="$(app_services)"
    resources="$(labelled 'labels.zcd-project:*')"
    if [ -z "$services" ] && [ -z "$resources" ]; then
        record empty "run $1: project empty before deploy" PASS "no app service, no zcd-project resource"
        return 0
    fi
    record empty "run $1: project empty before deploy" FAIL "services: ${services:-none}; labelled: ${resources:-none}"
    return 1
}

prepare_workdir() {
    WORKDIR="$(mktemp -d)/$RECIPE"
    cp -R "$EXAMPLE" "$WORKDIR"
    python3 - "$WORKDIR/zcd.toml" "$PROJECT" <<'PY'
import re, sys
path, project = sys.argv[1], sys.argv[2]
text = open(path, encoding="utf-8").read()
# project = "<project>" right after the recipe line; the route goes to the default Hosting site.
text = re.sub(r'^(recipe = .*)$', r'\1\nproject = "%s"' % project, text, count=1, flags=re.M)
text = re.sub(r'^domain = .*$', 'domain = "%s.web.app"' % project, text, count=1, flags=re.M)
open(path, "w", encoding="utf-8").write(text)
PY
    (
        cd "$WORKDIR"
        git init -q
        git add -A
        git -c user.name=zcd-e2e -c user.email=zcd-e2e@users.noreply.github.com commit -qm "e2e $RECIPE"
    )
    APP_NAME="$(sed -n 's/^name = "\(.*\)"$/\1/p' "$WORKDIR/zcd.toml" | head -n 1)"
    ROUTE_PATH="$(sed -n 's/^path = "\(.*\)"$/\1/p' "$WORKDIR/zcd.toml" | head -n 1)"
    if [ -z "$APP_NAME" ] || [ -z "$ROUTE_PATH" ]; then
        die "cannot read name and [route].path from $WORKDIR/zcd.toml"
    fi
    DB_SECRET="zcd-$APP_NAME-database-url"
    # zcd-run- and the first 22 hex characters of the SHA-256 of the app name.
    APP_ACCOUNT="zcd-run-$(printf '%s' "$APP_NAME" | sha256sum | cut -c1-22)@$PROJECT.iam.gserviceaccount.com"
    log "work directory $WORKDIR (app $APP_NAME, path $ROUTE_PATH)"
}

# api-neon: links the Neon project, checks that a second link changes nothing and that the
# secret has one enabled version readable only by zcd-run. The secret's value is never accessed.
neon_link() { # run
    local args=(neon link "$NEON_PROJECT") out status enabled members
    if [ -n "$NEON_BRANCH" ]; then
        args+=(--branch "$NEON_BRANCH")
    fi
    if ! zcd_until_applied "${args[@]}"; then
        record neon-link "run $1: zcd neon link" FAIL "see the output above"
        return 1
    fi
    record neon-link "run $1: zcd neon link" PASS "$DB_SECRET"
    log "zcd ${args[*]} (again: expect 0 changes)"
    set +e
    out="$(cd "$WORKDIR" && zcd_cmd "${args[@]}" 2>&1)"
    status=$?
    set -e
    printf '%s\n' "$out"
    if [ "$status" -eq 0 ] && printf '%s\n' "$out" | grep -q '^0 changes' &&
        ! printf '%s\n' "$out" | grep -q 'zcd apply'; then
        record neon-link-again "run $1: second zcd neon link changes nothing" PASS "0 changes"
    else
        record neon-link-again "run $1: second zcd neon link changes nothing" FAIL "exit $status"
    fi
    if gc iam service-accounts describe "$APP_ACCOUNT" --project "$PROJECT" >/dev/null 2>&1; then
        record neon-account "run $1: the app's own runtime account exists" PASS "$APP_ACCOUNT"
    else
        record neon-account "run $1: the app's own runtime account exists" FAIL "$APP_ACCOUNT"
    fi
    # "<number> <state>" of every version, newest first: exactly one enabled, and it is the newest
    # (Secret Manager resolves `latest` to the newest version, destroyed or not). gcloud prints
    # the state in lower case ("enabled"), so it is compared upper-cased.
    enabled="$(gc secrets versions list "$DB_SECRET" --project "$PROJECT" \
        --format='value(name.basename(),state)' 2>/dev/null | sort -rn | awk '
            { state = toupper($2) }
            NR == 1 { newest = state }
            state == "ENABLED" { count++ }
            END { print count + 0, newest }' || true)"
    if [ "$enabled" = "1 ENABLED" ]; then
        record neon-versions "run $1: one enabled version, the newest" PASS "$DB_SECRET"
    else
        record neon-versions "run $1: one enabled version, the newest" FAIL "enabled count, newest state: ${enabled:-none}"
    fi
    members="$(gc secrets get-iam-policy "$DB_SECRET" --project "$PROJECT" --format=json 2>/dev/null |
        python3 -c '
import json, sys
try:
    policy = json.load(sys.stdin)
except ValueError:
    policy = {}
print(" ".join(sorted({m for b in policy.get("bindings", []) for m in b.get("members", [])})))
' || true)"
    if [ "$members" = "serviceAccount:$APP_ACCOUNT" ]; then
        record neon-access "run $1: only the app's account may read the secret" PASS "$members"
    else
        record neon-access "run $1: only the app's account may read the secret" FAIL "${members:-no policy}"
    fi
}

# Members of the project IAM policy that hold a Firestore data role, space-separated.
datastore_members() {
    gc projects get-iam-policy "$PROJECT" --project "$PROJECT" --format=json 2>/dev/null |
        python3 -c '
import json, sys
try:
    policy = json.load(sys.stdin)
except ValueError:
    policy = {}
roles = {"roles/datastore.user", "roles/datastore.owner", "roles/datastore.viewer"}
print(" ".join(sorted({m for b in policy.get("bindings", []) if b.get("role") in roles
                       for m in b.get("members", [])})))
' || true
}

# "<status> <machine type> <external|internal> <protected|unprotected>" of the database VM;
# empty without one.
postgres_vm() {
    gc compute instances describe "zcd-pg-$APP_NAME-vm" --zone "$PG_ZONE" --project "$PROJECT" \
        --format=json 2>/dev/null | python3 -c '
import json, sys
vm = json.load(sys.stdin)
external = any(nic.get("accessConfigs") for nic in vm.get("networkInterfaces", []))
print(vm.get("status", ""), vm.get("machineType", "").rsplit("/", 1)[-1],
      "external" if external else "internal",
      "protected" if vm.get("deletionProtection") else "unprotected")' 2>/dev/null || true
}

# "<type> <size GB>" of the database VM's data disk; empty without one.
postgres_disk() {
    gc compute disks describe "zcd-pg-$APP_NAME-data" --zone "$PG_ZONE" --project "$PROJECT" \
        --format='value(type.basename(),sizeGb)' 2>/dev/null | tr '\t' ' ' || true
}

# api-postgres-micro: the VM consent, then the plan applied, then "0 changes", then the VM and
# its data disk as zcd left them.
postgres_init() { # run
    local out status vm disk
    log "zcd postgres init (without --accept-free-tier-vm)"
    set +e
    out="$(cd "$WORKDIR" && zcd_cmd postgres init 2>&1)"
    status=$?
    set -e
    printf '%s\n' "$out"
    if [ "$status" -ne 0 ] && printf '%s\n' "$out" | grep -qF -- '--accept-free-tier-vm' &&
        printf '%s\n' "$out" | grep -qF 'Nothing was changed'; then
        record postgres-consent "run $1: postgres init asks for the VM consent" PASS "refused"
    else
        record postgres-consent "run $1: postgres init asks for the VM consent" FAIL "exit $status"
        return 1
    fi
    if ! zcd_until_applied postgres init --accept-free-tier-vm; then
        record postgres-init "run $1: zcd postgres init" FAIL "see the output above"
        return 1
    fi
    record postgres-init "run $1: zcd postgres init" PASS "zcd-pg-$APP_NAME-vm"
    log "zcd postgres init (again: expect 0 changes)"
    set +e
    out="$(cd "$WORKDIR" && zcd_cmd postgres init 2>&1)"
    status=$?
    set -e
    printf '%s\n' "$out"
    if [ "$status" -eq 0 ] && printf '%s\n' "$out" | grep -q '0 changes' &&
        ! printf '%s\n' "$out" | grep -q 'zcd apply'; then
        record postgres-init-again "run $1: second zcd postgres init changes nothing" PASS "0 changes"
    else
        record postgres-init-again "run $1: second zcd postgres init changes nothing" FAIL "exit $status"
    fi
    vm="$(postgres_vm)"
    if [ "$vm" = "RUNNING e2-micro internal protected" ]; then
        record postgres-vm "run $1: e2-micro, no external address, protected" PASS "$vm"
    else
        record postgres-vm "run $1: e2-micro, no external address, protected" FAIL "${vm:-no VM}"
    fi
    disk="$(postgres_disk)"
    case "$disk" in
        "pd-standard "*) record postgres-disk "run $1: the data disk is pd-standard" PASS "$disk" ;;
        *) record postgres-disk "run $1: the data disk is pd-standard" FAIL "${disk:-no disk}" ;;
    esac
}

# "<type> <deleteProtectionState> <locationId>" of the (default) database; empty without one.
# The two states are upper-cased: gcloud prints some enum values in lower case.
firestore_database() {
    gc firestore databases describe --database='(default)' --project "$PROJECT" \
        --format='value(type,deleteProtectionState,locationId)' 2>/dev/null |
        awk -F '\t' '{ print toupper($1), toupper($2), $3 }' || true
}

# api-firestore: the location consent, then the plan applied, then "0 changes", then the account,
# its role and the database as zcd left them.
firestore_init() { # run
    local out status location members database
    log "zcd firestore init (without --accept-location)"
    set +e
    out="$(cd "$WORKDIR" && zcd_cmd firestore init 2>&1)"
    status=$?
    set -e
    printf '%s\n' "$out"
    if printf '%s\n' "$out" | grep -qE 'zcd apply [0-9a-f]{64}'; then
        # The database already sits in the region: no consent is needed.
        record firestore-consent "run $1: firestore init asks for the location" PASS "database exists, no consent needed"
        if ! zcd_until_applied firestore init; then
            record firestore-init "run $1: zcd firestore init" FAIL "see the output above"
            return 1
        fi
    else
        location="$(printf '%s\n' "$out" | grep -oE -- '--accept-location [a-z0-9-]+' | head -n 1 | awk '{ print $2 }' || true)"
        if [ "$status" -ne 0 ] && [ -n "$location" ] && printf '%s\n' "$out" | grep -qF 'Nothing was changed'; then
            record firestore-consent "run $1: firestore init asks for the location" PASS "$location"
        else
            record firestore-consent "run $1: firestore init asks for the location" FAIL "exit $status"
            return 1
        fi
        if ! zcd_until_applied firestore init --accept-location "$location"; then
            record firestore-init "run $1: zcd firestore init" FAIL "see the output above"
            return 1
        fi
    fi
    record firestore-init "run $1: zcd firestore init" PASS "$APP_ACCOUNT"
    log "zcd firestore init (again: expect 0 changes)"
    set +e
    out="$(cd "$WORKDIR" && zcd_cmd firestore init 2>&1)"
    status=$?
    set -e
    printf '%s\n' "$out"
    if [ "$status" -eq 0 ] && printf '%s\n' "$out" | grep -q '0 changes' &&
        ! printf '%s\n' "$out" | grep -q 'zcd apply'; then
        record firestore-init-again "run $1: second zcd firestore init changes nothing" PASS "0 changes"
    else
        record firestore-init-again "run $1: second zcd firestore init changes nothing" FAIL "exit $status"
    fi
    if gc iam service-accounts describe "$APP_ACCOUNT" --project "$PROJECT" >/dev/null 2>&1; then
        record firestore-account "run $1: the app's own runtime account exists" PASS "$APP_ACCOUNT"
    else
        record firestore-account "run $1: the app's own runtime account exists" FAIL "$APP_ACCOUNT"
    fi
    members="$(datastore_members)"
    case " $members " in
        *" serviceAccount:$APP_ACCOUNT "*) record firestore-role "run $1: the account holds a Firestore role" PASS "$members" ;;
        *) record firestore-role "run $1: the account holds a Firestore role" FAIL "${members:-none}" ;;
    esac
    database="$(firestore_database)"
    case "$database" in
        "FIRESTORE_NATIVE DELETE_PROTECTION_ENABLED "*) record firestore-database "run $1: (default) is native with delete protection" PASS "$database" ;;
        *) record firestore-database "run $1: (default) is native with delete protection" FAIL "${database:-no database}" ;;
    esac
}

deploy_and_route() { # run
    if ! zcd_until_applied deploy; then
        record deploy "run $1: zcd deploy" FAIL "see the output above"
        return 1
    fi
    record deploy "run $1: zcd deploy" PASS "$(printf '%s\n' "$LAST_OUTPUT" | grep -oE 'https://[^ ]+' | head -n 1)"
    if ! zcd_until_applied route; then
        record route "run $1: zcd route" FAIL "see the output above"
        return 1
    fi
    local site="$SITE"
    if [ -z "$site" ]; then
        site="$(printf '%s\n' "$LAST_OUTPUT" | grep -oE 'https://[a-z0-9-]+\.web\.app' | head -n 1 |
            sed 's#https://##; s#\.web\.app##' || true)"
    fi
    BASE_URL="https://${site:-$PROJECT}.web.app$ROUTE_PATH"
    record route "run $1: zcd route" PASS "$BASE_URL/"
}

check_hosting() { # run
    local result cache
    if ! poll 10 serves_marker "$BASE_URL/" "$MARKER"; then
        record hosting-200 "run $1: 200 through Hosting" FAIL "$BASE_URL/ gave $(fetch "$BASE_URL/" | cut -d'|' -f1)"
        return 1
    fi
    result="$(fetch "$BASE_URL/")"
    cache="$(printf '%s' "$result" | cut -d'|' -f2)"
    record hosting-200 "run $1: 200 through Hosting" PASS "$BASE_URL/ (cache-control: $cache)"
    case "$RECIPE" in
        api-neon) check_api "$1" neon "SELECT 1 in Neon" ;;
        api-firestore) check_api "$1" firestore "a one-document query in Firestore" ;;
        api-postgres-micro) check_api "$1" postgres "SELECT 1 on the database VM" ;;
        *) check_static "$1" "$cache" ;;
    esac
}

check_static() { # run cache-control-of-the-page
    local result location cache="$2"
    case "$cache" in
        *public*) record cache-public "run $1: page cache header is public" PASS "$cache" ;;
        *) record cache-public "run $1: page cache header is public" FAIL "${cache:-none}" ;;
    esac
    if serves_marker "$BASE_URL/about/" "zcd-example-static-about"; then
        record second-page "run $1: second page under the prefix" PASS "$BASE_URL/about/"
    else
        record second-page "run $1: second page under the prefix" FAIL "$BASE_URL/about/"
    fi
    result="$(fetch "$BASE_URL")"
    location="$(printf '%s' "$result" | cut -d'|' -f3)"
    if [ "$(printf '%s' "$result" | cut -d'|' -f1)" = "301" ] && [ "$location" = "$ROUTE_PATH/" ]; then
        record prefix-redirect "run $1: prefix redirects to prefix/" PASS "Location: $location"
    else
        record prefix-redirect "run $1: prefix redirects to prefix/" FAIL "$result"
    fi
}

# The example's API through Hosting: /health, then one item created, read and deleted.
check_api() { # run id-prefix what-health-runs
    local result cache status id name
    # The first query may wait, for instance while Neon resumes a suspended compute.
    if poll 10 health_ok "$BASE_URL/health"; then
        record "$2-health" "run $1: /health 200 ($3)" PASS "$BASE_URL/health"
    else
        record "$2-health" "run $1: /health 200 ($3)" FAIL "$(fetch "$BASE_URL/health" | cut -d'|' -f1)"
        return 1
    fi
    result="$(fetch "$BASE_URL/health")"
    cache="$(printf '%s' "$result" | cut -d'|' -f2)"
    case "$cache" in
        *no-store*) record cache-no-store "run $1: API answers are no-store" PASS "$cache" ;;
        *) record cache-no-store "run $1: API answers are no-store" FAIL "${cache:-none}" ;;
    esac
    name="e2e-run-$1-$(now)"
    status="$(request POST "$BASE_URL/items" "{\"name\": \"$name\"}")"
    id="$(body_field id)"
    if [ "$status" != "201" ] || [ -z "$id" ]; then
        record crud "run $1: create, read and delete an item" FAIL "POST /items gave $status"
        return 1
    fi
    status="$(request GET "$BASE_URL/items/$id")"
    if [ "$status" != "200" ] || [ "$(body_field name)" != "$name" ]; then
        record crud "run $1: create, read and delete an item" FAIL "GET /items/$id gave $status"
        return 1
    fi
    status="$(request DELETE "$BASE_URL/items/$id")"
    if [ "$status" != "204" ]; then
        record crud "run $1: create, read and delete an item" FAIL "DELETE /items/$id gave $status"
        return 1
    fi
    status="$(request GET "$BASE_URL/items/$id")"
    if [ "$status" = "404" ]; then
        record crud "run $1: create, read and delete an item" PASS "item $id"
    else
        record crud "run $1: create, read and delete an item" FAIL "GET /items/$id after DELETE gave $status"
    fi
}

# The data setup of the recipe before its deploy: none for static.
setup_data() { # run
    case "$RECIPE" in
        api-neon) neon_link "$1" ;;
        api-firestore) firestore_init "$1" ;;
        api-postgres-micro) postgres_init "$1" ;;
        *) return 0 ;;
    esac
}

check_audit() { # run
    log "zcd audit"
    if (cd "$WORKDIR" && zcd_cmd audit); then
        record audit "run $1: zcd audit without findings" PASS "exit 0"
    else
        record audit "run $1: zcd audit without findings" FAIL "exit $?"
    fi
}

take_down() { # run
    local out status
    set +e
    if [ "$RECIPE" = "api-postgres-micro" ]; then
        # The test leaves nothing behind: the data disk goes too.
        log "zcd down $APP_NAME --confirm=$APP_NAME --delete-data=$APP_NAME"
        out="$(cd "$WORKDIR" && zcd_cmd down "$APP_NAME" "--confirm=$APP_NAME" "--delete-data=$APP_NAME" 2>&1)"
    else
        log "zcd down $APP_NAME --confirm=$APP_NAME"
        out="$(cd "$WORKDIR" && zcd_cmd down "$APP_NAME" "--confirm=$APP_NAME" 2>&1)"
    fi
    status=$?
    set -e
    printf '%s\n' "$out"
    if [ "$status" -ne 0 ]; then
        record down-asset-search "run $1: zcd down" FAIL "see the output above"
        return 1
    fi
    if [ "$RECIPE" = "api-neon" ]; then
        if printf '%s\n' "$out" | grep -qF 'never a Neon project'; then
            record down-neon-note "run $1: down says the Neon database stays" PASS "plan note"
        else
            record down-neon-note "run $1: down says the Neon database stays" FAIL "no such note"
        fi
        if gc secrets describe "$DB_SECRET" --project "$PROJECT" >/dev/null 2>&1; then
            record down-db-secret "run $1: database secret deleted" FAIL "$DB_SECRET still exists"
        else
            record down-db-secret "run $1: database secret deleted" PASS "$DB_SECRET"
        fi
        if gc iam service-accounts describe "$APP_ACCOUNT" --project "$PROJECT" >/dev/null 2>&1; then
            record down-app-account "run $1: the app's runtime account deleted" FAIL "$APP_ACCOUNT still exists"
        else
            record down-app-account "run $1: the app's runtime account deleted" PASS "$APP_ACCOUNT"
        fi
    fi
    if [ "$RECIPE" = "api-firestore" ]; then
        if printf '%s\n' "$out" | grep -qF 'and all its data stay'; then
            record down-data-note "run $1: down says the database and its data stay" PASS "plan note"
        else
            record down-data-note "run $1: down says the database and its data stay" FAIL "no such note"
        fi
        if gc iam service-accounts describe "$APP_ACCOUNT" --project "$PROJECT" >/dev/null 2>&1; then
            record down-app-account "run $1: the app's runtime account deleted" FAIL "$APP_ACCOUNT still exists"
        else
            record down-app-account "run $1: the app's runtime account deleted" PASS "$APP_ACCOUNT"
        fi
        case " $(datastore_members) " in
            *" serviceAccount:$APP_ACCOUNT "*) record down-data-role "run $1: the account's Firestore role removed" FAIL "$APP_ACCOUNT still listed" ;;
            *) record down-data-role "run $1: the account's Firestore role removed" PASS "$APP_ACCOUNT" ;;
        esac
        if [ -n "$(firestore_database)" ]; then
            record down-database-kept "run $1: the database stays" PASS "(default)"
        else
            record down-database-kept "run $1: the database stays" FAIL "(default) is gone"
        fi
    fi
    if [ "$RECIPE" = "api-postgres-micro" ]; then
        if [ -n "$(postgres_vm)" ]; then
            record down-vm "run $1: the database VM deleted" FAIL "zcd-pg-$APP_NAME-vm still exists"
        else
            record down-vm "run $1: the database VM deleted" PASS "zcd-pg-$APP_NAME-vm"
        fi
        if [ -n "$(postgres_disk)" ]; then
            record down-data-disk "run $1: the data disk deleted (--delete-data)" FAIL "zcd-pg-$APP_NAME-data still exists"
        else
            record down-data-disk "run $1: the data disk deleted (--delete-data)" PASS "zcd-pg-$APP_NAME-data"
        fi
        if gc secrets describe "$DB_SECRET" --project "$PROJECT" >/dev/null 2>&1; then
            record down-db-secret "run $1: database secret deleted" FAIL "$DB_SECRET still exists"
        else
            record down-db-secret "run $1: database secret deleted" PASS "$DB_SECRET"
        fi
        if gc iam service-accounts describe "$APP_ACCOUNT" --project "$PROJECT" >/dev/null 2>&1; then
            record down-app-account "run $1: the app's runtime account deleted" FAIL "$APP_ACCOUNT still exists"
        else
            record down-app-account "run $1: the app's runtime account deleted" PASS "$APP_ACCOUNT"
        fi
        if printf '%s\n' "$out" | grep -qF 'later: delete the subnet'; then
            record down-subnet "run $1: the zcd subnet deleted" SKIP \
                "Cloud Run still holds it: run zcd down $APP_NAME again in 1-2 h"
        elif gc compute networks subnets describe zcd-net-us-central1 --region "${PG_ZONE%-*}" \
            --project "$PROJECT" >/dev/null 2>&1; then
            record down-subnet "run $1: the zcd subnet deleted" FAIL \
                "zcd-net-us-central1 still exists (does another api-postgres-micro app use it?)"
        else
            record down-subnet "run $1: the zcd subnet deleted" PASS "zcd-net-us-central1"
        fi
    fi
    # Asset Search lags behind (about 45 s), so it is polled.
    if poll 15 nothing_labelled "labels.zcd-project=$APP_NAME"; then
        record down-asset-search "run $1: Asset Search empty after zcd down" PASS "labels.zcd-project=$APP_NAME"
    else
        record down-asset-search "run $1: Asset Search empty after zcd down" FAIL "$(labelled "labels.zcd-project=$APP_NAME" | tr '\n' ' ')"
    fi
    if app_services | grep -qx "$APP_NAME"; then
        record service-deleted "run $1: service deleted" FAIL "$APP_NAME still listed"
    else
        record service-deleted "run $1: service deleted" PASS "$APP_NAME"
    fi
    if [ -z "$BASE_URL" ]; then
        record hosting-gone "run $1: Hosting no longer serves the app" SKIP "no route was made"
    elif poll 10 not_serving "$BASE_URL/"; then
        record hosting-gone "run $1: Hosting no longer serves the app" PASS "$BASE_URL/ $(fetch "$BASE_URL/" | cut -d'|' -f1)"
    else
        record hosting-gone "run $1: Hosting no longer serves the app" FAIL "$BASE_URL/ still 200"
    fi
}

not_serving() { # url
    ! serves_marker "$1" "$MARKER"
}

check_cost() { # before after
    local grew limit
    grew="$(python3 -c 'import sys; from decimal import Decimal; print(int(Decimal(sys.argv[2]) > Decimal(sys.argv[1])))' "$1" "$2")"
    if [ "$grew" -eq 0 ]; then
        record cost "costAmount did not grow during the run" PASS "$1 -> $2"
    else
        record cost "costAmount did not grow during the run" FAIL "$1 -> $2"
    fi
    if [ -n "$COST_BASELINE" ]; then
        limit="$(python3 -c 'import sys; from decimal import Decimal; print(int(Decimal(sys.argv[2]) > Decimal(sys.argv[1])))' "$COST_BASELINE" "$2")"
        if [ "$limit" -eq 0 ]; then
            record cost-baseline "costAmount not above the baseline" PASS "baseline $COST_BASELINE, now $2"
        else
            record cost-baseline "costAmount not above the baseline" FAIL "baseline $COST_BASELINE, now $2"
        fi
    fi
}

confirm() {
    [ "$ASSUME_YES" -eq 1 ] && return 0
    [ -t 0 ] || die "not a terminal: pass --yes to run without confirmation"
    printf 'This deploys examples/%s into %s and deletes it again (%s run(s)).\n' \
        "$RECIPE" "$PROJECT" "$RUNS"
    if [ "$RECIPE" = "api-neon" ]; then
        printf 'It links the Neon project %s and adds and deletes rows in its table items.\n' \
            "$NEON_PROJECT"
    fi
    if [ "$RECIPE" = "api-firestore" ]; then
        printf 'It creates the Firestore (default) database of %s in the project region if there is\n' \
            "$PROJECT"
        printf 'none (its location can never change, and it stays after the run).\n'
    fi
    if [ "$RECIPE" = "api-postgres-micro" ]; then
        printf 'It creates the e2-micro VM zcd-pg-<name>-vm in %s, free only while it is the billing\n' \
            "$PG_ZONE"
        printf "account's one e2-micro, and deletes it again with its data disk.\n"
    fi
    printf 'Type the project id to continue: '
    local answer
    read -r answer
    [ "$answer" = "$PROJECT" ] || die "aborted"
}

cleanup() {
    if [ -n "$WORKDIR" ] && [ "$KEEP" -eq 0 ]; then
        rm -rf "$(dirname "$WORKDIR")"
    fi
}

summary() {
    local i failed=0
    printf '\n%-18s %-52s %-6s %s\n' "id" "check" "result" "details"
    printf '%-18s %-52s %-6s %s\n' "------------------" "----------------------------------------------------" "------" "-------"
    for i in "${!RESULT_IDS[@]}"; do
        printf '%-18s %-52s %-6s %s\n' "${RESULT_IDS[$i]}" "${RESULT_NAMES[$i]}" "${RESULT_STATUS[$i]}" "${RESULT_DETAILS[$i]}"
        [ "${RESULT_STATUS[$i]}" = "FAIL" ] && failed=1
    done
    return "$failed"
}

main() {
    local run cost_before cost_after
    precheck
    confirm
    trap cleanup EXIT
    cost_before="$(cost_amount)"
    log "costAmount before: $cost_before"
    for run in $(seq 1 "$RUNS"); do
        check_empty "$run" || break
        BASE_URL=""
        prepare_workdir
        if setup_data "$run"; then
            if deploy_and_route "$run"; then
                check_hosting "$run" || true
                check_audit "$run"
            fi
        fi
        # Always take the app down again, even after a failed check.
        take_down "$run" || true
        if [ "$KEEP" -eq 0 ]; then
            rm -rf "$(dirname "$WORKDIR")"
        fi
    done
    cost_after="$(cost_amount)"
    log "costAmount after: $cost_after"
    check_cost "$cost_before" "$cost_after"
    summary
}

main
