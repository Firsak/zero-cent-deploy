#!/usr/bin/env bash
# Local check of the SQL zcd uses for maintenance mode on Postgres, against a real server in
# docker. Never run by CI or scripts/check.sh: it pulls a public Postgres image from Docker Hub.
# It never talks to Google Cloud or GitHub.
#
# The scripts come from the snapshots the Rust tests check
# (crates/zcd-core/tests/snapshots/graduate_pg_sql__pg_*.snap), so this runs exactly what zcd
# would send. Each one runs as a role that is not a superuser, with psql -v ON_ERROR_STOP=1 -f,
# as the job does. Covered:
#   - survey: tables of an extension are marked, a table the role may not put a trigger on is
#     reported, names with spaces and quotes come back quoted;
#   - on: writes fail with SQLSTATE 25006 on ordinary, partitioned and leaf tables (INSERT,
#     UPDATE, DELETE, TRUNCATE), reads work, a second run changes nothing;
#   - the clean cut: on waits for a write transaction that is open and commits within the lock
#     timeout; a longer one makes it fail as busy and nothing is left behind;
#   - probes for on and off, and their failure in the other state;
#   - off: no table lock (a session idle in a transaction does not hold it up), writes work;
#   - drop: refused while on, busy while a reader holds a table, then done, then nothing to do;
#   - dump and restore with the filtered list (stopping at the first error): no maintenance
#     objects in the copy, a table whose name contains zcd_maintenance survives, rows and primary
#     keys match, constraints, indexes, functions, views, triggers and column defaults match (a
#     missing index shows), the role owns it all.
#
# Usage:
#   e2e/graduate-pg.sh [--image postgres:17-alpine]
# Needs bash and docker. Prints PASS or FAIL per check and exits non-zero when any failed.

set -euo pipefail

IMAGE=postgres:17-alpine
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
SNAPSHOTS="$REPO_ROOT/crates/zcd-core/tests/snapshots"
CONTAINER="zcd-graduate-pg-$$"
WORKDIR=""
FAILED=0

usage() {
    sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
    --image)
        IMAGE="$2"
        shift 2
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    *)
        echo "unknown argument: $1" >&2
        usage >&2
        exit 2
        ;;
    esac
done

cleanup() {
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    if [ -n "$WORKDIR" ]; then
        rm -rf "$WORKDIR"
    fi
}
trap cleanup EXIT

WORKDIR="$(mktemp -d)"

# The script inside a snapshot: everything after the second `---` line.
for name in survey on off probe_on probe_off drop verify restore_list_filter; do
    snap="$SNAPSHOTS/graduate_pg_sql__pg_$name.snap"
    if [ ! -f "$snap" ]; then
        echo "missing snapshot $snap: run cargo test -p zcd-core --test graduate_pg_sql" >&2
        exit 1
    fi
    awk 'seen >= 2 { print } /^---$/ { seen++ }' "$snap" >"$WORKDIR/$name.sql"
done
FILTER="$(cat "$WORKDIR/restore_list_filter.sql")"

pass() { printf 'PASS  %s\n' "$1"; }
fail() {
    printf 'FAIL  %s\n' "$1"
    if [ -n "${2:-}" ] && [ -f "$2" ]; then
        sed 's/^/      /' "$2"
    fi
    FAILED=1
}

# Runs a script file as the role `app` in a database; output in $WORKDIR/out, returns psql's code.
run_script() {
    local db="$1" script="$2"
    docker exec -i -e PGPASSWORD=pw "$CONTAINER" \
        psql -h localhost -U app -d "$db" -X -q -v ON_ERROR_STOP=1 -f - \
        <"$WORKDIR/$script.sql" >"$WORKDIR/out" 2>&1
}

# Runs one SQL command as `app`; output in $WORKDIR/out, returns psql's code.
run_sql() {
    local db="$1" sql="$2"
    docker exec -e PGPASSWORD=pw "$CONTAINER" \
        psql -h localhost -U app -d "$db" -X -q -At -v ON_ERROR_STOP=1 -c "$sql" \
        >"$WORKDIR/out" 2>&1
}

# A session of `app` in the background (a transaction left open meanwhile).
run_background() {
    local db="$1" sql="$2"
    docker exec -e PGPASSWORD=pw "$CONTAINER" \
        psql -h localhost -U app -d "$db" -X -q -c "$sql" >/dev/null 2>&1 &
}

expect_script() {
    local label="$1" db="$2" script="$3" pattern="$4"
    if run_script "$db" "$script" && grep -q -- "$pattern" "$WORKDIR/out"; then
        pass "$label"
    else
        fail "$label" "$WORKDIR/out"
    fi
}

expect_script_fails() {
    local label="$1" db="$2" script="$3" pattern="$4"
    if ! run_script "$db" "$script" && grep -q -- "$pattern" "$WORKDIR/out"; then
        pass "$label"
    else
        fail "$label" "$WORKDIR/out"
    fi
}

expect_write_refused() {
    local label="$1" db="$2" sql="$3"
    if ! run_sql "$db" "$sql" && grep -q 'writes are paused for maintenance' "$WORKDIR/out"; then
        pass "$label"
    else
        fail "$label" "$WORKDIR/out"
    fi
}

expect_sql() {
    local label="$1" db="$2" sql="$3" want="$4"
    if run_sql "$db" "$sql" && [ "$(cat "$WORKDIR/out")" = "$want" ]; then
        pass "$label"
    else
        fail "$label (want $want)" "$WORKDIR/out"
    fi
}

echo "starting $IMAGE"
docker run -d --rm --name "$CONTAINER" -e POSTGRES_PASSWORD=pw "$IMAGE" >/dev/null
for _ in $(seq 1 60); do
    if docker exec "$CONTAINER" pg_isready -h localhost -U postgres >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

# An extension with a table of its own, to see it skipped. Trusted, so the app's role creates it
# and owns it (as on Neon), and the restore can create it in the copy.
docker exec -u root "$CONTAINER" sh -c '
    dir="$(pg_config --sharedir)/extension"
    printf "%s\n" "comment = '\''zcd test extension'\''" "default_version = '\''1.0'\''" \
        "relocatable = false" "schema = public" "trusted = true" >"$dir/zcdtest.control"
    printf "%s\n" "CREATE TABLE zcdtest_data (id int PRIMARY KEY);" >"$dir/zcdtest--1.0.sql"'

docker exec -i "$CONTAINER" psql -q -U postgres -v ON_ERROR_STOP=1 >/dev/null <<'EOF'
CREATE ROLE app LOGIN PASSWORD 'pw';
CREATE ROLE other;
CREATE DATABASE appdb OWNER app;
CREATE DATABASE copydb OWNER app;
CREATE DATABASE refuseddb OWNER app;
\c appdb
SET ROLE app;
CREATE EXTENSION zcdtest;
RESET ROLE;
GRANT INSERT ON zcdtest_data TO app;
SET ROLE app;
CREATE TABLE users (id bigserial PRIMARY KEY, name text, born timestamptz);
CREATE SCHEMA "My Schema";
CREATE TABLE "My Schema"."Odd ""Name""" (k text, n int, PRIMARY KEY (k, n));
CREATE TABLE events (id int, at date, PRIMARY KEY (id, at)) PARTITION BY RANGE (at);
CREATE TABLE events_2026 PARTITION OF events FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');
CREATE TABLE zcd_maintenance_notes (id int);
CREATE TABLE nopk (v text);
ALTER TABLE users ADD CONSTRAINT users_name_short CHECK (length(name) < 100);
CREATE INDEX users_by_name ON users (name);
CREATE FUNCTION users_touch() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
CREATE TRIGGER users_touched AFTER UPDATE ON users FOR EACH ROW EXECUTE FUNCTION users_touch();
CREATE VIEW named_users AS SELECT id, name FROM users WHERE name IS NOT NULL;
INSERT INTO users (name, born) VALUES ('a', '2026-01-01 10:00+01'), ('b', NULL);
INSERT INTO "My Schema"."Odd ""Name""" VALUES ('x', 1), ('y', 2), ('Ä', 3);
INSERT INTO events VALUES (1, '2026-05-05');
INSERT INTO zcd_maintenance_notes VALUES (7);
INSERT INTO nopk VALUES ('q');
RESET ROLE;
CREATE TABLE theirs (id int);
ALTER TABLE theirs OWNER TO other;
GRANT SELECT, INSERT, UPDATE, DELETE, TRIGGER ON theirs TO app;
\c refuseddb
CREATE TABLE locked_out (id int);
ALTER TABLE locked_out OWNER TO other;
GRANT SELECT ON locked_out TO app;
EOF

echo "== survey"
expect_script "survey lists the app's tables" appdb survey '"kind" : "survey-done", "tables" : 8'
expect_script "survey marks the extension's table" appdb survey '"name" : "public.zcdtest_data", "partitioned" : false, "extension" : true'
expect_script "survey quotes odd names" appdb survey '"name" : "\\"My Schema\\".\\"Odd \\"\\"Name\\"\\"\\""'
expect_script "survey sees a partitioned table" appdb survey '"name" : "public.events", "partitioned" : true'
expect_script "survey reports a table without the trigger privilege" refuseddb survey '"name" : "public.locked_out", "partitioned" : false, "extension" : false, "owned" : false, "trigger" : false'
expect_script "off probe on a database never touched" appdb probe_off '"function" : "absent"'

echo "== on"
run_background appdb "BEGIN; INSERT INTO users (name) VALUES ('before the cut'); SELECT pg_sleep(2); COMMIT;"
sleep 0.5
expect_script "on waits for an open write transaction and goes on" appdb on '"kind" : "on-done", "tables" : 7'
wait
expect_sql "the write before the cut is kept" appdb "SELECT count(*) FROM users WHERE name = 'before the cut'" 1
expect_script "a second on changes nothing" appdb on '"kind" : "on-done", "tables" : 7'
expect_write_refused "insert refused" appdb "INSERT INTO users (name) VALUES ('x')"
expect_write_refused "update refused" appdb "UPDATE users SET name = 'y'"
expect_write_refused "delete refused" appdb "DELETE FROM users"
expect_write_refused "truncate refused" appdb "TRUNCATE nopk"
expect_write_refused "insert into a partitioned table refused" appdb "INSERT INTO events VALUES (2, '2026-06-06')"
expect_write_refused "insert into a leaf partition refused" appdb "INSERT INTO events_2026 VALUES (3, '2026-06-07')"
expect_write_refused "insert into an odd name refused" appdb "INSERT INTO \"My Schema\".\"Odd \"\"Name\"\"\" VALUES ('z', 9)"
expect_sql "reads work" appdb "SELECT count(*) FROM users" 3
expect_sql "the extension's table is not covered" appdb "BEGIN; INSERT INTO zcdtest_data VALUES (1); ROLLBACK; SELECT 'written'" written
expect_script "probe for on" appdb probe_on '"blocked" : 7, "denied" : 0, "missing_triggers" : 0, "function" : "on"'
expect_script_fails "probe for off fails while on" appdb probe_off 'zcd-pg probe:'
expect_script_fails "drop refused while on" appdb drop 'zcd-pg refused:'

echo "== the copy"
if docker exec -e PGPASSWORD=pw "$CONTAINER" sh -c "
    pg_dump -h localhost -U app -d appdb -Fc -f /tmp/app.dump &&
    pg_restore -l /tmp/app.dump | $FILTER >/tmp/app.list &&
    pg_restore -h localhost -U app -d copydb -L /tmp/app.list --no-owner --no-acl --role=app --exit-on-error /tmp/app.dump" \
    >"$WORKDIR/out" 2>&1; then
    pass "dump and restore with the filtered list"
else
    fail "dump and restore with the filtered list" "$WORKDIR/out"
fi
for side in old:appdb new:copydb; do
    if run_script "${side#*:}" verify; then
        cp "$WORKDIR/out" "$WORKDIR/verify-${side%%:*}"
    else
        fail "verify the ${side%%:*} database" "$WORKDIR/out"
        : >"$WORKDIR/verify-${side%%:*}"
    fi
done
if grep -q '"maintenance_objects" : 0' "$WORKDIR/verify-new"; then
    pass "no maintenance objects in the copy"
else
    fail "no maintenance objects in the copy" "$WORKDIR/verify-new"
fi
# Rows and primary keys per table, without the owner (the old database has a table of another
# role; in the copy the app's role owns everything).
rows_and_keys() { sed -n 's/.*"name" : \(.*\), "rows" : \([0-9]*\), "pk_md5" : \([^,]*\),.*/\1 \2 \3/p' "$1" | LC_ALL=C sort; }
if [ -n "$(rows_and_keys "$WORKDIR/verify-old")" ] &&
    [ "$(rows_and_keys "$WORKDIR/verify-old")" = "$(rows_and_keys "$WORKDIR/verify-new")" ]; then
    pass "rows and primary keys match"
else
    fail "rows and primary keys match" "$WORKDIR/verify-new"
fi
if grep '"kind" : "verify-table"' "$WORKDIR/verify-new" | grep -vq '"owner" : true, "privileges" : true'; then
    fail "the app's role owns every table of the copy" "$WORKDIR/verify-new"
else
    pass "the app's role owns every table of the copy"
fi
if grep -q '"name" : "public.users_id_seq", "owner" : true, "usage" : true, "last_value" : 3' "$WORKDIR/verify-new"; then
    pass "the sequence came along with its value"
else
    fail "the sequence came along with its value" "$WORKDIR/verify-new"
fi
catalog_of() { grep '"kind" : "verify-catalog"' "$1" | sed 's/^.*zcd-pg //'; }
if [ -n "$(catalog_of "$WORKDIR/verify-old")" ] &&
    [ "$(catalog_of "$WORKDIR/verify-old")" = "$(catalog_of "$WORKDIR/verify-new")" ] &&
    catalog_of "$WORKDIR/verify-new" | grep -q '"constraints" : "[1-9][0-9]* [0-9a-f]\{32\}"'; then
    pass "constraints, indexes, functions, views, triggers and defaults match"
else
    fail "constraints, indexes, functions, views, triggers and defaults match" "$WORKDIR/verify-new"
fi
if run_sql copydb "DROP INDEX users_by_name" && run_script copydb verify &&
    [ "$(catalog_of "$WORKDIR/out")" != "$(catalog_of "$WORKDIR/verify-old")" ]; then
    pass "a missing index shows in the catalog digest"
else
    fail "a missing index shows in the catalog digest" "$WORKDIR/out"
fi
run_sql copydb "CREATE INDEX users_by_name ON users (name)" || fail "the index is back" "$WORKDIR/out"
expect_sql "the table named like zcd's schema survived" copydb "SELECT count(*) FROM zcd_maintenance_notes" 1
expect_sql "the copy takes writes" copydb "INSERT INTO users (name) VALUES ('new') RETURNING id" 4
expect_script "on in the copy" copydb on '"kind" : "on-done", "tables" : 7'
expect_script "probe for on in the copy" copydb probe_on '"function" : "on"'

echo "== off and drop"
run_background appdb "BEGIN; SELECT count(*) FROM users; SELECT pg_sleep(4); COMMIT;"
sleep 0.5
started=$(date +%s)
expect_script "off with a session idle in a transaction" appdb off '"kind" : "off-done", "schema" : true'
if [ $(($(date +%s) - started)) -le 2 ]; then
    pass "off took no table lock"
else
    fail "off took no table lock"
fi
expect_sql "writes work after off" appdb "BEGIN; INSERT INTO users (name) VALUES ('after'); ROLLBACK; SELECT 'written'" written
expect_script "probe for off" appdb probe_off '"blocked" : 0, "denied" : 0, "missing_triggers" : 0, "function" : "off"'
expect_script_fails "probe for on fails while off" appdb probe_on 'zcd-pg probe:'
run_background appdb "BEGIN; SELECT count(*) FROM users; SELECT pg_sleep(4); COMMIT;"
sleep 0.5
expect_script_fails "drop is busy while a reader holds a table" appdb drop 'zcd-pg busy:'
wait
expect_script "probe for off after the busy drop" appdb probe_off '"function" : "off"'
expect_script "drop" appdb drop '"kind" : "drop-done", "dropped" : true'
expect_script "a second drop has nothing to do" appdb drop '"kind" : "drop-done", "dropped" : false'
expect_script "probe for off after the drop" appdb probe_off '"missing_triggers" : 7, "function" : "absent"'

echo "== busy on"
run_background appdb "BEGIN; INSERT INTO users (name) VALUES ('long'); SELECT pg_sleep(9); ROLLBACK;"
sleep 0.5
expect_script_fails "on is busy behind a long write transaction" appdb on 'zcd-pg busy:'
expect_script "nothing was left behind" appdb probe_off '"function" : "absent"'
wait

if [ "$FAILED" -ne 0 ]; then
    echo "some checks failed"
    exit 1
fi
echo "all checks passed"
