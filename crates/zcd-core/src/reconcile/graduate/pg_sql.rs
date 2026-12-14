//! The SQL of maintenance mode for Postgres (Neon, `api-postgres-micro`, Cloud SQL), and the
//! reading of what the scripts print.
//!
//! Writes are refused by statement-level triggers, not by a read-only role setting: the Neon
//! pooler sets `default_transaction_read_only` itself on every session, and revoking rights from
//! the owner does not work (the owner role inherits `pg_write_all_data` there). Each table of the
//! app gets `zcd_maintenance_block` (`BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE … FOR EACH
//! STATEMENT`), which calls `zcd_maintenance.block()`:
//!
//! * [`on_script`]: one transaction that locks every table with a single `LOCK TABLE … IN SHARE
//!   ROW EXCLUSIVE MODE` (it waits for the write transactions already open, under a 5 s lock and
//!   statement timeout), then gives the function its "on" body (`RAISE … 25006`) and adds the
//!   missing triggers. A timeout or a deadlock rolls everything back; [`run_with_retries`] runs
//!   the whole transaction again ([`ON_RETRY`]);
//! * [`off_script`]: the function gets its "off" body (`RETURN NULL`) with `CREATE OR REPLACE`,
//!   no table lock; the triggers stay, harmless, until [`drop_script`] drops the schema later
//!   (that takes an `ACCESS EXCLUSIVE` lock on every table, under a 2 s lock timeout);
//! * [`probe_script`]: a write probe in a rolled-back transaction (`DELETE … WHERE false` on
//!   every table, each in its own block catching SQLSTATE 25006) plus the catalog (every trigger
//!   enabled, the body of the function);
//! * [`survey_script`] lists the tables before a plan (tables of extensions are skipped with a
//!   warning, a table the app's role may not put a trigger on refuses the plan) and
//!   [`verify_script`] reads what a copy is compared by (rows, a digest of the primary keys,
//!   owners and privileges, sequences);
//! * [`restore_list_filter`] drops zcd's own objects from a `pg_restore -l` list, so the copy
//!   starts without them.
//!
//! The state of a database ([`ReadOnlyState`]) is told by the sha256 of the function's source
//! (`pg_proc.prosrc`): [`ON_BODY`], [`OFF_BODY`] or no function, never by the triggers alone.
//!
//! The scripts take no input: every table name is read from the catalog inside the database and
//! reaches dynamic SQL only as a `regclass` (`format('%s', …)` prints it quoted) or through
//! `format('%I', …)`. They run as the app's role with `psql -v ON_ERROR_STOP=1 -f`; each prints
//! its findings as `NOTICE` lines `zcd-pg {json}`, which [`parse_lines`] reads back from the job
//! log.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::time::Duration;

use serde::Deserialize;

use super::progress::{ProbeRecord, ReadOnlyState};
use crate::ks_state::Timestamp;
use crate::plan::sha256_hex;
use crate::ports::PortError;
use crate::reconcile::Pause;

/// The schema that holds zcd's function.
pub const SCHEMA: &str = "zcd_maintenance";
/// The name of zcd's trigger on every table.
pub const TRIGGER: &str = "zcd_maintenance_block";
/// The source of `zcd_maintenance.block()` while writes are refused.
pub const ON_BODY: &str =
    "BEGIN RAISE EXCEPTION 'writes are paused for maintenance' USING ERRCODE = '25006'; END";
/// The source of `zcd_maintenance.block()` once writes work again (a statement-level trigger
/// ignores the result).
pub const OFF_BODY: &str = "BEGIN RETURN NULL; END";
/// Every line a script prints for zcd starts with this (after psql's own prefix).
pub const MARKER: &str = "zcd-pg ";
/// The lock (and statement) timeout of the `LOCK TABLE` that turns maintenance mode on.
pub const ON_LOCK_TIMEOUT: &str = "5s";
/// The lock timeout of the schema drop.
pub const DROP_LOCK_TIMEOUT: &str = "2s";
/// The statement timeout of the schema drop: each table waits at most the lock timeout, and the
/// tables it already holds block the app's readers meanwhile, so the whole drop is capped too.
pub const DROP_STATEMENT_TIMEOUT: &str = "5s";

/// What a retried script does on a busy database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Runs after the first one.
    pub retries: u32,
    /// The wait before each of them.
    pub delay: Duration,
    /// What holds the script up, for the error after the last run.
    pub busy: &'static str,
}

/// Turning maintenance mode on: the first attempt and up to six more, 10 s apart; then the
/// stage stops (a long write transaction holds a table).
pub const ON_RETRY: RetryPolicy = RetryPolicy {
    retries: 6,
    delay: Duration::from_secs(10),
    busy: "a long write transaction kept a table locked",
};

/// Dropping the schema: a few tries, then the drop waits for the next stage (until then the
/// triggers with the "off" body are harmless).
pub const DROP_RETRY: RetryPolicy = RetryPolicy {
    retries: 3,
    delay: Duration::from_secs(10),
    busy: "a long transaction kept a table locked",
};

/// sha256 (hex) of [`ON_BODY`].
pub fn on_body_sha256() -> String {
    sha256_hex(ON_BODY.as_bytes())
}

/// sha256 (hex) of [`OFF_BODY`].
pub fn off_body_sha256() -> String {
    sha256_hex(OFF_BODY.as_bytes())
}

/// What a probe expects of a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Writes are refused.
    On,
    /// Writes work.
    Off,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

/// The app's tables: ordinary and partitioned tables (leaf partitions are ordinary tables and
/// get a trigger of their own) outside the system schemas and zcd's schema, without the tables
/// of extensions. Ordered by oid, the order the single `LOCK TABLE` takes them in.
const TABLES: &str = "SELECT c.oid::pg_catalog.regclass
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind IN ('r', 'p')
       AND n.nspname !~ '^pg_'
       AND n.nspname NOT IN ('information_schema', 'zcd_maintenance')
       AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                        WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
                          AND d.objid = c.oid AND d.deptype = 'e')
     ORDER BY c.oid";

/// The settings every script starts its transaction with: names print schema-qualified (only
/// `pg_catalog` on the path), notices reach the log, and the text form of values does not
/// depend on the server's settings (the digests of two databases are compared).
const SETTINGS: &str = "SET LOCAL search_path = pg_catalog;
SET LOCAL client_min_messages = notice;
SET LOCAL TimeZone = 'UTC';
SET LOCAL DateStyle = 'ISO, YMD';
SET LOCAL IntervalStyle = 'postgres';
SET LOCAL extra_float_digits = 3;
SET LOCAL bytea_output = 'hex';
";

/// `on`, `off`, `other` (a body zcd did not write) or `absent` (no function).
fn function_state_query() -> String {
    format!(
        "SELECT coalesce((
        SELECT CASE encode(sha256(convert_to(p.prosrc, 'UTF8')), 'hex')
                 WHEN '{on}' THEN 'on'
                 WHEN '{off}' THEN 'off'
                 ELSE 'other' END
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'zcd_maintenance' AND p.proname = 'block' AND p.pronargs = 0),
        'absent')",
        on = on_body_sha256(),
        off = off_body_sha256(),
    )
}

/// Objects in zcd's schema zcd did not make: relations, types, other functions, and triggers
/// under another name that call zcd's function. `DROP SCHEMA … CASCADE` would drop them.
const FOREIGN_OBJECTS: &str = "SELECT coalesce((
        SELECT (SELECT count(*) FROM pg_catalog.pg_class c WHERE c.relnamespace = n.oid)
             + (SELECT count(*) FROM pg_catalog.pg_type t WHERE t.typnamespace = n.oid)
             + (SELECT count(*) FROM pg_catalog.pg_proc p
                 WHERE p.pronamespace = n.oid AND NOT (p.proname = 'block' AND p.pronargs = 0))
             + (SELECT count(*) FROM pg_catalog.pg_trigger tg
                  JOIN pg_catalog.pg_proc p ON p.oid = tg.tgfoid
                 WHERE p.pronamespace = n.oid AND tg.tgname <> 'zcd_maintenance_block')
          FROM pg_catalog.pg_namespace n WHERE n.nspname = 'zcd_maintenance'), 0)";

/// `CREATE OR REPLACE FUNCTION` with `body` as the exact source.
fn create_function(body: &str) -> String {
    format!(
        "CREATE OR REPLACE FUNCTION zcd_maintenance.block() RETURNS trigger LANGUAGE plpgsql AS \
         $body${body}$body$"
    )
}

/// Lists the tables and zcd's schema before a plan ([`Survey`]). Changes nothing.
pub fn survey_script() -> String {
    let mut sql = String::from("-- zcd: the tables maintenance mode covers (changes nothing)\n");
    sql.push_str("BEGIN READ ONLY;\n");
    sql.push_str(SETTINGS);
    sql.push_str(&format!(
        "DO $zcd$
DECLARE
  r record;
  tables int := 0;
  fn text;
  foreign_objects bigint;
BEGIN
  FOR r IN
    SELECT c.oid::pg_catalog.regclass AS t,
           c.relkind = 'p' AS partitioned,
           EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                    WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
                      AND d.objid = c.oid AND d.deptype = 'e') AS extension,
           pg_has_role(c.relowner, 'MEMBER') AS owned,
           has_table_privilege(c.oid, 'TRIGGER') AS can_trigger
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind IN ('r', 'p')
       AND n.nspname !~ '^pg_'
       AND n.nspname NOT IN ('information_schema', 'zcd_maintenance')
     ORDER BY c.oid
  LOOP
    tables := tables + 1;
    RAISE NOTICE 'zcd-pg %', json_build_object('kind', 'survey-table', 'name', r.t::text,
      'partitioned', r.partitioned, 'extension', r.extension, 'owned', r.owned,
      'trigger', r.can_trigger);
  END LOOP;
  {function_state} INTO fn;
  {FOREIGN_OBJECTS} INTO foreign_objects;
  RAISE NOTICE 'zcd-pg %', json_build_object('kind', 'survey-done', 'tables', tables,
    'schema', to_regnamespace('zcd_maintenance') IS NOT NULL, 'function', fn,
    'foreign_objects', foreign_objects,
    'server_version_num', current_setting('server_version_num')::int,
    'database_bytes', pg_database_size(current_database()));
END $zcd$;
ROLLBACK;
",
        function_state = function_state_query(),
    ));
    sql
}

/// Turns maintenance mode on: one transaction, one `LOCK TABLE` of all tables (the clean cut:
/// at `COMMIT` every write begun before has finished, every later one fails with 25006), the
/// "on" body, the missing triggers (and a disabled one enabled again). Run again on a database
/// already on, it adds only what is missing.
pub fn on_script() -> String {
    let mut sql = String::from(
        "-- zcd: maintenance mode on (writes fail with SQLSTATE 25006 until it is turned off)\n",
    );
    sql.push_str("BEGIN;\n");
    sql.push_str(SETTINGS);
    sql.push_str(&format!(
        "SET LOCAL lock_timeout = '{ON_LOCK_TIMEOUT}';
SET LOCAL statement_timeout = '{ON_LOCK_TIMEOUT}';
DO $zcd$
DECLARE
  tables text;
BEGIN
  SELECT string_agg(t::text, ', ' ORDER BY t::oid) INTO tables FROM ({TABLES}) AS list(t);
  IF tables IS NOT NULL THEN
    EXECUTE 'LOCK TABLE ' || tables || ' IN SHARE ROW EXCLUSIVE MODE';
  END IF;
EXCEPTION
  WHEN lock_not_available OR query_canceled OR deadlock_detected THEN
    RAISE EXCEPTION 'zcd-pg busy: %', SQLERRM;
END $zcd$;
SET LOCAL statement_timeout = 0;
CREATE SCHEMA IF NOT EXISTS zcd_maintenance;
{function};
DO $zcd$
DECLARE
  t regclass;
  tables int := 0;
BEGIN
  FOR t IN {TABLES} LOOP
    tables := tables + 1;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger
                    WHERE tgrelid = t AND tgname = 'zcd_maintenance_block') THEN
      EXECUTE format('CREATE TRIGGER zcd_maintenance_block'
        ' BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON %s'
        ' FOR EACH STATEMENT EXECUTE FUNCTION zcd_maintenance.block()', t);
    ELSIF EXISTS (SELECT 1 FROM pg_catalog.pg_trigger
                   WHERE tgrelid = t AND tgname = 'zcd_maintenance_block' AND tgenabled <> 'O') THEN
      EXECUTE format('ALTER TABLE %s ENABLE TRIGGER zcd_maintenance_block', t);
    END IF;
  END LOOP;
  RAISE NOTICE 'zcd-pg %', json_build_object('kind', 'on-done', 'tables', tables);
END $zcd$;
COMMIT;
",
        function = create_function(ON_BODY),
    ));
    sql
}

/// Turns maintenance mode off: the "off" body, without a table lock (sessions idle in a
/// transaction do not hold it up). Without zcd's schema there is nothing to do.
pub fn off_script() -> String {
    let mut sql = String::from("-- zcd: maintenance mode off (writes work again)\n");
    sql.push_str("BEGIN;\n");
    sql.push_str(SETTINGS);
    sql.push_str(&format!(
        "SET LOCAL lock_timeout = '{ON_LOCK_TIMEOUT}';
DO $zcd$
BEGIN
  IF to_regnamespace('zcd_maintenance') IS NOT NULL THEN
    EXECUTE $q${function}$q$;
  END IF;
  RAISE NOTICE 'zcd-pg %', json_build_object('kind', 'off-done',
    'schema', to_regnamespace('zcd_maintenance') IS NOT NULL);
END $zcd$;
COMMIT;
",
        function = create_function(OFF_BODY),
    ));
    sql
}

/// The write probe, in a transaction that is rolled back: `DELETE … WHERE false` changes no
/// row, but a statement-level trigger fires on it all the same. Prints what it saw
/// ([`ProbeReport`]) and fails when that is not `expect`.
///
/// It runs through the host the app uses (for Neon usually the pooler): the probe is what the
/// app would see.
pub fn probe_script(expect: Mode) -> String {
    let check = match expect {
        Mode::On => "fn = 'on' AND missing = 0 AND blocked = total - denied",
        Mode::Off => "blocked = 0 AND fn IN ('off', 'absent')",
    };
    let mut sql = format!(
        "-- zcd: write probe, expects maintenance mode {} (changes nothing)\n",
        expect.as_str()
    );
    sql.push_str("BEGIN;\n");
    sql.push_str(SETTINGS);
    sql.push_str(&format!(
        "SET LOCAL lock_timeout = '{ON_LOCK_TIMEOUT}';
DO $zcd$
DECLARE
  t regclass;
  total int := 0;
  blocked int := 0;
  denied int := 0;
  missing int := 0;
  fn text;
BEGIN
  FOR t IN {TABLES} LOOP
    total := total + 1;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger
                    WHERE tgrelid = t AND tgname = 'zcd_maintenance_block' AND tgenabled = 'O') THEN
      missing := missing + 1;
    END IF;
    BEGIN
      EXECUTE format('DELETE FROM %s WHERE false', t);
    EXCEPTION
      WHEN SQLSTATE '25006' THEN blocked := blocked + 1;
      WHEN insufficient_privilege THEN denied := denied + 1;
    END;
  END LOOP;
  {function_state} INTO fn;
  RAISE NOTICE 'zcd-pg %', json_build_object('kind', 'probe', 'expect', '{expect}',
    'tables', total, 'blocked', blocked, 'denied', denied, 'missing_triggers', missing,
    'function', fn);
  IF NOT ({check}) THEN
    RAISE EXCEPTION 'zcd-pg probe: % of % tables refused a write, % without an enabled trigger, function %; expected maintenance mode {expect}',
      blocked, total, missing, fn;
  END IF;
END $zcd$;
ROLLBACK;
",
        function_state = function_state_query(),
        expect = expect.as_str(),
    ));
    sql
}

/// Drops zcd's schema with its triggers. Refused while the function still has the "on" body or
/// a body zcd did not write, and when the schema holds anything zcd did not make. A lock
/// timeout fails it as busy ([`DROP_RETRY`]).
pub fn drop_script() -> String {
    let mut sql = String::from("-- zcd: drop the maintenance schema and its triggers\n");
    sql.push_str("BEGIN;\n");
    sql.push_str(SETTINGS);
    sql.push_str(&format!(
        "SET LOCAL lock_timeout = '{DROP_LOCK_TIMEOUT}';
SET LOCAL statement_timeout = '{DROP_STATEMENT_TIMEOUT}';
DO $zcd$
DECLARE
  fn text;
  foreign_objects bigint;
BEGIN
  IF to_regnamespace('zcd_maintenance') IS NULL THEN
    RAISE NOTICE 'zcd-pg %', json_build_object('kind', 'drop-done', 'dropped', false);
    RETURN;
  END IF;
  {function_state} INTO fn;
  IF fn NOT IN ('off', 'absent') THEN
    RAISE EXCEPTION 'zcd-pg refused: the maintenance function is %, not off: turn maintenance mode off first', fn;
  END IF;
  {FOREIGN_OBJECTS} INTO foreign_objects;
  IF foreign_objects > 0 THEN
    RAISE EXCEPTION 'zcd-pg refused: schema zcd_maintenance holds % objects zcd did not create', foreign_objects;
  END IF;
  BEGIN
    DROP SCHEMA zcd_maintenance CASCADE;
  EXCEPTION
    WHEN lock_not_available OR query_canceled OR deadlock_detected THEN
      RAISE EXCEPTION 'zcd-pg busy: %', SQLERRM;
  END;
  RAISE NOTICE 'zcd-pg %', json_build_object('kind', 'drop-done', 'dropped', true);
END $zcd$;
COMMIT;
",
        function_state = function_state_query(),
    ));
    sql
}

/// Reads what a copy is checked by, in one read-only snapshot ([`VerifyReport`]): per table the
/// rows and an md5 over its primary keys in text form, sorted bytewise (the same in any two
/// databases, whatever their collation); the owner and the privileges of the app's role on each
/// table, sequence and schema; the sequences' values; zcd's own objects. Changes nothing.
pub fn verify_script() -> String {
    let mut sql = String::from("-- zcd: what a copy is compared by (changes nothing)\n");
    sql.push_str("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n");
    sql.push_str(SETTINGS);
    sql.push_str(&format!(
        "DO $zcd$
DECLARE
  t regclass;
  r record;
  n_rows bigint;
  cols text;
  digest text;
  me oid := (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user);
  tables int := 0;
  seq_value bigint;
  seq_called boolean;
BEGIN
  FOR t IN {TABLES} LOOP
    tables := tables + 1;
    EXECUTE format('SELECT count(*) FROM ONLY %s', t) INTO n_rows;
    SELECT string_agg(format('%I', a.attname), ', ' ORDER BY k.ord) INTO cols
      FROM pg_catalog.pg_index i
     CROSS JOIN LATERAL unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
      JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
     WHERE i.indrelid = t AND i.indisprimary;
    digest := NULL;
    IF cols IS NOT NULL THEN
      EXECUTE format('SELECT md5(coalesce(string_agg(k, E''\\n'' ORDER BY k COLLATE \"C\"), ''''))'
        ' FROM (SELECT ROW(%s)::text AS k FROM ONLY %s) AS keys', cols, t) INTO digest;
    END IF;
    RAISE NOTICE 'zcd-pg %', json_build_object('kind', 'verify-table', 'name', t::text,
      'rows', n_rows, 'pk_md5', digest,
      'owner', (SELECT relowner FROM pg_catalog.pg_class WHERE oid = t) = me,
      'privileges', has_table_privilege(t, 'SELECT') AND has_table_privilege(t, 'INSERT')
        AND has_table_privilege(t, 'UPDATE') AND has_table_privilege(t, 'DELETE'));
  END LOOP;
  FOR r IN
    SELECT c.oid::pg_catalog.regclass AS s, c.relowner = me AS owner,
           has_sequence_privilege(c.oid, 'USAGE') AS usage
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind = 'S'
       AND n.nspname !~ '^pg_'
       AND n.nspname NOT IN ('information_schema', 'zcd_maintenance')
       AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                        WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
                          AND d.objid = c.oid AND d.deptype = 'e')
     ORDER BY c.oid
  LOOP
    seq_value := NULL;
    seq_called := NULL;
    IF has_sequence_privilege(r.s, 'SELECT') THEN
      EXECUTE format('SELECT last_value, is_called FROM %s', r.s) INTO seq_value, seq_called;
    END IF;
    RAISE NOTICE 'zcd-pg %', json_build_object('kind', 'verify-sequence', 'name', r.s::text,
      'owner', r.owner, 'usage', r.usage, 'last_value', seq_value, 'is_called', seq_called);
  END LOOP;
  FOR r IN
    SELECT n.nspname AS name, has_schema_privilege(n.oid, 'USAGE') AS usage,
           has_schema_privilege(n.oid, 'CREATE') AS can_create
      FROM pg_catalog.pg_namespace n
     WHERE n.nspname !~ '^pg_'
       AND n.nspname NOT IN ('information_schema', 'zcd_maintenance')
       AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                        WHERE d.classid = 'pg_catalog.pg_namespace'::pg_catalog.regclass
                          AND d.objid = n.oid AND d.deptype = 'e')
     ORDER BY n.nspname
  LOOP
    RAISE NOTICE 'zcd-pg %', json_build_object('kind', 'verify-schema', 'name', r.name,
      'usage', r.usage, 'create', r.can_create);
  END LOOP;
  RAISE NOTICE 'zcd-pg %', json_build_object('kind', 'verify-catalog',
    'constraints', {constraints},
    'indexes', {indexes},
    'functions', {functions},
    'views', {views},
    'triggers', {triggers},
    'defaults', {defaults});
  RAISE NOTICE 'zcd-pg %', json_build_object('kind', 'verify-done', 'tables', tables,
    'maintenance_objects',
      (SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspname = 'zcd_maintenance')
      + (SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgname = 'zcd_maintenance_block'));
END $zcd$;
ROLLBACK;
",
        constraints = catalog_digest(&format!(
            "SELECT format('%s %s %s', c.conrelid::pg_catalog.regclass, c.conname,
                           pg_catalog.pg_get_constraintdef(c.oid))
       FROM pg_catalog.pg_constraint c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.connamespace
      WHERE {OWN_NAMESPACE} AND {}",
            not_extension_member("pg_constraint", "c.oid")
        )),
        indexes = catalog_digest(&format!(
            "SELECT pg_catalog.pg_get_indexdef(i.indexrelid)
       FROM pg_catalog.pg_index i
       JOIN pg_catalog.pg_class c ON c.oid = i.indrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE {OWN_NAMESPACE} AND {}",
            not_extension_member("pg_class", "c.oid")
        )),
        functions = catalog_digest(&format!(
            "SELECT format('%s %s %s %s %s', p.oid::pg_catalog.regprocedure, p.prokind,
                           pg_catalog.pg_get_function_result(p.oid), p.prosecdef,
                           md5(coalesce(p.prosrc, '')))
       FROM pg_catalog.pg_proc p
       JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
      WHERE {OWN_NAMESPACE} AND {}",
            not_extension_member("pg_proc", "p.oid")
        )),
        views = catalog_digest(&format!(
            "SELECT format('%s %s %s', c.oid::pg_catalog.regclass, c.relkind,
                           (SELECT string_agg(format('%I %s', a.attname,
                                                     format_type(a.atttypid, a.atttypmod)),
                                              ', ' ORDER BY a.attnum)
                              FROM pg_catalog.pg_attribute a
                             WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped))
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE c.relkind IN ('v', 'm') AND {OWN_NAMESPACE} AND {}",
            not_extension_member("pg_class", "c.oid")
        )),
        triggers = catalog_digest(&format!(
            "SELECT format('%s %s %s %s %s', t.tgrelid::pg_catalog.regclass, t.tgname, t.tgtype,
                           t.tgenabled, t.tgfoid::pg_catalog.regprocedure)
       FROM pg_catalog.pg_trigger t
       JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE NOT t.tgisinternal AND t.tgname <> 'zcd_maintenance_block'
        AND {OWN_NAMESPACE} AND {}",
            not_extension_member("pg_class", "c.oid")
        )),
        defaults = catalog_digest(&format!(
            "SELECT format('%s %I %s', d.adrelid::pg_catalog.regclass, a.attname,
                           pg_catalog.pg_get_expr(d.adbin, d.adrelid))
       FROM pg_catalog.pg_attrdef d
       JOIN pg_catalog.pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
       JOIN pg_catalog.pg_class c ON c.oid = d.adrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE {OWN_NAMESPACE} AND {}",
            not_extension_member("pg_class", "c.oid")
        )),
    ));
    sql
}

/// The schemas of the app (`n`): not the system's, not zcd's.
const OWN_NAMESPACE: &str =
    "n.nspname !~ '^pg_' AND n.nspname NOT IN ('information_schema', 'zcd_maintenance')";

/// `oid` (an object of system catalog `catalog`) does not belong to an extension.
fn not_extension_member(catalog: &str, oid: &str) -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                       WHERE d.classid = 'pg_catalog.{catalog}'::pg_catalog.regclass
                         AND d.objid = {oid} AND d.deptype = 'e')"
    )
}

/// `<count> <md5>` over the lines `query` returns, sorted bytewise (one text column).
fn catalog_digest(query: &str) -> String {
    format!(
        "(SELECT count(*) || ' ' || md5(coalesce(string_agg(x, E'\\n' ORDER BY x COLLATE \"C\"), ''))
       FROM ({query}) AS l(x))"
    )
}

/// Extended regular expression of the `pg_restore -l` entries zcd made: its schema, its
/// function and its triggers. Matched against whole entries (`<id>; <oid> <oid> <type>
/// <schema> <name> <owner>`), so a table of the app whose name only contains
/// `zcd_maintenance` stays in the list.
pub const RESTORE_LIST_EXCLUDE: &str = "^[0-9]+; [0-9]+ [0-9]+ (SCHEMA - zcd_maintenance|FUNCTION zcd_maintenance block\\(\\)|TRIGGER .+ zcd_maintenance_block) [^ ]+$";

/// The shell filter of a `pg_restore -l` list without zcd's objects, for a pipeline: `pg_restore
/// -l dump | <filter> > list`, then `pg_restore -L list --no-owner --no-acl --role=<app>`.
/// The copy then has no maintenance triggers; zcd adds them itself when the new database must
/// refuse writes. (The list always keeps its `;` header lines, so `grep` finds lines to print.)
pub fn restore_list_filter() -> String {
    format!("grep -Ev '{RESTORE_LIST_EXCLUDE}'")
}

/// One finding a script printed (`zcd-pg {json}`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Line {
    SurveyTable {
        name: String,
        partitioned: bool,
        extension: bool,
        owned: bool,
        trigger: bool,
    },
    SurveyDone {
        tables: u64,
        schema: bool,
        function: FunctionState,
        foreign_objects: u64,
        server_version_num: u32,
        database_bytes: u64,
    },
    OnDone {
        tables: u64,
    },
    OffDone {
        schema: bool,
    },
    Probe {
        expect: String,
        tables: u64,
        blocked: u64,
        denied: u64,
        missing_triggers: u64,
        function: FunctionState,
    },
    DropDone {
        dropped: bool,
    },
    VerifyTable {
        name: String,
        rows: u64,
        pk_md5: Option<String>,
        owner: bool,
        privileges: bool,
    },
    VerifySequence {
        name: String,
        owner: bool,
        usage: bool,
        last_value: Option<i64>,
        is_called: Option<bool>,
    },
    VerifySchema {
        name: String,
        usage: bool,
        create: bool,
    },
    VerifyCatalog {
        constraints: String,
        indexes: String,
        functions: String,
        views: String,
        triggers: String,
        defaults: String,
    },
    VerifyDone {
        tables: u64,
        maintenance_objects: u64,
    },
}

/// The body `zcd_maintenance.block()` has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FunctionState {
    /// [`ON_BODY`].
    On,
    /// [`OFF_BODY`].
    Off,
    /// A body zcd did not write.
    Other,
    /// No function.
    Absent,
}

impl FunctionState {
    /// The read-only state this body means; `None` for a body zcd did not write.
    pub fn read_only_state(self) -> Option<ReadOnlyState> {
        match self {
            Self::On => Some(ReadOnlyState::On),
            Self::Off => Some(ReadOnlyState::OffPendingDrop),
            Self::Absent => Some(ReadOnlyState::Dropped),
            Self::Other => None,
        }
    }
}

impl fmt::Display for FunctionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::On => "on",
            Self::Off => "off",
            Self::Other => "other",
            Self::Absent => "absent",
        })
    }
}

/// The output of a script could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OutputError {
    #[error("unreadable line from the database script: {line}: {reason}")]
    Unreadable { line: String, reason: String },
    #[error("the database script did not print its last line ({0}): the log is incomplete")]
    Incomplete(&'static str),
    #[error("the database script printed {printed} tables but counted {counted}")]
    Count { printed: u64, counted: u64 },
}

/// The `zcd-pg {json}` lines of a log, in order; other lines are skipped.
pub fn parse_lines(log: &[String]) -> Result<Vec<Line>, OutputError> {
    let mut found = Vec::new();
    for raw in log {
        let Some(start) = raw.find(MARKER) else {
            continue;
        };
        let rest = raw[start + MARKER.len()..].trim();
        if !rest.starts_with('{') {
            continue;
        }
        let line = serde_json::from_str(rest).map_err(|err| OutputError::Unreadable {
            line: raw.clone(),
            reason: err.to_string(),
        })?;
        found.push(line);
    }
    Ok(found)
}

/// A table the survey found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurveyTable {
    /// Schema-qualified and quoted as Postgres prints a `regclass`.
    pub name: String,
    pub partitioned: bool,
    /// Belongs to an extension: skipped, with a warning.
    pub extension: bool,
    /// The app's role owns it (or is a member of the owner).
    pub owned: bool,
    /// The app's role may create a trigger on it.
    pub trigger: bool,
}

/// What [`survey_script`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Survey {
    pub tables: Vec<SurveyTable>,
    /// zcd's schema exists.
    pub schema: bool,
    pub function: FunctionState,
    /// Objects in zcd's schema zcd did not make.
    pub foreign_objects: u64,
    /// `server_version_num` (170004 for 17.4): the major version picks the client image.
    pub server_version_num: u32,
    /// `pg_database_size` of the app's database: the copy job is sized from it.
    pub database_bytes: u64,
}

/// A survey refuses the plan.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SurveyRefusal {
    #[error(
        "the app's database role may not put a trigger on {}: maintenance mode could not refuse writes to it; make the app's role its owner or grant it TRIGGER",
        .0.join(", ")
    )]
    NoTrigger(Vec<String>),
    #[error(
        "schema zcd_maintenance holds {0} objects zcd did not create: zcd uses that schema for maintenance mode and drops it afterwards; rename it"
    )]
    ForeignSchema(u64),
    #[error(
        "function zcd_maintenance.block() has a body zcd did not write: zcd cannot tell whether writes are refused; drop schema zcd_maintenance (it holds nothing else)"
    )]
    ForeignFunction,
}

/// What a survey lets the plan do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurveyFindings {
    /// The tables maintenance mode covers.
    pub tables: Vec<String>,
    /// Plan warnings (tables of extensions).
    pub warnings: Vec<String>,
    /// Where read-only mode of this database stands now.
    pub state: ReadOnlyState,
}

impl Survey {
    /// Reads the lines of [`survey_script`].
    pub fn parse(log: &[String]) -> Result<Self, OutputError> {
        let mut tables = Vec::new();
        for line in parse_lines(log)? {
            match line {
                Line::SurveyTable {
                    name,
                    partitioned,
                    extension,
                    owned,
                    trigger,
                } => tables.push(SurveyTable {
                    name,
                    partitioned,
                    extension,
                    owned,
                    trigger,
                }),
                Line::SurveyDone {
                    tables: counted,
                    schema,
                    function,
                    foreign_objects,
                    server_version_num,
                    database_bytes,
                } => {
                    let printed = tables.len() as u64;
                    if printed != counted {
                        return Err(OutputError::Count { printed, counted });
                    }
                    return Ok(Self {
                        tables,
                        schema,
                        function,
                        foreign_objects,
                        server_version_num,
                        database_bytes,
                    });
                }
                _ => {}
            }
        }
        Err(OutputError::Incomplete("survey-done"))
    }

    /// The plan's verdict: a table the app's role may not put a trigger on, a foreign object in
    /// zcd's schema or a function body zcd did not write refuse it; tables of extensions are
    /// skipped with a warning.
    pub fn check(&self) -> Result<SurveyFindings, SurveyRefusal> {
        let refused: Vec<String> = self
            .tables
            .iter()
            .filter(|t| !t.extension && !t.trigger)
            .map(|t| t.name.clone())
            .collect();
        if !refused.is_empty() {
            return Err(SurveyRefusal::NoTrigger(refused));
        }
        if self.foreign_objects > 0 {
            return Err(SurveyRefusal::ForeignSchema(self.foreign_objects));
        }
        let state = self
            .function
            .read_only_state()
            .ok_or(SurveyRefusal::ForeignFunction)?;
        let warnings = self
            .tables
            .iter()
            .filter(|t| t.extension)
            .map(|t| {
                format!(
                    "{} belongs to an extension: maintenance mode does not cover it, writes to it go through",
                    t.name
                )
            })
            .collect();
        let tables = self
            .tables
            .iter()
            .filter(|t| !t.extension)
            .map(|t| t.name.clone())
            .collect();
        Ok(SurveyFindings {
            tables,
            warnings,
            state,
        })
    }

    /// The major Postgres version (17 for 170004): the client image is `postgres:<major>-alpine`.
    pub fn major_version(&self) -> u32 {
        self.server_version_num / 10_000
    }
}

/// What [`probe_script`] saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    pub tables: u64,
    /// Tables whose write failed with 25006.
    pub blocked: u64,
    /// Tables the app's role may not delete from (the trigger is then only checked in the
    /// catalog).
    pub denied: u64,
    /// Tables without an enabled `zcd_maintenance_block`.
    pub missing_triggers: u64,
    pub function: FunctionState,
}

impl ProbeReport {
    /// Reads the line of [`probe_script`].
    pub fn parse(log: &[String]) -> Result<Self, OutputError> {
        parse_lines(log)?
            .into_iter()
            .find_map(|line| match line {
                Line::Probe {
                    tables,
                    blocked,
                    denied,
                    missing_triggers,
                    function,
                    ..
                } => Some(Self {
                    tables,
                    blocked,
                    denied,
                    missing_triggers,
                    function,
                }),
                _ => None,
            })
            .ok_or(OutputError::Incomplete("probe"))
    }

    /// The database is as `expect` says: on — every write refused (or not allowed to the role
    /// at all), every trigger enabled, the "on" body; off — no write refused and the "off" body
    /// or none. The same rule the script applies.
    pub fn matches(&self, expect: Mode) -> bool {
        match expect {
            Mode::On => {
                self.function == FunctionState::On
                    && self.missing_triggers == 0
                    && self.blocked + self.denied == self.tables
            }
            Mode::Off => {
                self.blocked == 0
                    && matches!(self.function, FunctionState::Off | FunctionState::Absent)
            }
        }
    }

    /// Where read-only mode stands by the function body; `None` for a body zcd did not write.
    pub fn state(&self) -> Option<ReadOnlyState> {
        self.function.read_only_state()
    }

    /// One line for the progress object and the plan.
    pub fn detail(&self) -> String {
        format!(
            "{} of {} tables refused a write ({} not writable by the app's role), {} without an enabled trigger, function {}",
            self.blocked, self.tables, self.denied, self.missing_triggers, self.function
        )
    }
}

/// The record of a probe run for the progress object: `ok` only when the job succeeded and the
/// report matches (a job that failed after printing a matching report is not trusted).
pub fn probe_record(at: Timestamp, expect: Mode, run: &ScriptRun) -> ProbeRecord {
    match ProbeReport::parse(&run.log) {
        Ok(report) => ProbeRecord {
            at,
            ok: run.succeeded && report.matches(expect),
            detail: report.detail(),
        },
        Err(err) => ProbeRecord {
            at,
            ok: false,
            detail: match last_error(&run.log) {
                Some(error) => format!("probe failed: {error}"),
                None => err.to_string(),
            },
        },
    }
}

/// A table as [`verify_script`] read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableCheck {
    pub rows: u64,
    /// md5 of the sorted primary keys; `None` without a primary key.
    pub pk_md5: Option<String>,
    /// The app's role owns it.
    pub owner: bool,
    /// The app's role may select, insert, update and delete.
    pub privileges: bool,
}

/// A sequence as [`verify_script`] read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceCheck {
    pub owner: bool,
    pub usage: bool,
    pub last_value: Option<i64>,
    pub is_called: Option<bool>,
}

/// A schema as [`verify_script`] read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaCheck {
    pub usage: bool,
    pub create: bool,
}

/// The definitions [`verify_script`] read outside the rows, each as `<count> <md5>` over its
/// lines: constraints, indexes, functions, views (columns), triggers and column defaults of the
/// app's schemas, without zcd's and extensions' objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogDigest {
    pub constraints: String,
    pub indexes: String,
    pub functions: String,
    pub views: String,
    pub triggers: String,
    pub defaults: String,
}

impl CatalogDigest {
    fn kinds(&self) -> [(&'static str, &str); 6] {
        [
            ("constraints", &self.constraints),
            ("indexes", &self.indexes),
            ("functions", &self.functions),
            ("views", &self.views),
            ("triggers", &self.triggers),
            ("column defaults", &self.defaults),
        ]
    }
}

/// What [`verify_script`] read from one database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub tables: BTreeMap<String, TableCheck>,
    pub sequences: BTreeMap<String, SequenceCheck>,
    pub schemas: BTreeMap<String, SchemaCheck>,
    pub catalog: CatalogDigest,
    /// zcd's schema and triggers.
    pub maintenance_objects: u64,
}

impl VerifyReport {
    /// Reads the lines of [`verify_script`].
    pub fn parse(log: &[String]) -> Result<Self, OutputError> {
        let mut tables = BTreeMap::new();
        let mut sequences = BTreeMap::new();
        let mut schemas = BTreeMap::new();
        let mut catalog = None;
        for line in parse_lines(log)? {
            match line {
                Line::VerifyTable {
                    name,
                    rows,
                    pk_md5,
                    owner,
                    privileges,
                } => {
                    tables.insert(
                        name,
                        TableCheck {
                            rows,
                            pk_md5,
                            owner,
                            privileges,
                        },
                    );
                }
                Line::VerifySequence {
                    name,
                    owner,
                    usage,
                    last_value,
                    is_called,
                } => {
                    sequences.insert(
                        name,
                        SequenceCheck {
                            owner,
                            usage,
                            last_value,
                            is_called,
                        },
                    );
                }
                Line::VerifySchema {
                    name,
                    usage,
                    create,
                } => {
                    schemas.insert(name, SchemaCheck { usage, create });
                }
                Line::VerifyCatalog {
                    constraints,
                    indexes,
                    functions,
                    views,
                    triggers,
                    defaults,
                } => {
                    catalog = Some(CatalogDigest {
                        constraints,
                        indexes,
                        functions,
                        views,
                        triggers,
                        defaults,
                    });
                }
                Line::VerifyDone {
                    tables: counted,
                    maintenance_objects,
                } => {
                    let printed = tables.len() as u64;
                    if printed != counted {
                        return Err(OutputError::Count { printed, counted });
                    }
                    let catalog = catalog.ok_or(OutputError::Incomplete("verify-catalog"))?;
                    return Ok(Self {
                        tables,
                        sequences,
                        schemas,
                        catalog,
                        maintenance_objects,
                    });
                }
                _ => {}
            }
        }
        Err(OutputError::Incomplete("verify-done"))
    }
}

/// A difference between the old database and its copy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyMismatch {
    #[error("table {0} is missing in the new database")]
    MissingTable(String),
    #[error("table {0} is in the new database but not in the old one")]
    ExtraTable(String),
    #[error("table {table}: {old} rows in the old database, {new} in the new one")]
    Rows { table: String, old: u64, new: u64 },
    #[error("table {0}: the primary keys differ between the old and the new database")]
    PrimaryKeys(String),
    #[error("table {0} in the new database is not owned by the app's role")]
    TableOwner(String),
    #[error(
        "table {0} in the new database: the app's role may not select, insert, update and delete"
    )]
    TablePrivileges(String),
    #[error("sequence {0} is missing in the new database")]
    MissingSequence(String),
    #[error("sequence {0} in the new database is not owned by the app's role or not usable by it")]
    SequenceAccess(String),
    #[error("sequence {0}: its value differs between the old and the new database")]
    SequenceValue(String),
    #[error("schema {0} is missing in the new database")]
    MissingSchema(String),
    #[error("schema {0} in the new database: the app's role may not use it and create in it")]
    SchemaAccess(String),
    #[error(
        "the new database already holds {0} maintenance objects of zcd: the restore list was not filtered"
    )]
    MaintenanceObjects(u64),
    #[error(
        "the {kind} differ between the old and the new database ({old} in the old one, {new} in \
         the new one, or their definitions differ)"
    )]
    Catalog {
        kind: &'static str,
        old: String,
        new: String,
    },
}

/// The differences between the old database and the new one (empty: the copy is complete). The
/// owners and privileges are checked in the new database only: there everything must belong to
/// the app's role.
pub fn compare_verify(old: &VerifyReport, new: &VerifyReport) -> Vec<VerifyMismatch> {
    let mut found = Vec::new();
    if new.maintenance_objects > 0 {
        found.push(VerifyMismatch::MaintenanceObjects(new.maintenance_objects));
    }
    for (name, before) in &old.tables {
        let Some(after) = new.tables.get(name) else {
            found.push(VerifyMismatch::MissingTable(name.clone()));
            continue;
        };
        if before.rows != after.rows {
            found.push(VerifyMismatch::Rows {
                table: name.clone(),
                old: before.rows,
                new: after.rows,
            });
        }
        if before.pk_md5 != after.pk_md5 {
            found.push(VerifyMismatch::PrimaryKeys(name.clone()));
        }
    }
    for (name, after) in &new.tables {
        if !old.tables.contains_key(name) {
            found.push(VerifyMismatch::ExtraTable(name.clone()));
        }
        if !after.owner {
            found.push(VerifyMismatch::TableOwner(name.clone()));
        }
        if !after.privileges {
            found.push(VerifyMismatch::TablePrivileges(name.clone()));
        }
    }
    for (name, before) in &old.sequences {
        let Some(after) = new.sequences.get(name) else {
            found.push(VerifyMismatch::MissingSequence(name.clone()));
            continue;
        };
        if before.last_value != after.last_value || before.is_called != after.is_called {
            found.push(VerifyMismatch::SequenceValue(name.clone()));
        }
    }
    for (name, after) in &new.sequences {
        if !after.owner || !after.usage {
            found.push(VerifyMismatch::SequenceAccess(name.clone()));
        }
    }
    let old_schemas: BTreeSet<&String> = old.schemas.keys().collect();
    for name in old_schemas {
        if !new.schemas.contains_key(name) {
            found.push(VerifyMismatch::MissingSchema(name.clone()));
        }
    }
    for (name, after) in &new.schemas {
        if !after.usage || !after.create {
            found.push(VerifyMismatch::SchemaAccess(name.clone()));
        }
    }
    let count = |digest: &str| digest.split(' ').next().unwrap_or_default().to_owned();
    for ((kind, before), (_, after)) in old.catalog.kinds().into_iter().zip(new.catalog.kinds()) {
        if before != after {
            found.push(VerifyMismatch::Catalog {
                kind,
                old: count(before),
                new: count(after),
            });
        }
    }
    found
}

/// One run of a script: whether the job succeeded (psql exits non-zero on the first error) and
/// its log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptRun {
    pub succeeded: bool,
    pub log: Vec<String>,
}

/// How a run of [`on_script`], [`off_script`] or [`drop_script`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    /// It printed its last line and the job succeeded.
    Done,
    /// A lock or statement timeout or a deadlock: nothing changed, try again later.
    Busy(String),
    /// The script refused (the drop of a schema still on, or holding foreign objects).
    Refused(String),
    /// Anything else.
    Failed(String),
}

/// The error line `… ERROR:  zcd-pg <word>: …` of a log, from `<word>` on. Only an error line
/// counts: psql may quote a line of the script itself, which holds the same words.
fn marked(log: &[String], word: &str) -> Option<String> {
    let needle = format!("{MARKER}{word}:");
    log.iter().find_map(|line| {
        let start = line.find(&needle)?;
        line[..start]
            .contains("ERROR:")
            .then(|| line[start + MARKER.len()..].trim().to_owned())
    })
}

/// The last `ERROR:` or `FATAL:` line of a log, without psql's prefix.
fn last_error(log: &[String]) -> Option<String> {
    log.iter().rev().find_map(|line| {
        ["ERROR:", "FATAL:"]
            .iter()
            .find_map(|tag| line.find(tag).map(|start| line[start..].trim().to_owned()))
    })
}

/// The kind of the last line each changing script prints.
fn done_kind(line: &Line) -> bool {
    matches!(
        line,
        Line::OnDone { .. } | Line::OffDone { .. } | Line::DropDone { .. }
    )
}

/// Classifies a run of a changing script.
pub fn classify(run: &ScriptRun) -> RunOutcome {
    if let Some(busy) = marked(&run.log, "busy") {
        return RunOutcome::Busy(busy);
    }
    if let Some(refused) = marked(&run.log, "refused") {
        return RunOutcome::Refused(refused);
    }
    let done = parse_lines(&run.log)
        .map(|lines| lines.iter().any(done_kind))
        .unwrap_or(false);
    if run.succeeded && done {
        return RunOutcome::Done;
    }
    RunOutcome::Failed(match last_error(&run.log) {
        Some(error) => error,
        None if run.succeeded => {
            "the database script did not print its last line: the log is incomplete".to_owned()
        }
        None => "the database job failed without an error in its log".to_owned(),
    })
}

/// A changing script did not get through.
#[derive(Debug, thiserror::Error)]
pub enum ScriptError {
    #[error(
        "{busy} through {attempts} attempts {delay_secs} s apart; nothing was changed ({last})"
    )]
    Busy {
        busy: &'static str,
        attempts: u32,
        delay_secs: u64,
        last: String,
    },
    #[error("the database refused: {0}")]
    Refused(String),
    #[error("the database script failed: {0}")]
    Failed(String),
    #[error(transparent)]
    Port(#[from] PortError),
}

/// Runs a changing script until it is done, again after `policy.delay` while the database is
/// busy, at most `policy.retries` times more. `run` starts one job and waits for it; every run
/// is the whole transaction again (a busy run rolled back completely). Returns the log of the
/// run that got through.
pub async fn run_with_retries<F, Fut>(
    policy: RetryPolicy,
    pause: &dyn Pause,
    reason: &str,
    mut run: F,
) -> Result<Vec<String>, ScriptError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<ScriptRun, PortError>>,
{
    let mut attempts = 0;
    loop {
        attempts += 1;
        let result = run().await?;
        match classify(&result) {
            RunOutcome::Done => return Ok(result.log),
            RunOutcome::Refused(message) => return Err(ScriptError::Refused(message)),
            RunOutcome::Failed(message) => return Err(ScriptError::Failed(message)),
            RunOutcome::Busy(last) => {
                if attempts > policy.retries {
                    return Err(ScriptError::Busy {
                        busy: policy.busy,
                        attempts,
                        delay_secs: policy.delay.as_secs(),
                        last,
                    });
                }
                pause.pause(policy.delay, reason).await;
            }
        }
    }
}
