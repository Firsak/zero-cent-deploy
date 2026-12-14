//! The database objects a restore into the zero-cost project's Neon database creates, and the
//! only ones zcd ever drops there.
//!
//! `zcd downgrade` restores the paid project's Cloud SQL database into a Neon database linked
//! with `zcd neon link`, which must hold nothing yet. Before the restore the data stage lists the
//! objects of the old database ([`survey_script`]: schemas, relations, routines and types outside
//! the system schemas, extensions and zcd's maintenance schema) and records them in the progress
//! object (`restored_by_zcd`). A restore that was interrupted, or a copy that did not match, is
//! taken again only after:
//!
//! 1. the same survey of the Neon database: every object there must be one the restore recorded
//!    ([`foreign`]); anything else stops the stage, and zcd drops nothing;
//! 2. a drop of exactly the recorded objects that are there ([`drop_script`]).
//!
//! zcd never drops the Neon database, a schema or a table it did not restore. Names travel as
//! `format('%I', …)` output inside JSON and are checked again ([`Object::parse`]) before they go
//! into a statement.

use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;

/// Prefix of the JSON lines the scripts print (the same as the other database scripts).
const LINE_PREFIX: &str = "zcd-pg ";

/// What kind of object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Schema,
    Table,
    View,
    MaterializedView,
    Sequence,
    ForeignTable,
    Function,
    Procedure,
    Aggregate,
    Type,
    Domain,
}

impl Kind {
    const ALL: [Self; 11] = [
        Self::Schema,
        Self::Table,
        Self::View,
        Self::MaterializedView,
        Self::Sequence,
        Self::ForeignTable,
        Self::Function,
        Self::Procedure,
        Self::Aggregate,
        Self::Type,
        Self::Domain,
    ];

    /// The word the survey prints and the progress object records.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Schema => "schema",
            Self::Table => "table",
            Self::View => "view",
            Self::MaterializedView => "matview",
            Self::Sequence => "sequence",
            Self::ForeignTable => "foreign-table",
            Self::Function => "function",
            Self::Procedure => "procedure",
            Self::Aggregate => "aggregate",
            Self::Type => "type",
            Self::Domain => "domain",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == text)
    }

    /// `DROP <keyword> IF EXISTS`.
    fn keyword(self) -> &'static str {
        match self {
            Self::Schema => "SCHEMA",
            Self::Table => "TABLE",
            Self::View => "VIEW",
            Self::MaterializedView => "MATERIALIZED VIEW",
            Self::Sequence => "SEQUENCE",
            Self::ForeignTable => "FOREIGN TABLE",
            Self::Function => "FUNCTION",
            Self::Procedure => "PROCEDURE",
            Self::Aggregate => "AGGREGATE",
            Self::Type => "TYPE",
            Self::Domain => "DOMAIN",
        }
    }

    /// Drop order: what depends on others first, schemas last.
    fn drop_rank(self) -> u8 {
        match self {
            Self::View | Self::MaterializedView => 0,
            Self::Table | Self::ForeignTable => 1,
            Self::Sequence => 2,
            Self::Function | Self::Procedure | Self::Aggregate => 3,
            Self::Type | Self::Domain => 4,
            Self::Schema => 5,
        }
    }

    fn routine(self) -> bool {
        matches!(self, Self::Function | Self::Procedure | Self::Aggregate)
    }
}

/// One object: its kind and its quoted, schema-qualified name (`"public"."users"`, a routine
/// with its argument types).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Object {
    pub kind: Kind,
    pub name: String,
}

/// The text is not an object zcd would record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a database object zcd records")]
pub struct InvalidObject(pub String);

impl Object {
    /// Parses a recorded entry `<kind> <name>` and checks the name: quoted or plain identifiers
    /// joined by one dot (none for a schema), a routine's argument list in parentheses, nothing
    /// that could end a statement.
    pub fn parse(text: &str) -> Result<Self, InvalidObject> {
        let invalid = || InvalidObject(text.to_owned());
        let (kind, name) = text.split_once(' ').ok_or_else(invalid)?;
        let kind = Kind::parse(kind).ok_or_else(invalid)?;
        if !valid_name(kind, name) {
            return Err(invalid());
        }
        Ok(Self {
            kind,
            name: name.to_owned(),
        })
    }

    /// The `DROP` statement of the object.
    fn drop_statement(&self) -> String {
        format!(
            "DROP {} IF EXISTS {} CASCADE;",
            self.kind.keyword(),
            self.name
        )
    }
}

impl fmt::Display for Object {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.kind.as_str(), self.name)
    }
}

/// Reads one identifier at the start of `text` (a quoted one with `""` inside, or lowercase
/// letters, digits, `_` and `$` not starting with a digit or `$`); returns the rest.
fn identifier(text: &str) -> Option<&str> {
    if let Some(quoted) = text.strip_prefix('"') {
        let mut chars = quoted.char_indices();
        while let Some((at, c)) = chars.next() {
            match c {
                '"' if quoted[at + 1..].starts_with('"') => {
                    chars.next();
                }
                '"' => return (at > 0).then(|| &quoted[at + 1..]),
                '\0' | '\n' | '\r' => return None,
                _ => {}
            }
        }
        return None;
    }
    let end = text
        .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '$'))
        .unwrap_or(text.len());
    let first = text.chars().next()?;
    (end > 0 && !first.is_ascii_digit() && first != '$').then(|| &text[end..])
}

/// A routine's argument list as `pg_get_function_identity_arguments` prints it: type names
/// (with spaces, dots, quotes and `[]`), modes and names, separated by commas.
fn arguments(text: &str) -> bool {
    let mut quoted = false;
    for c in text.chars() {
        match c {
            '"' => quoted = !quoted,
            '\0' | '\n' | '\r' => return false,
            _ if quoted => {}
            c if c.is_ascii_alphanumeric() || " _,.[]$".contains(c) => {}
            _ => return false,
        }
    }
    !quoted
}

fn valid_name(kind: Kind, name: &str) -> bool {
    let Some(rest) = identifier(name) else {
        return false;
    };
    if kind == Kind::Schema {
        return rest.is_empty();
    }
    let Some(rest) = rest.strip_prefix('.').and_then(identifier) else {
        return false;
    };
    if !kind.routine() {
        return rest.is_empty();
    }
    rest.strip_prefix('(')
        .and_then(|args| args.strip_suffix(')'))
        .is_some_and(arguments)
}

/// `true` for schemas zcd never lists: the system's, `public` (every database has it) and zcd's
/// maintenance schema. Written as a SQL condition on `nspname`.
const OWN_SCHEMAS: &str = "n.nspname !~ '^pg_' AND n.nspname NOT IN ('information_schema', \
                           'zcd_maintenance')";

fn not_extension_member(catalog: &str, oid: &str) -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = \
         'pg_catalog.{catalog}'::pg_catalog.regclass AND d.objid = {oid} AND d.deptype = 'e')"
    )
}

/// The script that lists the objects of a database (read only): one line per object, then a
/// line with their number and the server's `server_version_num`.
pub fn survey_script() -> String {
    let schemas = format!(
        "SELECT 'schema'::text AS what, format('%I', n.nspname) AS name
           FROM pg_catalog.pg_namespace n
          WHERE {OWN_SCHEMAS} AND n.nspname <> 'public' AND {}",
        not_extension_member("pg_namespace", "n.oid")
    );
    let relations = format!(
        "SELECT CASE c.relkind WHEN 'r' THEN 'table' WHEN 'p' THEN 'table' WHEN 'v' THEN 'view'
                  WHEN 'm' THEN 'matview' WHEN 'S' THEN 'sequence' ELSE 'foreign-table' END,
                format('%I.%I', n.nspname, c.relname)
           FROM pg_catalog.pg_class c
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f') AND {OWN_SCHEMAS} AND {}",
        not_extension_member("pg_class", "c.oid")
    );
    let routines = format!(
        "SELECT CASE p.prokind WHEN 'p' THEN 'procedure' WHEN 'a' THEN 'aggregate'
                  ELSE 'function' END,
                format('%I.%I(%s)', n.nspname, p.proname,
                       pg_catalog.pg_get_function_identity_arguments(p.oid))
           FROM pg_catalog.pg_proc p
           JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
          WHERE {OWN_SCHEMAS} AND {}",
        not_extension_member("pg_proc", "p.oid")
    );
    let types = format!(
        "SELECT CASE t.typtype WHEN 'd' THEN 'domain' ELSE 'type' END,
                format('%I.%I', n.nspname, t.typname)
           FROM pg_catalog.pg_type t
           JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
          WHERE {OWN_SCHEMAS}
            AND (t.typtype IN ('e', 'r', 'd')
                 OR (t.typtype = 'c' AND EXISTS (SELECT 1 FROM pg_catalog.pg_class k
                                                  WHERE k.oid = t.typrelid AND k.relkind = 'c')))
            AND {}",
        not_extension_member("pg_type", "t.oid")
    );
    format!(
        "-- zcd: the objects of this database (changes nothing)
BEGIN READ ONLY;
SET LOCAL statement_timeout = '60s';
DO $zcd$
DECLARE
  r record;
  objects int := 0;
BEGIN
  FOR r IN
    {schemas}
    UNION ALL
    {relations}
    UNION ALL
    {routines}
    UNION ALL
    {types}
    ORDER BY 1, 2
  LOOP
    objects := objects + 1;
    RAISE NOTICE '{LINE_PREFIX}%', json_build_object('kind', 'object', 'what', r.what,
      'name', r.name);
  END LOOP;
  RAISE NOTICE '{LINE_PREFIX}%', json_build_object('kind', 'objects-done', 'objects', objects,
    'server_version_num', current_setting('server_version_num')::int);
END $zcd$;
ROLLBACK;
"
    )
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum Line {
    Object {
        what: String,
        name: String,
    },
    ObjectsDone {
        objects: u64,
        #[serde(default)]
        server_version_num: Option<u32>,
    },
}

/// What [`survey_script`] found: the objects, in order, and the server's version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Survey {
    pub objects: Vec<Object>,
    /// `server_version_num` (170004 for 17.4).
    pub server_version_num: u32,
}

impl Survey {
    /// The major Postgres version (17 for 170004).
    pub fn major_version(&self) -> u32 {
        self.server_version_num / 10_000
    }
}

/// Why the output of [`survey_script`] cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SurveyError {
    #[error("the survey printed no end line: it did not finish")]
    Unfinished,
    #[error("the survey printed {printed} objects but counted {counted}")]
    Count { printed: u64, counted: u64 },
    #[error("the survey printed no server version")]
    NoVersion,
    #[error(transparent)]
    Object(#[from] InvalidObject),
}

/// Reads what [`survey_script`] printed.
pub fn parse_survey(log: &[String]) -> Result<Survey, SurveyError> {
    let mut objects = Vec::new();
    for line in log {
        let Some(at) = line.find(LINE_PREFIX) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<Line>(line[at + LINE_PREFIX.len()..].trim()) else {
            continue;
        };
        match parsed {
            Line::Object { what, name } => objects.push(Object::parse(&format!("{what} {name}"))?),
            Line::ObjectsDone {
                objects: counted,
                server_version_num,
            } => {
                let printed = objects.len() as u64;
                if printed != counted {
                    return Err(SurveyError::Count { printed, counted });
                }
                return Ok(Survey {
                    objects,
                    server_version_num: server_version_num.ok_or(SurveyError::NoVersion)?,
                });
            }
        }
    }
    Err(SurveyError::Unfinished)
}

/// Why a Neon database at `neon_major` cannot take a dump of Cloud SQL at `cloud_sql_major`:
/// `pg_restore` of a dump from a newer Postgres into an older one may fail half way.
pub fn older_target(neon_major: u32, cloud_sql_major: u32) -> Option<String> {
    (neon_major < cloud_sql_major).then(|| {
        format!(
            "the Neon database runs Postgres {neon_major}, older than the Cloud SQL instance's \
             {cloud_sql_major}: a restore into an older Postgres may fail half way. Link a Neon \
             database on Postgres {cloud_sql_major} or newer (`zcd neon link`)"
        )
    })
}

/// The objects in `found` that the restore did not record: zcd drops none of them, and the
/// restore stops.
pub fn foreign<'o>(found: &'o [Object], recorded: &[Object]) -> Vec<&'o Object> {
    let recorded: BTreeSet<&Object> = recorded.iter().collect();
    found
        .iter()
        .filter(|object| !recorded.contains(object))
        .collect()
}

/// Parses the entries of `restored_by_zcd`.
pub fn recorded(entries: &[String]) -> Result<Vec<Object>, InvalidObject> {
    entries.iter().map(|entry| Object::parse(entry)).collect()
}

/// One transaction that drops `objects`, the ones in `recorded` only, views first and schemas
/// last. `None` when nothing is to be dropped. An object that is not recorded is never in the
/// script, whatever `objects` holds.
pub fn drop_script(objects: &[Object], recorded: &[Object]) -> Option<String> {
    let recorded: BTreeSet<&Object> = recorded.iter().collect();
    let mut wanted: Vec<&Object> = objects
        .iter()
        .filter(|object| recorded.contains(object))
        .collect();
    wanted.sort_by_key(|object| (object.kind.drop_rank(), &object.name));
    wanted.dedup();
    if wanted.is_empty() {
        return None;
    }
    let mut sql =
        String::from("-- zcd: drop what an earlier restore of zcd created, before it runs again\n");
    sql.push_str("BEGIN;\nSET LOCAL statement_timeout = '300s';\n");
    for object in wanted {
        sql.push_str(&object.drop_statement());
        sql.push('\n');
    }
    sql.push_str("COMMIT;\n");
    Some(sql)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(text: &str) -> Object {
        Object::parse(text).expect("valid object")
    }

    #[test]
    fn recorded_names_are_quoted_identifiers_only() {
        for good in [
            "schema app",
            "schema \"My Schema\"",
            "table public.users",
            "table \"public\".\"we\"\"ird\"",
            "sequence public.users_id_seq",
            "function public.touch()",
            "function app.f(integer, character varying[], \"my type\")",
            "aggregate public.agg(numeric)",
            "domain public.email",
        ] {
            assert_eq!(object(good).to_string(), good);
        }
        for bad in [
            "table users",
            "schema public.users",
            "table public.users; DROP DATABASE neondb",
            "table public.users--",
            "function public.f(integer); DROP SCHEMA x",
            "function public.f",
            "table \"unclosed.users",
            "index public.users_pkey",
            "table public.Users",
            "table public.users\nDROP",
            "table 1x.users",
        ] {
            assert!(Object::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_survey_is_read_back_and_counted() {
        let log = vec![
            "NOTICE:  zcd-pg {\"kind\" : \"object\", \"what\" : \"schema\", \"name\" : \"app\"}"
                .to_owned(),
            "noise".to_owned(),
            "NOTICE:  zcd-pg {\"kind\" : \"object\", \"what\" : \"table\", \"name\" : \"app.t\"}"
                .to_owned(),
            "NOTICE:  zcd-pg {\"kind\" : \"objects-done\", \"objects\" : 2, \"server_version_num\" : 160004}"
                .to_owned(),
        ];
        let survey = parse_survey(&log).expect("survey");
        assert_eq!(
            survey.objects,
            vec![object("schema app"), object("table app.t")]
        );
        assert_eq!(survey.major_version(), 16);
        let unversioned =
            vec!["NOTICE:  zcd-pg {\"kind\" : \"objects-done\", \"objects\" : 0}".to_owned()];
        assert_eq!(parse_survey(&unversioned), Err(SurveyError::NoVersion));
        assert_eq!(parse_survey(&log[..3]), Err(SurveyError::Unfinished));
        let short = vec![log[0].clone(), log[3].clone()];
        assert_eq!(
            parse_survey(&short),
            Err(SurveyError::Count {
                printed: 1,
                counted: 2
            })
        );
        let injected = vec![
            "zcd-pg {\"kind\":\"object\",\"what\":\"table\",\"name\":\"a.b; DROP TABLE c\"}"
                .to_owned(),
        ];
        assert!(matches!(
            parse_survey(&injected),
            Err(SurveyError::Object(_))
        ));
    }

    #[test]
    fn neon_must_not_run_an_older_postgres_than_cloud_sql() {
        assert!(older_target(16, 17).is_some_and(|why| why.contains("Postgres 16")));
        assert_eq!(older_target(17, 17), None);
        assert_eq!(older_target(18, 17), None);
        assert!(survey_script().contains("current_setting('server_version_num')"));
    }

    #[test]
    fn only_recorded_objects_are_ever_dropped() {
        let recorded = vec![
            object("schema app"),
            object("table app.orders"),
            object("view app.recent"),
            object("function app.touch()"),
        ];
        let found = vec![
            object("table app.orders"),
            object("table public.theirs"),
            object("view app.recent"),
            object("schema app"),
        ];
        assert_eq!(
            foreign(&found, &recorded),
            vec![&object("table public.theirs")]
        );
        let sql = drop_script(&found, &recorded).expect("something to drop");
        assert!(!sql.contains("theirs"), "{sql}");
        assert!(!sql.contains("DATABASE"), "{sql}");
        let drops: Vec<&str> = sql.lines().filter(|l| l.starts_with("DROP")).collect();
        assert_eq!(
            drops,
            vec![
                "DROP VIEW IF EXISTS app.recent CASCADE;",
                "DROP TABLE IF EXISTS app.orders CASCADE;",
                "DROP SCHEMA IF EXISTS app CASCADE;",
            ]
        );
        assert_eq!(
            drop_script(&[object("table public.theirs")], &recorded),
            None
        );
        assert_eq!(drop_script(&[], &recorded), None);
    }

    #[test]
    fn the_survey_leaves_out_system_and_extension_objects() {
        let sql = survey_script();
        assert!(sql.starts_with("-- zcd:"));
        assert!(sql.contains("BEGIN READ ONLY;"));
        assert!(sql.contains("ROLLBACK;"));
        assert!(sql.contains("'zcd_maintenance'"));
        assert_eq!(sql.matches("d.deptype = 'e'").count(), 4);
        for word in ["DROP", "DELETE", "INSERT", "UPDATE", "CREATE"] {
            assert!(!sql.contains(word), "{word}");
        }
    }
}
