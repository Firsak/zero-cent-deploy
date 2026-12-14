//! The SQL of maintenance mode for Postgres: the scripts as snapshots (`e2e/graduate-pg.sh` runs
//! these very files against a local Postgres), the reading of their output, the plan's verdict on
//! a survey, the comparison of a copy and the retries of a busy database.

use std::time::Duration;

use zcd_core::ks_state::Timestamp;
use zcd_core::ports::PortError;
use zcd_core::reconcile::graduate::pg_sql::{
    CatalogDigest, DROP_RETRY, FunctionState, Line, Mode, OFF_BODY, ON_BODY, ON_RETRY, OutputError,
    ProbeReport, RESTORE_LIST_EXCLUDE, RetryPolicy, RunOutcome, ScriptError, ScriptRun,
    SequenceCheck, Survey, SurveyRefusal, SurveyTable, TableCheck, VerifyMismatch, VerifyReport,
    classify, compare_verify, drop_script, off_body_sha256, off_script, on_body_sha256, on_script,
    parse_lines, probe_record, probe_script, restore_list_filter, run_with_retries, survey_script,
    verify_script,
};
use zcd_core::reconcile::graduate::progress::ReadOnlyState;
use zcd_testkit::{RecordingPause, block_on};

fn log(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|line| (*line).to_owned()).collect()
}

fn all_scripts() -> Vec<(&'static str, String)> {
    vec![
        ("survey", survey_script()),
        ("on", on_script()),
        ("off", off_script()),
        ("probe_on", probe_script(Mode::On)),
        ("probe_off", probe_script(Mode::Off)),
        ("drop", drop_script()),
        ("verify", verify_script()),
    ]
}

// --- the scripts ---

#[test]
fn scripts_snapshots() {
    for (name, sql) in all_scripts() {
        insta::assert_snapshot!(format!("pg_{name}"), sql);
    }
    insta::assert_snapshot!("pg_restore_list_filter", restore_list_filter());
}

#[test]
fn function_bodies_have_stable_hashes() {
    // The state of a live database is told by these hashes: a change of either body would make
    // zcd read every database it put on or off as "a body zcd did not write".
    assert_eq!(
        on_body_sha256(),
        "52ea38caf6981b626180ebb0f2197b40097ef8259edfc6fe02d9eba6283597ee"
    );
    assert_eq!(
        off_body_sha256(),
        "320b2a06125159fbebb4bc53f52697095d51a37f141de2189f4b78f45ad38ad7"
    );
    assert_ne!(ON_BODY, OFF_BODY);
}

#[test]
fn every_script_is_one_transaction_with_its_end() {
    let ends = [
        ("survey", "ROLLBACK;"),
        ("on", "COMMIT;"),
        ("off", "COMMIT;"),
        ("probe_on", "ROLLBACK;"),
        ("probe_off", "ROLLBACK;"),
        ("drop", "COMMIT;"),
        ("verify", "ROLLBACK;"),
    ];
    for ((name, sql), (end_name, end)) in all_scripts().into_iter().zip(ends) {
        assert_eq!(name, end_name);
        let statements: Vec<&str> = sql
            .lines()
            .map(str::trim)
            .filter(|line| {
                matches!(*line, "COMMIT;" | "ROLLBACK;")
                    || (line.starts_with("BEGIN") && line.ends_with(';'))
            })
            .collect();
        assert!(statements.len() == 2, "{name}: {statements:?}");
        assert!(statements[0].trim().starts_with("BEGIN"), "{name}");
        assert_eq!(statements[1].trim(), end, "{name}");
        assert!(
            sql.contains("SET LOCAL search_path = pg_catalog;"),
            "{name}"
        );
        // No session-level SET: through a pooler it would stay on a server connection that
        // other clients get next.
        for line in sql.lines() {
            let line = line.trim_start();
            assert!(
                !line.starts_with("SET ") || line.starts_with("SET LOCAL "),
                "{name}: {line}"
            );
        }
    }
    // survey and verify open their transaction read-only.
    assert!(survey_script().contains("BEGIN READ ONLY;"));
    assert!(verify_script().contains("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;"));
}

#[test]
fn on_locks_all_tables_in_one_statement_under_a_time_limit() {
    let sql = on_script();
    let lock = sql.find("EXECUTE 'LOCK TABLE '").expect("one LOCK TABLE");
    assert_eq!(sql.matches("LOCK TABLE").count(), 1);
    assert!(sql.contains("IN SHARE ROW EXCLUSIVE MODE"));
    let limit = sql.find("SET LOCAL statement_timeout = '5s';").unwrap();
    let lock_limit = sql.find("SET LOCAL lock_timeout = '5s';").unwrap();
    let unlimited = sql.find("SET LOCAL statement_timeout = 0;").unwrap();
    let schema = sql
        .find("CREATE SCHEMA IF NOT EXISTS zcd_maintenance;")
        .unwrap();
    let triggers = sql.find("CREATE TRIGGER zcd_maintenance_block").unwrap();
    assert!(lock_limit < lock && limit < lock && lock < unlimited);
    assert!(unlimited < schema && schema < triggers);
    // The tables in oid order, the order of the catalog query.
    assert!(sql.contains("string_agg(t::text, ', ' ORDER BY t::oid)"));
    // A timeout or deadlock comes back marked busy, so the whole transaction runs again.
    assert!(sql.contains("WHEN lock_not_available OR query_canceled OR deadlock_detected THEN"));
    assert!(sql.contains("RAISE EXCEPTION 'zcd-pg busy: %', SQLERRM;"));
    assert!(sql.contains(&format!("$body${ON_BODY}$body$")));
}

#[test]
fn off_replaces_the_body_without_locking_tables() {
    let sql = off_script();
    assert!(!sql.contains("LOCK TABLE"));
    assert!(!sql.contains("CREATE TRIGGER"));
    assert!(!sql.contains("DROP "));
    assert!(sql.contains(&format!("$body${OFF_BODY}$body$")));
    assert!(sql.contains("IF to_regnamespace('zcd_maintenance') IS NOT NULL THEN"));
}

#[test]
fn drop_waits_two_seconds_and_refuses_unless_off() {
    let sql = drop_script();
    assert!(sql.contains("SET LOCAL lock_timeout = '2s';"));
    assert!(sql.contains("SET LOCAL statement_timeout = '5s';"));
    let guard = sql.find("IF fn NOT IN ('off', 'absent') THEN").unwrap();
    let foreign = sql.find("IF foreign_objects > 0 THEN").unwrap();
    let drop = sql.find("DROP SCHEMA zcd_maintenance CASCADE;").unwrap();
    assert!(guard < drop && foreign < drop);
}

#[test]
fn state_is_told_by_the_hash_of_the_body() {
    for sql in [
        survey_script(),
        probe_script(Mode::On),
        probe_script(Mode::Off),
        drop_script(),
    ] {
        assert!(sql.contains(&format!("WHEN '{}' THEN 'on'", on_body_sha256())));
        assert!(sql.contains(&format!("WHEN '{}' THEN 'off'", off_body_sha256())));
        assert!(sql.contains("encode(sha256(convert_to(p.prosrc, 'UTF8')), 'hex')"));
    }
}

#[test]
fn probe_writes_every_table_and_checks_the_catalog() {
    for (mode, rule) in [
        (
            Mode::On,
            "IF NOT (fn = 'on' AND missing = 0 AND blocked = total - denied) THEN",
        ),
        (
            Mode::Off,
            "IF NOT (blocked = 0 AND fn IN ('off', 'absent')) THEN",
        ),
    ] {
        let sql = probe_script(mode);
        assert!(sql.contains(rule), "{mode:?}");
        assert!(sql.contains("EXECUTE format('DELETE FROM %s WHERE false', t);"));
        assert!(sql.contains("WHEN SQLSTATE '25006' THEN blocked := blocked + 1;"));
        assert!(sql.contains("tgenabled = 'O'"));
    }
}

/// Every dynamic statement of every script. A table name reaches one only as a `regclass`
/// (`%s` of a `regclass` prints it quoted) or through `%I`; nothing else is spliced in.
#[test]
fn dynamic_sql_quotes_every_name() {
    let allowed = [
        "EXECUTE 'LOCK TABLE ' || tables || ' IN SHARE ROW EXCLUSIVE MODE';",
        "EXECUTE format('CREATE TRIGGER zcd_maintenance_block'",
        "EXECUTE format('ALTER TABLE %s ENABLE TRIGGER zcd_maintenance_block', t);",
        "EXECUTE $q$CREATE OR REPLACE FUNCTION zcd_maintenance.block() RETURNS trigger LANGUAGE plpgsql AS $body$BEGIN RETURN NULL; END$body$$q$;",
        "EXECUTE format('DELETE FROM %s WHERE false', t);",
        "EXECUTE format('SELECT count(*) FROM ONLY %s', t) INTO n_rows;",
        "EXECUTE format('SELECT md5(coalesce(string_agg(k, E''\\n'' ORDER BY k COLLATE \"C\"), ''''))'",
        "EXECUTE format('SELECT last_value, is_called FROM %s', r.s) INTO seq_value, seq_called;",
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (name, sql) in all_scripts() {
        for line in sql.lines() {
            let line = line.trim();
            if line.contains("EXECUTE") && !line.contains("EXECUTE FUNCTION") {
                assert!(
                    allowed.contains(&line),
                    "{name}: unexpected dynamic SQL: {line}"
                );
                seen.insert(line.to_owned());
            }
        }
        for placeholder in ["%L", "quote_literal", "quote_nullable"] {
            assert!(!sql.contains(placeholder), "{name}: {placeholder}");
        }
    }
    assert_eq!(seen.len(), allowed.len());
    // The only values spliced into the LOCK are regclass texts, the md5 query gets its columns
    // through %I.
    let on = on_script();
    assert!(on.contains("FROM (SELECT c.oid::pg_catalog.regclass"));
    assert!(verify_script().contains("string_agg(format('%I', a.attname), ', ' ORDER BY k.ord)"));
    // The scripts take no input at all: the same text every time.
    assert_eq!(all_scripts(), all_scripts());
}

#[test]
fn tables_query_skips_system_schemas_zcd_and_extensions() {
    let on = on_script();
    for part in [
        "c.relkind IN ('r', 'p')",
        "n.nspname !~ '^pg_'",
        "n.nspname NOT IN ('information_schema', 'zcd_maintenance')",
        "d.deptype = 'e'",
        "ORDER BY c.oid",
    ] {
        assert!(on.contains(part), "{part}");
    }
}

// --- the restore list ---

/// Entries of a `pg_restore -l` list of a database in maintenance mode (taken from a local
/// Postgres 17), plus names that only look like zcd's.
#[cfg(unix)]
const TOC: &str = r#";
; Archive created at 2026-12-13 19:47:03 UTC
;     dbname: appdb
;
; Selected TOC Entries:
;
7; 2615 16402 SCHEMA - My Schema app
8; 2615 16449 SCHEMA - zcd_maintenance app
9; 2615 16460 SCHEMA - zcd_maintenance_old app
2; 3079 16387 EXTENSION - zcdtest
3478; 0 0 COMMENT - EXTENSION zcdtest
229; 1255 16450 FUNCTION zcd_maintenance block() app
230; 1255 16461 FUNCTION public zcd_maintenance_block() app
223; 1259 16403 TABLE My Schema Odd "Name" app
228; 1259 16428 TABLE public theirs other
3479; 0 0 ACL public TABLE theirs other
222; 1259 16394 TABLE public users app
226; 1259 16420 TABLE public zcd_maintenance_notes app
227; 1259 16421 TABLE public zcd_maintenance app
3469; 0 16420 TABLE DATA public zcd_maintenance_notes app
3466; 0 16394 TABLE DATA public users app
3481; 0 0 SEQUENCE SET public users_id_seq app
3305; 2606 16401 CONSTRAINT public users users_pkey app
3314; 2620 16452 TRIGGER My Schema Odd "Name" zcd_maintenance_block app
3319; 2620 16457 TRIGGER public theirs zcd_maintenance_block other
3313; 2620 16451 TRIGGER public users zcd_maintenance_block app
3320; 2620 16458 TRIGGER public users audit app
3321; 2620 16459 TRIGGER public users zcd_maintenance_block_audit app
"#;

#[test]
fn restore_list_filter_names_the_pattern() {
    assert_eq!(
        restore_list_filter(),
        format!("grep -Ev '{RESTORE_LIST_EXCLUDE}'")
    );
    assert!(!RESTORE_LIST_EXCLUDE.contains('\''));
}

/// The filter runs as the shell command the job runs (`sh -c`, `grep -Ev`).
#[cfg(unix)]
#[test]
#[allow(clippy::disallowed_types)]
fn restore_list_filter_drops_only_zcd_objects() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("sh")
        .arg("-c")
        .arg(restore_list_filter())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("sh and grep");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(TOC.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let kept = String::from_utf8(output.stdout).unwrap();
    let removed: Vec<&str> = TOC
        .lines()
        .filter(|line| !kept.lines().any(|k| k == *line))
        .collect();
    assert_eq!(
        removed,
        [
            "8; 2615 16449 SCHEMA - zcd_maintenance app",
            "229; 1255 16450 FUNCTION zcd_maintenance block() app",
            "3314; 2620 16452 TRIGGER My Schema Odd \"Name\" zcd_maintenance_block app",
            "3319; 2620 16457 TRIGGER public theirs zcd_maintenance_block other",
            "3313; 2620 16451 TRIGGER public users zcd_maintenance_block app",
        ]
    );
    assert_eq!(kept.lines().count(), TOC.lines().count() - 5);
}

// --- reading the output ---

const SURVEY: &[&str] = &[
    r#"psql:<stdin>:59: NOTICE:  zcd-pg {"kind" : "survey-table", "name" : "public.zcdtest_data", "partitioned" : false, "extension" : true, "owned" : false, "trigger" : false}"#,
    r#"psql:<stdin>:59: NOTICE:  zcd-pg {"kind" : "survey-table", "name" : "public.users", "partitioned" : false, "extension" : false, "owned" : true, "trigger" : true}"#,
    r#"psql:<stdin>:59: NOTICE:  zcd-pg {"kind" : "survey-table", "name" : "\"My Schema\".\"Odd \"\"Name\"\"\"", "partitioned" : false, "extension" : false, "owned" : true, "trigger" : true}"#,
    r#"psql:<stdin>:59: NOTICE:  zcd-pg {"kind" : "survey-table", "name" : "public.events", "partitioned" : true, "extension" : false, "owned" : true, "trigger" : true}"#,
    r#"psql:<stdin>:59: NOTICE:  zcd-pg {"kind" : "survey-table", "name" : "public.theirs", "partitioned" : false, "extension" : false, "owned" : false, "trigger" : true}"#,
    r#"psql:<stdin>:59: NOTICE:  zcd-pg {"kind" : "survey-done", "tables" : 5, "schema" : false, "function" : "absent", "foreign_objects" : 0, "server_version_num" : 170007, "database_bytes" : 7795203}"#,
];

#[test]
fn survey_of_a_live_database_reads_back() {
    let survey = Survey::parse(&log(SURVEY)).unwrap();
    assert_eq!(survey.tables.len(), 5);
    assert_eq!(
        survey.tables[2],
        SurveyTable {
            name: "\"My Schema\".\"Odd \"\"Name\"\"\"".to_owned(),
            partitioned: false,
            extension: false,
            owned: true,
            trigger: true,
        }
    );
    assert_eq!(survey.major_version(), 17);
    assert_eq!(survey.database_bytes, 7_795_203);
    let findings = survey.check().unwrap();
    assert_eq!(
        findings.tables,
        [
            "public.users",
            "\"My Schema\".\"Odd \"\"Name\"\"\"",
            "public.events",
            "public.theirs"
        ]
    );
    assert_eq!(findings.warnings.len(), 1);
    assert!(findings.warnings[0].starts_with("public.zcdtest_data belongs to an extension"));
    assert_eq!(findings.state, ReadOnlyState::Dropped);
}

fn survey_with(tables: Vec<SurveyTable>, function: FunctionState, foreign: u64) -> Survey {
    Survey {
        tables,
        schema: function != FunctionState::Absent || foreign > 0,
        function,
        foreign_objects: foreign,
        server_version_num: 160_004,
        database_bytes: 1 << 20,
    }
}

fn table(name: &str, extension: bool, trigger: bool) -> SurveyTable {
    SurveyTable {
        name: name.to_owned(),
        partitioned: false,
        extension,
        owned: trigger,
        trigger,
    }
}

#[test]
fn survey_refuses_what_maintenance_mode_cannot_cover() {
    let refused = survey_with(
        vec![
            table("public.a", false, true),
            table("public.locked_out", false, false),
            table("other.b", false, false),
            table("public.ext", true, false),
        ],
        FunctionState::Absent,
        0,
    )
    .check()
    .unwrap_err();
    assert_eq!(
        refused,
        SurveyRefusal::NoTrigger(vec!["public.locked_out".to_owned(), "other.b".to_owned()])
    );
    assert!(refused.to_string().contains("public.locked_out, other.b"));

    let foreign = survey_with(vec![table("public.a", false, true)], FunctionState::Off, 2);
    assert_eq!(foreign.check(), Err(SurveyRefusal::ForeignSchema(2)));

    let other = survey_with(vec![], FunctionState::Other, 0);
    assert_eq!(other.check(), Err(SurveyRefusal::ForeignFunction));

    for (function, state) in [
        (FunctionState::On, ReadOnlyState::On),
        (FunctionState::Off, ReadOnlyState::OffPendingDrop),
        (FunctionState::Absent, ReadOnlyState::Dropped),
    ] {
        let survey = survey_with(vec![table("public.a", false, true)], function, 0);
        assert_eq!(survey.check().unwrap().state, state);
    }
}

#[test]
fn incomplete_or_garbled_output_is_an_error() {
    let mut cut = log(SURVEY);
    cut.pop();
    assert_eq!(
        Survey::parse(&cut),
        Err(OutputError::Incomplete("survey-done"))
    );

    let mut short = log(SURVEY);
    short.remove(1);
    assert_eq!(
        Survey::parse(&short),
        Err(OutputError::Count {
            printed: 4,
            counted: 5
        })
    );

    let garbled = log(&[r#"NOTICE:  zcd-pg {"kind" : "survey-table", "name" : "a""#]);
    assert!(matches!(
        parse_lines(&garbled),
        Err(OutputError::Unreadable { .. })
    ));
    let unknown = log(&[r#"NOTICE:  zcd-pg {"kind" : "something-else"}"#]);
    assert!(parse_lines(&unknown).is_err());
    let extra_field = log(&[r#"NOTICE:  zcd-pg {"kind" : "on-done", "tables" : 1, "x" : 2}"#]);
    assert!(parse_lines(&extra_field).is_err());

    // Lines without the marker, and the marker without JSON (psql quoting the script), are not
    // findings.
    let noise = log(&[
        "NOTICE:  schema \"zcd_maintenance\" already exists, skipping",
        "LINE 3:     RAISE NOTICE 'zcd-pg %', json_build_object(",
        r#"psql:<stdin>:63: NOTICE:  zcd-pg {"kind" : "on-done", "tables" : 7}"#,
    ]);
    assert_eq!(parse_lines(&noise).unwrap(), [Line::OnDone { tables: 7 }]);
    assert_eq!(
        VerifyReport::parse(&log(&[])),
        Err(OutputError::Incomplete("verify-done"))
    );
    assert_eq!(
        ProbeReport::parse(&log(&[])),
        Err(OutputError::Incomplete("probe"))
    );
}

fn report(
    tables: u64,
    blocked: u64,
    denied: u64,
    missing: u64,
    function: FunctionState,
) -> ProbeReport {
    ProbeReport {
        tables,
        blocked,
        denied,
        missing_triggers: missing,
        function,
    }
}

/// Every probe report over small numbers: "on" and "off" never both hold, "on" means no table
/// took a write and every trigger is enabled, "off" means no write was refused.
#[test]
fn probe_verdicts_exhaustively() {
    let functions = [
        FunctionState::On,
        FunctionState::Off,
        FunctionState::Other,
        FunctionState::Absent,
    ];
    let mut on_count = 0;
    let mut off_count = 0;
    for tables in 0..=3u64 {
        for blocked in 0..=tables {
            for denied in 0..=tables - blocked {
                for missing in 0..=tables {
                    for function in functions {
                        let probe = report(tables, blocked, denied, missing, function);
                        let on = probe.matches(Mode::On);
                        let off = probe.matches(Mode::Off);
                        assert!(!(on && off), "{probe:?}");
                        if on {
                            on_count += 1;
                            assert_eq!(tables - blocked - denied, 0, "a table took a write");
                            assert_eq!(missing, 0);
                            assert_eq!(probe.state(), Some(ReadOnlyState::On));
                        }
                        if off {
                            off_count += 1;
                            assert_eq!(blocked, 0);
                            assert_ne!(probe.state(), Some(ReadOnlyState::On));
                        }
                        if function == FunctionState::Other {
                            assert!(!on && !off);
                            assert_eq!(probe.state(), None);
                        }
                    }
                }
            }
        }
    }
    assert!(on_count > 0 && off_count > 0);
}

#[test]
fn probe_record_trusts_only_a_successful_matching_run() {
    let at = Timestamp::parse("2026-12-13T10:00:00Z").unwrap();
    let line = r#"psql:<stdin>:58: NOTICE:  zcd-pg {"kind" : "probe", "expect" : "on", "tables" : 7, "blocked" : 7, "denied" : 0, "missing_triggers" : 0, "function" : "on"}"#;
    let good = ScriptRun {
        succeeded: true,
        log: log(&[line]),
    };
    let record = probe_record(at.clone(), Mode::On, &good);
    assert!(record.ok);
    assert_eq!(
        record.detail,
        "7 of 7 tables refused a write (0 not writable by the app's role), 0 without an enabled trigger, function on"
    );
    assert!(!probe_record(at.clone(), Mode::Off, &good).ok);
    let failed_after = ScriptRun {
        succeeded: false,
        log: log(&[line]),
    };
    assert!(!probe_record(at.clone(), Mode::On, &failed_after).ok);
    let refused_connection = ScriptRun {
        succeeded: false,
        log: log(&[
            "psql: error: connection to server at \"db\" failed: FATAL:  password authentication failed for user \"app\"",
        ]),
    };
    let record = probe_record(at, Mode::On, &refused_connection);
    assert!(!record.ok);
    assert_eq!(
        record.detail,
        "probe failed: FATAL:  password authentication failed for user \"app\""
    );
}

// --- runs and retries ---

const BUSY: &str =
    "psql:<stdin>:32: ERROR:  zcd-pg busy: canceling statement due to statement timeout";
const ON_DONE: &str = r#"psql:<stdin>:63: NOTICE:  zcd-pg {"kind" : "on-done", "tables" : 7}"#;

fn busy_run() -> ScriptRun {
    ScriptRun {
        succeeded: false,
        log: log(&[
            BUSY,
            "CONTEXT:  PL/pgSQL function inline_code_block line 20 at RAISE",
        ]),
    }
}

fn done_run() -> ScriptRun {
    ScriptRun {
        succeeded: true,
        log: log(&[ON_DONE]),
    }
}

#[test]
fn runs_are_classified() {
    assert_eq!(classify(&done_run()), RunOutcome::Done);
    assert_eq!(
        classify(&busy_run()),
        RunOutcome::Busy("busy: canceling statement due to statement timeout".to_owned())
    );
    let refused = ScriptRun {
        succeeded: false,
        log: log(&[
            "psql:<stdin>:52: ERROR:  zcd-pg refused: the maintenance function is on, not off: turn maintenance mode off first",
        ]),
    };
    assert!(
        matches!(classify(&refused), RunOutcome::Refused(m) if m.starts_with("refused: the maintenance function is on"))
    );
    // psql quoting a line of the script is not the database saying busy.
    let quoted = ScriptRun {
        succeeded: false,
        log: log(&[
            "psql:<stdin>:20: ERROR:  syntax error at or near \"RAISE\"",
            "LINE 12:     RAISE EXCEPTION 'zcd-pg busy: %', SQLERRM;",
        ]),
    };
    assert_eq!(
        classify(&quoted),
        RunOutcome::Failed("ERROR:  syntax error at or near \"RAISE\"".to_owned())
    );
    let silent = ScriptRun {
        succeeded: true,
        log: log(&["NOTICE:  something"]),
    };
    assert!(
        matches!(classify(&silent), RunOutcome::Failed(m) if m.contains("did not print its last line"))
    );
    let crashed = ScriptRun {
        succeeded: false,
        log: vec![],
    };
    assert!(matches!(classify(&crashed), RunOutcome::Failed(m) if m.contains("without an error")));
    // A finished line in a failed job (the COMMIT failed) is not done.
    let commit_failed = ScriptRun {
        succeeded: false,
        log: log(&[
            ON_DONE,
            "psql:<stdin>:64: ERROR:  could not serialize access",
        ]),
    };
    assert!(matches!(classify(&commit_failed), RunOutcome::Failed(_)));
}

fn retried(
    policy: RetryPolicy,
    runs: Vec<Result<ScriptRun, PortError>>,
) -> (Result<Vec<String>, ScriptError>, usize, Vec<Duration>) {
    let pause = RecordingPause::new();
    let queue = std::sync::Mutex::new(std::collections::VecDeque::from(runs));
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let result = block_on(run_with_retries(
        policy,
        &pause,
        "maintenance mode on",
        || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let next = queue.lock().unwrap().pop_front().expect("a scripted run");
            async move { next }
        },
    ));
    (result, calls.into_inner(), pause.pauses())
}

#[test]
fn on_is_tried_seven_times_ten_seconds_apart_then_stops() {
    assert_eq!(ON_RETRY.retries, 6);
    assert_eq!(ON_RETRY.delay, Duration::from_secs(10));
    let (result, calls, pauses) = retried(ON_RETRY, (0..7).map(|_| Ok(busy_run())).collect());
    assert_eq!(calls, 7);
    assert_eq!(pauses, vec![Duration::from_secs(10); 6]);
    let err = result.unwrap_err();
    assert!(matches!(err, ScriptError::Busy { attempts: 7, .. }));
    assert_eq!(
        err.to_string(),
        "a long write transaction kept a table locked through 7 attempts 10 s apart; nothing was changed (busy: canceling statement due to statement timeout)"
    );
}

#[test]
fn a_busy_database_that_frees_up_gets_through() {
    let (result, calls, pauses) = retried(
        ON_RETRY,
        vec![Ok(busy_run()), Ok(busy_run()), Ok(done_run())],
    );
    assert_eq!(result.unwrap(), log(&[ON_DONE]));
    assert_eq!(calls, 3);
    assert_eq!(pauses.len(), 2);
}

#[test]
fn refusals_failures_and_port_errors_are_not_retried() {
    let refused = ScriptRun {
        succeeded: false,
        log: log(&[
            "ERROR:  zcd-pg refused: schema zcd_maintenance holds 1 objects zcd did not create",
        ]),
    };
    let (result, calls, pauses) = retried(DROP_RETRY, vec![Ok(refused)]);
    assert!(matches!(result, Err(ScriptError::Refused(_))));
    assert_eq!((calls, pauses.len()), (1, 0));

    let failed = ScriptRun {
        succeeded: false,
        log: log(&["ERROR:  permission denied for schema public"]),
    };
    let (result, calls, _) = retried(ON_RETRY, vec![Ok(failed)]);
    assert!(
        matches!(result, Err(ScriptError::Failed(m)) if m == "ERROR:  permission denied for schema public")
    );
    assert_eq!(calls, 1);

    let (result, calls, _) = retried(
        ON_RETRY,
        vec![
            Ok(busy_run()),
            Err(PortError::Unavailable {
                message: "job quota".to_owned(),
            }),
        ],
    );
    assert!(matches!(
        result,
        Err(ScriptError::Port(PortError::Unavailable { .. }))
    ));
    assert_eq!(calls, 2);
}

#[test]
fn drop_is_tried_four_times() {
    let (result, calls, pauses) = retried(DROP_RETRY, (0..4).map(|_| Ok(busy_run())).collect());
    assert_eq!(calls, 4);
    assert_eq!(pauses.len(), 3);
    assert!(
        result
            .unwrap_err()
            .to_string()
            .starts_with("a long transaction kept a table locked through 4 attempts")
    );
}

// --- comparing a copy ---

fn verify(tables: &[(&str, u64, Option<&str>, bool)]) -> VerifyReport {
    VerifyReport {
        tables: tables
            .iter()
            .map(|(name, rows, md5, owner)| {
                (
                    (*name).to_owned(),
                    TableCheck {
                        rows: *rows,
                        pk_md5: md5.map(str::to_owned),
                        owner: *owner,
                        privileges: true,
                    },
                )
            })
            .collect(),
        sequences: [(
            "public.users_id_seq".to_owned(),
            SequenceCheck {
                owner: true,
                usage: true,
                last_value: Some(3),
                is_called: Some(true),
            },
        )]
        .into(),
        schemas: [(
            "public".to_owned(),
            zcd_core::reconcile::graduate::pg_sql::SchemaCheck {
                usage: true,
                create: true,
            },
        )]
        .into(),
        catalog: catalog(),
        maintenance_objects: 0,
    }
}

fn catalog() -> CatalogDigest {
    let digest = |n: u32| format!("{n} {:032x}", n);
    CatalogDigest {
        constraints: digest(3),
        indexes: digest(2),
        functions: digest(1),
        views: digest(0),
        triggers: digest(1),
        defaults: digest(1),
    }
}

const CATALOG_LINE: &str = r#"psql:<stdin>:89: NOTICE:  zcd-pg {"kind" : "verify-catalog", "constraints" : "3 00000000000000000000000000000003", "indexes" : "2 00000000000000000000000000000002", "functions" : "1 00000000000000000000000000000001", "views" : "0 00000000000000000000000000000000", "triggers" : "1 00000000000000000000000000000001", "defaults" : "1 00000000000000000000000000000001"}"#;

/// A constraint, index, function, view, trigger or column default the copy lost (or that differs)
/// is a mismatch, even when every table has its rows; a report without the catalog line is
/// incomplete.
#[test]
fn a_copy_without_every_definition_of_the_old_database_does_not_match() {
    let old = verify(&[("public.users", 3, Some("aa"), true)]);
    for kind in 0..6 {
        let mut new = old.clone();
        let field = match kind {
            0 => &mut new.catalog.constraints,
            1 => &mut new.catalog.indexes,
            2 => &mut new.catalog.functions,
            3 => &mut new.catalog.views,
            4 => &mut new.catalog.triggers,
            _ => &mut new.catalog.defaults,
        };
        *field = "0 d41d8cd98f00b204e9800998ecf8427e".to_owned();
        let found = compare_verify(&old, &new);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            matches!(&found[0], VerifyMismatch::Catalog { new, .. } if new == "0"),
            "{found:?}"
        );
    }
    let without = log(&[
        r#"psql:<stdin>:89: NOTICE:  zcd-pg {"kind" : "verify-done", "tables" : 0, "maintenance_objects" : 0}"#,
    ]);
    assert_eq!(
        VerifyReport::parse(&without),
        Err(OutputError::Incomplete("verify-catalog"))
    );
}

#[test]
fn verify_output_of_a_live_database_reads_back() {
    let lines = log(&[
        r#"psql:<stdin>:89: NOTICE:  zcd-pg {"kind" : "verify-table", "name" : "public.users", "rows" : 3, "pk_md5" : "2ed3417d6959f2d646292424c70ae0db", "owner" : true, "privileges" : true}"#,
        r#"psql:<stdin>:89: NOTICE:  zcd-pg {"kind" : "verify-table", "name" : "public.nopk", "rows" : 1, "pk_md5" : null, "owner" : true, "privileges" : true}"#,
        r#"psql:<stdin>:89: NOTICE:  zcd-pg {"kind" : "verify-sequence", "name" : "public.users_id_seq", "owner" : true, "usage" : true, "last_value" : 3, "is_called" : true}"#,
        r#"psql:<stdin>:89: NOTICE:  zcd-pg {"kind" : "verify-schema", "name" : "public", "usage" : true, "create" : true}"#,
        CATALOG_LINE,
        r#"psql:<stdin>:89: NOTICE:  zcd-pg {"kind" : "verify-done", "tables" : 2, "maintenance_objects" : 0}"#,
    ]);
    let report = VerifyReport::parse(&lines).unwrap();
    assert_eq!(
        report,
        verify(&[
            (
                "public.users",
                3,
                Some("2ed3417d6959f2d646292424c70ae0db"),
                true
            ),
            ("public.nopk", 1, None, true),
        ])
    );
    assert!(compare_verify(&report, &report).is_empty());
}

#[test]
fn every_difference_of_a_copy_is_named() {
    let old = verify(&[
        ("public.users", 3, Some("aa"), false),
        ("public.events", 1, Some("bb"), true),
        ("public.gone", 1, None, true),
    ]);
    // The old database's owners do not matter.
    let same = verify(&[
        ("public.users", 3, Some("aa"), true),
        ("public.events", 1, Some("bb"), true),
        ("public.gone", 1, None, true),
    ]);
    assert!(compare_verify(&old, &same).is_empty());

    let mut new = verify(&[
        ("public.users", 2, Some("aa"), true),
        ("public.events", 1, Some("cc"), false),
        ("public.extra", 0, None, true),
    ]);
    new.tables.get_mut("public.extra").unwrap().privileges = false;
    new.sequences
        .get_mut("public.users_id_seq")
        .unwrap()
        .last_value = Some(2);
    new.sequences.get_mut("public.users_id_seq").unwrap().owner = false;
    new.schemas.clear();
    new.schemas.insert(
        "other".to_owned(),
        zcd_core::reconcile::graduate::pg_sql::SchemaCheck {
            usage: true,
            create: false,
        },
    );
    new.maintenance_objects = 3;
    let found: Vec<String> = compare_verify(&old, &new)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        found,
        [
            "the new database already holds 3 maintenance objects of zcd: the restore list was not filtered",
            "table public.events: the primary keys differ between the old and the new database",
            "table public.gone is missing in the new database",
            "table public.users: 3 rows in the old database, 2 in the new one",
            "table public.events in the new database is not owned by the app's role",
            "table public.extra is in the new database but not in the old one",
            "table public.extra in the new database: the app's role may not select, insert, update and delete",
            "sequence public.users_id_seq: its value differs between the old and the new database",
            "sequence public.users_id_seq in the new database is not owned by the app's role or not usable by it",
            "schema public is missing in the new database",
            "schema other in the new database: the app's role may not use it and create in it",
        ]
    );
    let mut no_sequence = verify(&[]);
    no_sequence.sequences.clear();
    assert_eq!(
        compare_verify(&verify(&[]), &no_sequence),
        [VerifyMismatch::MissingSequence(
            "public.users_id_seq".to_owned()
        )]
    );
}
