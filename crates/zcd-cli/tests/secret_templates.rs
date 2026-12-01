//! The Rust loader of bundle-mode app secrets (`templates/secrets/zcd_secrets.rs`, printed by
//! `zcd secret snippet rust`) compiles as written and parses what zcd stores. The other languages'
//! loaders are run by `tests/secrets/run.sh`.

#[path = "../../../templates/secrets/zcd_secrets.rs"]
#[allow(dead_code)]
mod zcd_secrets;

#[test]
fn the_rust_loader_parses_a_json_object_of_strings() {
    let values = zcd_secrets::parse(
        r#" {"MARKER": "plain", "NEXT": "a\"b\\c\/\n\u00e9\ud83d\ude00", "EMPTY": ""} "#,
    )
    .expect("valid");
    assert_eq!(values["MARKER"], "plain");
    assert_eq!(values["NEXT"], "a\"b\\c/\n\u{e9}\u{1f600}");
    assert_eq!(values["EMPTY"], "");
    assert!(zcd_secrets::parse("{}").expect("empty").is_empty());
}

#[test]
fn the_rust_loader_refuses_anything_else_without_the_value() {
    for bad in [
        r#"{"MARKER": plain-LEAKMARK}"#,
        r#"["plain-LEAKMARK"]"#,
        r#"{"MARKER": 1}"#,
        r#"{"MARKER": "plain-LEAKMARK""#,
        r#"{"MARKER": "plain-LEAKMARK"} x"#,
        r#"{"A": "\ud800"}"#,
        "{\"A\": \"line\nbreak\"}",
        "",
    ] {
        let err = zcd_secrets::parse(bad).expect_err(bad);
        assert!(!err.contains("LEAKMARK"));
        assert!(err.contains("ZCD_SECRETS"));
    }
}

#[test]
fn what_zcd_stores_is_what_the_loader_reads() {
    let stored = serde_json::to_string(&std::collections::BTreeMap::from([
        ("MARKER", "with \"quotes\", \\ and \u{1f511}"),
        ("OTHER", "x"),
    ]))
    .expect("json");
    let values = zcd_secrets::parse(&stored).expect("valid");
    assert_eq!(values["MARKER"], "with \"quotes\", \\ and \u{1f511}");
}

#[test]
fn every_loader_skips_the_names_zcd_refuses() {
    use zcd_core::manifest::{RESERVED_ENV_NAMES, RESERVED_ENV_PREFIXES, secret_name_problem};
    // The Rust loader agrees with zcd's own rule, name by name.
    for name in [
        "API_KEY",
        "_X",
        "ABC9",
        "PORT",
        "PORTS",
        "K_SERVICE",
        "CLOUD_RUN_JOB",
        "X_GOOGLE_A",
        "ZCD_SECRETS",
        "ZCD_SECRETS_KEYS",
        "lower",
        "1ABC",
        "A-B",
        "",
        "K",
        "ZC",
    ] {
        let parsed = zcd_secrets::parse(&format!(r#"{{"{name}": "v"}}"#)).expect("valid");
        assert_eq!(
            parsed.contains_key(name),
            secret_name_problem(name).is_none(),
            "{name}"
        );
    }
    // Every template names the same reserved names and prefixes.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/secrets");
    for entry in std::fs::read_dir(&dir).expect("templates") {
        let path = entry.expect("entry").path();
        if !path.is_file() {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read");
        for name in RESERVED_ENV_NAMES.iter().chain(&RESERVED_ENV_PREFIXES) {
            assert!(
                text.contains(&format!("\"{name}\"")) || text.contains(&format!("'{name}'")),
                "{} lacks {name}",
                path.display()
            );
        }
        assert!(
            text.contains("[A-Z_][A-Z0-9_]*") || path.extension().is_some_and(|ext| ext == "rs"),
            "{} lacks the name pattern",
            path.display()
        );
    }
}
