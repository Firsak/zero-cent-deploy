//! The fixture loader reads JSON relative to the calling crate.

use serde_json::json;
use zcd_testkit::fixtures::{load_json, load_recorded};
use zcd_testkit::{FixtureError, fixture, recorded};

#[test]
fn macros_resolve_paths_against_the_calling_crate() {
    let plain = fixture!("tests/fixtures/plain.json").expect("plain fixture");
    assert_eq!(plain, json!({"answer": 42, "list": [1, 2, 3]}));

    let response = recorded!("tests/fixtures/recorded/sample_service.json").expect("recorded");
    assert_eq!(response.status, 200);
    assert_eq!(response.body["ingress"], "INGRESS_TRAFFIC_ALL");
}

#[test]
fn functions_take_an_explicit_crate_root() {
    let root = env!("CARGO_MANIFEST_DIR");
    assert_eq!(
        load_json(root, "./tests/fixtures/plain.json").expect("plain")["answer"],
        42
    );
    assert_eq!(
        load_recorded(root, "tests/fixtures/recorded/sample_service.json")
            .expect("recorded")
            .status,
        200
    );
}

#[test]
fn loader_errors_name_the_file_and_the_problem() {
    let missing = fixture!("tests/fixtures/does-not-exist.json").expect_err("missing file");
    assert!(matches!(missing, FixtureError::Io { .. }), "{missing}");
    assert!(
        missing.to_string().contains("does-not-exist.json"),
        "{missing}"
    );

    let broken = fixture!("tests/fixtures/broken.json").expect_err("invalid JSON");
    assert!(matches!(broken, FixtureError::Json { .. }), "{broken}");

    let shape = recorded!("tests/fixtures/not_recorded.json").expect_err("wrong shape");
    assert!(matches!(shape, FixtureError::Shape { .. }), "{shape}");

    let escape = fixture!("../zcd-core/Cargo.toml").expect_err("outside the crate");
    assert!(matches!(escape, FixtureError::Path(_)), "{escape}");
}
