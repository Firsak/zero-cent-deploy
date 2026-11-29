//! Contract test of the kill-switch state: every golden file the
//! Python kill switch owns in `killswitch/tests/fixtures/state/` parses into `KsState` and
//! serialises back to the identical canonical bytes.
//!
//! The directory is listed at test time, so a golden file added on the Python side is covered
//! without touching this test. Reading fixtures needs `std::fs`, which the crate's clippy.toml
//! forbids in library code.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::fs;
use std::path::PathBuf;

use zcd_core::ks_state::{AckMode, HardStopMode, KsState, TripLevel};

/// `killswitch/tests/fixtures/state/` relative to this crate.
fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../killswitch/tests/fixtures/state")
}

fn golden_files() -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(golden_dir())
        .expect("golden directory killswitch/tests/fixtures/state exists")
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .map(|path| {
            let name = path
                .file_name()
                .expect("file name")
                .to_string_lossy()
                .into_owned();
            (name, fs::read(&path).expect("golden file readable"))
        })
        .collect();
    files.sort();
    files
}

#[test]
fn every_golden_state_round_trips_byte_for_byte() {
    let files = golden_files();
    assert!(
        files.len() >= 7,
        "expected the 7 golden states, found {}",
        files.len()
    );
    for (name, bytes) in &files {
        let state = KsState::parse(bytes).unwrap_or_else(|err| panic!("{name}: {err}"));
        let written = state
            .to_canonical_bytes()
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(
            String::from_utf8_lossy(&written),
            String::from_utf8_lossy(bytes),
            "{name} must serialise back to the same canonical bytes"
        );
    }
}

#[test]
fn golden_states_carry_the_expected_meaning() {
    let files = golden_files();
    let state = |wanted: &str| {
        let (_, bytes) = files
            .iter()
            .find(|(name, _)| name == wanted)
            .unwrap_or_else(|| panic!("{wanted} is missing"));
        KsState::parse(bytes).expect("valid golden state")
    };

    let fresh = state("fresh.json");
    assert_eq!(fresh.trip_level, TripLevel::L0);
    assert_eq!(fresh.hard_stop.mode, HardStopMode::On);
    assert_eq!(KsState::fresh(fresh.hard_stop.clone()), fresh);

    let rebuilt = state("rebuilt.json");
    assert!(rebuilt.rebuilt);
    assert_eq!(rebuilt.trip_level, TripLevel::L50);

    let raised = state("revived_raise_budget.json");
    let ack = raised.ack.expect("ack");
    assert_eq!(ack.mode, AckMode::RaiseBudget);
    assert_eq!(ack.budget_amount.map(|a| a.to_string()), Some("3".into()));
    assert_eq!(
        ack.cost_at_ack
            .iter()
            .map(|(interval, cost)| (interval.as_str().to_owned(), cost.to_string()))
            .collect::<Vec<_>>(),
        [
            ("2026-10-01T07:00:00Z".to_owned(), "0.12".to_owned()),
            ("2026-11-01T07:00:00Z".to_owned(), "1.05".to_owned()),
        ]
    );
}
