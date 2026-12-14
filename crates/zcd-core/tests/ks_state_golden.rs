//! Contract test of the kill-switch state: every golden file the
//! Python kill switch owns in `killswitch/tests/fixtures/state/` parses into `KsState` and
//! serialises back to the identical canonical bytes; files named `corrupt_*` are refused. The
//! same holds for the prices objects of a graduated app (`fixtures/prices/`, hashes in
//! `SHA256SUMS`), and both readers judge the seeded corpus `fixtures/graduate_states.jsonl`
//! alike.
//!
//! The directories are listed at test time, so a golden file added on the Python side is
//! covered without touching this test. Reading fixtures needs `std::fs`, which the crate's clippy.toml
//! forbids in library code.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::fs;
use std::path::PathBuf;

use zcd_core::ks_state::{
    AckMode, HardStopMode, IntentStatus, KsState, OnCeiling, STATE_SCHEMA, STATE_SCHEMA_GRADUATE,
    TripLevel,
};
use zcd_core::plan::sha256_hex;
use zcd_core::reconcile::graduate::labels;
use zcd_core::reconcile::graduate::prices::{GraduatePrices, PriceKind};

/// Golden files both readers must refuse start with this prefix.
const CORRUPT_PREFIX: &str = "corrupt_";

/// `killswitch/tests/fixtures/` relative to this crate.
fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../killswitch/tests/fixtures")
}

/// `killswitch/tests/fixtures/state/` relative to this crate.
fn golden_dir() -> PathBuf {
    fixtures_dir().join("state")
}

fn golden_files() -> Vec<(String, Vec<u8>)> {
    json_files(golden_dir())
}

fn json_files(dir: PathBuf) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("golden directory {} exists: {err}", dir.display()))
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
        if name.starts_with(CORRUPT_PREFIX) {
            assert!(KsState::parse(bytes).is_err(), "{name} must be refused");
            continue;
        }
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

#[test]
fn graduate_golden_states_carry_the_expected_meaning() {
    let files = golden_files();
    let state = |wanted: &str| {
        let (_, bytes) = files
            .iter()
            .find(|(name, _)| name == wanted)
            .unwrap_or_else(|| panic!("{wanted} is missing"));
        KsState::parse(bytes).expect("valid golden state")
    };
    let prices = fs::read(fixtures_dir().join("prices/eur.json")).expect("eur prices golden");

    let fresh = state("graduate_fresh.json");
    assert_eq!(fresh.schema, STATE_SCHEMA_GRADUATE);
    let graduate = fresh.graduate.clone().expect("graduate");
    assert_eq!(graduate.on_ceiling, OnCeiling::Stop);
    assert_eq!(graduate.ceiling.to_string(), "10");
    assert_eq!(graduate.fixed_monthly.to_string(), "8");
    assert_eq!(graduate.prices_sha256, sha256_hex(&prices));
    assert_eq!(fresh.hard_stop.mode, HardStopMode::Off);
    assert_eq!(
        KsState::fresh_graduate(fresh.hard_stop.clone(), graduate),
        fresh
    );

    let tripped = state("graduate_tripped50.json");
    assert_eq!(tripped.trip_level, TripLevel::L50);
    assert!(tripped.graduate.is_some());

    let alert = state("graduate_alert.json");
    let graduate = alert.graduate.expect("graduate");
    assert_eq!(graduate.on_ceiling, OnCeiling::Alert);
    let recorded = graduate.ceiling_alert.expect("ceiling_alert");
    assert_eq!(recorded.cost.to_string(), "10.25");
    assert_eq!(alert.trip_level, TripLevel::L0);

    let unlink = state("graduate_unlink.json");
    assert_eq!(unlink.trip_level, TripLevel::L100);
    assert_eq!(unlink.hard_stop.mode, HardStopMode::On);
    assert_eq!(
        unlink.graduate.expect("graduate").on_ceiling,
        OnCeiling::Unlink
    );
    assert_eq!(unlink.intent.expect("intent").status, IntentStatus::Done);

    // Downgrade: without graduate the same object is a schema 1 state again.
    let mut back = state("graduate_fresh.json");
    back.set_graduate(None);
    assert_eq!(back.schema, STATE_SCHEMA);
    let bytes = back.to_canonical_bytes().expect("encodes");
    assert!(!String::from_utf8_lossy(&bytes).contains("graduate"));
    KsState::parse(&bytes).expect("schema 1 again");
}

#[test]
fn corrupt_golden_states_are_the_two_schema_mismatches() {
    let names: Vec<String> = golden_files()
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| name.starts_with(CORRUPT_PREFIX))
        .collect();
    assert_eq!(
        names,
        ["corrupt_v1_with_graduate.json", "corrupt_v2_without.json"]
    );
}

#[derive(serde::Deserialize)]
struct CorpusLine {
    ok: bool,
    text: String,
}

#[test]
fn both_readers_judge_the_graduate_corpus_alike() {
    let corpus =
        fs::read_to_string(fixtures_dir().join("graduate_states.jsonl")).expect("corpus readable");
    let mut counts = (0, 0);
    for (index, line) in corpus.lines().enumerate() {
        let line: CorpusLine = serde_json::from_str(line).expect("corpus line");
        let parsed = KsState::parse(line.text.as_bytes());
        if line.ok {
            counts.0 += 1;
            let state = parsed.unwrap_or_else(|err| panic!("line {index}: {err}"));
            assert_eq!(state.schema, STATE_SCHEMA_GRADUATE, "line {index}");
            let written = state.to_canonical_bytes().expect("encodes");
            assert_eq!(
                String::from_utf8_lossy(&written),
                line.text,
                "line {index} must serialise back to the same bytes"
            );
        } else {
            counts.1 += 1;
            assert!(
                parsed.is_err(),
                "line {index} must be refused: {}",
                line.text
            );
        }
    }
    assert!(counts.0 > 50 && counts.0 == counts.1, "{counts:?}");
}

#[test]
fn prices_goldens_round_trip_and_hash_like_python() {
    let sums = fs::read_to_string(fixtures_dir().join("prices/SHA256SUMS")).expect("SHA256SUMS");
    let files = json_files(fixtures_dir().join("prices"));
    let mut valid = 0;
    for (name, bytes) in &files {
        if name.starts_with(CORRUPT_PREFIX) {
            assert!(
                GraduatePrices::parse(bytes).is_err(),
                "{name} must be refused"
            );
            continue;
        }
        valid += 1;
        let prices = GraduatePrices::parse(bytes).unwrap_or_else(|err| panic!("{name}: {err}"));
        let written = prices.to_canonical_bytes().expect("encodes");
        assert_eq!(
            String::from_utf8_lossy(&written),
            String::from_utf8_lossy(bytes),
            "{name} must serialise back to the same canonical bytes"
        );
        let digest = prices.prices_sha256().expect("hash");
        assert!(
            sums.lines().any(|line| line == format!("{digest}  {name}")),
            "{name}: {digest} is not in SHA256SUMS"
        );
    }
    assert_eq!(valid, sums.lines().count(), "every listed file exists");
    let full = GraduatePrices::parse(
        &fs::read(fixtures_dir().join("prices/usd_full.json")).expect("usd_full"),
    )
    .expect("valid");
    assert!(
        PriceKind::ALL
            .iter()
            .all(|kind| full.price_of(*kind).is_some())
    );
}

#[test]
fn graduate_labels_match_the_python_constants() {
    let python = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../killswitch/zcd_killswitch/state.py"),
    )
    .expect("state.py readable");
    for (name, value) in [
        ("LABEL_GRADUATE", labels::LABEL_GRADUATE),
        ("LABEL_GRADUATED_TO", labels::LABEL_GRADUATED_TO),
        ("LABEL_GRADUATE_PRIVATE", labels::LABEL_GRADUATE_PRIVATE),
        ("LABEL_MAINTENANCE", labels::LABEL_MAINTENANCE),
        ("MAINTENANCE_ON", labels::MAINTENANCE_ON),
        ("LABEL_GRAD_CEILING", labels::LABEL_GRAD_CEILING),
        ("LABEL_GRAD_FIXED", labels::LABEL_GRAD_FIXED),
        ("LABEL_GRAD_CURRENCY", labels::LABEL_GRAD_CURRENCY),
        ("LABEL_GRAD_ON_CEILING", labels::LABEL_GRAD_ON_CEILING),
        ("LABEL_GRAD_BUDGET", labels::LABEL_GRAD_BUDGET),
        ("LABEL_GRAD_PRICES", labels::LABEL_GRAD_PRICES),
    ] {
        let line = format!("{name} = \"{value}\"");
        assert!(python.contains(&line), "state.py must define {line}");
    }
}
