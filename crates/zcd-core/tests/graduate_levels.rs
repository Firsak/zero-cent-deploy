//! The stop threshold of a graduated app gives the same projection and level as the kill
//! switch: every case of `killswitch/tests/fixtures/graduate_levels.json` (written by the Python
//! tests from the kill switch's own arithmetic) is checked against the CLI's functions.

use serde::Deserialize;
use zcd_core::ks_state::{Amount, Timestamp};
use zcd_core::reconcile::graduate::ceiling::{ceiling_level, projected_spend, stop_threshold};

#[derive(Debug, Deserialize)]
struct Case {
    cost: String,
    fixed: String,
    interval: String,
    at: String,
    rate: String,
    ceiling: String,
    projected: Option<String>,
    threshold: bool,
    level: u8,
}

fn amount(text: &str) -> Amount {
    text.parse()
        .unwrap_or_else(|_| panic!("`{text}` is a canonical amount"))
}

fn timestamp(text: &str) -> Timestamp {
    Timestamp::parse(text).unwrap_or_else(|_| panic!("`{text}` is a timestamp"))
}

fn cases() -> Vec<Case> {
    serde_json::from_str(include_str!(
        "../../../killswitch/tests/fixtures/graduate_levels.json"
    ))
    .expect("the shared cases parse")
}

#[test]
fn the_cli_and_the_kill_switch_agree_on_every_shared_case() {
    let cases = cases();
    assert!(cases.len() > 200, "the case file is complete");
    for case in &cases {
        let (cost, fixed, rate, ceiling) = (
            amount(&case.cost),
            amount(&case.fixed),
            amount(&case.rate),
            amount(&case.ceiling),
        );
        let (interval, at) = (timestamp(&case.interval), timestamp(&case.at));
        let projected = projected_spend(cost, fixed, &interval, &at, rate);
        assert_eq!(
            projected.map(|value| value.to_string()),
            case.projected,
            "projection of {case:?}"
        );
        assert_eq!(
            stop_threshold(cost, fixed, &interval, &at, rate, ceiling),
            case.threshold,
            "threshold of {case:?}"
        );
        assert_eq!(
            ceiling_level(cost, fixed, &interval, &at, rate, ceiling).as_u8(),
            case.level,
            "level of {case:?}"
        );
    }
}

#[test]
fn the_shared_cases_cover_every_level() {
    let levels: std::collections::BTreeSet<u8> = cases().iter().map(|case| case.level).collect();
    assert_eq!(levels.into_iter().collect::<Vec<_>>(), vec![0, 50, 100]);
}
