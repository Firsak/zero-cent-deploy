//! The ceiling mirrors of a graduated app read the same on both sides: every case of
//! `killswitch/tests/fixtures/graduate_mirrors.json` (written by the Python tests from the kill
//! switch's own parser, which rebuilds `graduate` from these labels when its state is lost) is
//! checked against the CLI's `Mirrors`, and the ISO 4217 minor-unit table against every
//! three-letter code.

use std::collections::BTreeMap;

use serde::Deserialize;
use zcd_core::ports::Labels;
use zcd_core::reconcile::graduate::ceiling::minor_units;
use zcd_core::reconcile::graduate::labels::LABEL_GRADUATE;
use zcd_core::reconcile::graduate::mirrors::Mirrors;
use zcd_core::reconcile::graduate::prices::GraduatePrices;

#[derive(Debug, Deserialize)]
struct Shared {
    minor_units: BTreeMap<String, u32>,
    cases: Vec<Case>,
}

#[derive(Debug, Deserialize)]
struct Case {
    name: String,
    labels: Labels,
    prices: Option<String>,
    mirrors: Option<Parsed>,
    graduate: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Parsed {
    ceiling: String,
    fixed_monthly: String,
    currency: String,
    on_ceiling: String,
    budget_id: String,
    prices_prefix: String,
}

fn shared() -> Shared {
    serde_json::from_str(include_str!(
        "../../../killswitch/tests/fixtures/graduate_mirrors.json"
    ))
    .expect("the shared cases parse")
}

#[test]
fn the_cli_and_the_kill_switch_read_every_shared_case_alike() {
    let shared = shared();
    assert!(shared.cases.len() > 60, "the case file is complete");
    for case in &shared.cases {
        let mirrors = Mirrors::parse(&case.labels);
        let parsed = mirrors.as_ref().map(|m| Parsed {
            ceiling: m.ceiling().to_string(),
            fixed_monthly: m.fixed_monthly().to_string(),
            currency: m.currency().to_owned(),
            on_ceiling: m.on_ceiling().label().to_owned(),
            budget_id: m.budget_id().to_owned(),
            prices_prefix: m.prices_prefix().to_owned(),
        });
        assert_eq!(parsed, case.mirrors, "mirrors of `{}`", case.name);
        if let Some(m) = &mirrors {
            assert!(m.matches(&case.labels), "`{}` round-trips", case.name);
        }

        let prices = case
            .prices
            .as_deref()
            .and_then(|text| GraduatePrices::parse(text.as_bytes()).ok());
        let app = case.labels.get(LABEL_GRADUATE).map_or("", String::as_str);
        let graduate = mirrors
            .zip(prices)
            .and_then(|(m, prices)| m.rebuild(app, &prices))
            .map(|state| serde_json::to_value(state).expect("a state serialises"));
        assert_eq!(graduate, case.graduate, "graduate of `{}`", case.name);
    }
}

#[test]
fn the_minor_unit_tables_agree_on_every_three_letter_code() {
    let table = shared().minor_units;
    let mut known = 0;
    for a in b'A'..=b'Z' {
        for b in b'A'..=b'Z' {
            for c in b'A'..=b'Z' {
                let code = String::from_utf8(vec![a, b, c]).expect("ascii");
                assert_eq!(minor_units(&code), table.get(&code).copied(), "{code}");
                known += usize::from(minor_units(&code).is_some());
            }
        }
    }
    assert_eq!(known, table.len());
}
