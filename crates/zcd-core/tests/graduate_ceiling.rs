//! Properties of the ceiling plan, the stop threshold and the label mirrors of a graduated app,
//! checked by exhaustive enumeration over grids of values (no random generator: every run checks
//! the same cases). The oracles use only [`Amount`]'s own exact operations.

use std::collections::BTreeMap;
use std::time::{Duration, UNIX_EPOCH};

use zcd_core::ks_state::{Amount, CeilingAlert, GraduateState, OnCeiling, Timestamp, TripLevel};
use zcd_core::ports::Labels;
use zcd_core::reconcile::graduate::ceiling::{
    CeilingError, CeilingInputs, CeilingPlan, FixedCost, RunPrices, ceiling_level,
    fits_minor_units, format_money, minor_units, plan_ceiling, projected_spend, stop_threshold,
};
use zcd_core::reconcile::graduate::labels::MIRROR_LABELS;
use zcd_core::reconcile::graduate::mirrors::Mirrors;
use zcd_core::reconcile::graduate::prices::{GraduatePrices, PriceItem, PriceKind};

fn amount(text: &str) -> Amount {
    text.parse()
        .unwrap_or_else(|_| panic!("`{text}` is canonical"))
}

fn add(a: Amount, b: Amount) -> Amount {
    a.checked_add(b).expect("no overflow")
}

fn sub(a: Amount, b: Amount) -> Amount {
    add(a, b.checked_mul(-1).expect("no overflow"))
}

fn mul(a: Amount, factor: i64) -> Amount {
    a.checked_mul(factor).expect("no overflow")
}

/// One minor unit of a currency.
fn minor(currency: &str) -> Amount {
    match minor_units(currency).expect("known currency") {
        0 => amount("1"),
        digits => amount(&format!("0.{}1", "0".repeat(digits as usize - 1))),
    }
}

const CURRENCIES: [&str; 3] = ["EUR", "JPY", "KWD"];

/// R_min, 1 EUR in the currency (test rates, not a quote).
fn reserve_min_of(currency: &str) -> Amount {
    match currency {
        "EUR" => amount("1"),
        "JPY" => amount("180"),
        "KWD" => amount("0.325"),
        other => panic!("no test rate for {other}"),
    }
}

fn run_prices() -> [RunPrices; 2] {
    [
        RunPrices {
            cpu_active: amount("0.000021853"),
            memory_active: amount("0.000002276"),
            cpu_idle: amount("0.0000023"),
            memory_idle: amount("0.00000025"),
        },
        RunPrices {
            cpu_active: Amount::ZERO,
            memory_active: Amount::ZERO,
            cpu_idle: Amount::ZERO,
            memory_idle: Amount::ZERO,
        },
    ]
}

/// (min, max, cpu, memory MiB).
const RUN_SHAPES: [(u32, u32, u32, u32); 4] = [
    (0, 1, 1, 512),
    (1, 10, 1, 512),
    (2, 20, 2, 2048),
    (10, 100, 8, 32768),
];

fn fixed_sets() -> Vec<Vec<FixedCost>> {
    let cost = |what: &str, monthly: &str| FixedCost {
        what: what.to_owned(),
        monthly: amount(monthly),
    };
    vec![
        vec![],
        vec![cost("Cloud SQL instance", "6.98")],
        vec![
            cost("Cloud SQL instance", "6.98"),
            cost("Firestore storage", "1.234567"),
        ],
    ]
}

const VARIABLE: [&str; 3] = ["0", "0.333", "12.5"];

/// Every input combination of the grid, with `cloud_run_cap = auto` and the given action.
fn grid(on_ceiling: OnCeiling) -> Vec<CeilingInputs> {
    let mut all = Vec::new();
    for currency in CURRENCIES {
        for run_prices in run_prices() {
            for (min_instances, max_instances, cpu, memory_mib) in RUN_SHAPES {
                for fixed in fixed_sets() {
                    for variable_run in VARIABLE {
                        for variable_other in VARIABLE {
                            all.push(CeilingInputs {
                                currency: currency.to_owned(),
                                ceiling: amount("1"),
                                on_ceiling,
                                cloud_run_cap: None,
                                fixed: fixed.clone(),
                                min_instances,
                                max_instances,
                                cpu,
                                memory_mib,
                                run_prices,
                                variable_run: amount(variable_run),
                                variable_other: amount(variable_other),
                                reserve_min: Some(reserve_min_of(currency)),
                            });
                        }
                    }
                }
            }
        }
    }
    all
}

/// The plan of a result, accepted or refused; `None` for invalid inputs.
fn numbers(result: &Result<CeilingPlan, CeilingError>) -> Option<(&CeilingPlan, bool)> {
    match result {
        Ok(plan) => Some((plan, true)),
        Err(CeilingError::Refused(refusal)) => Some((&refusal.plan, false)),
        Err(CeilingError::Invalid(_)) => None,
    }
}

/// The smallest passing ceiling the refusal of a one-minor-unit ceiling reports (the reserve
/// alone is at least R_min, more than one minor unit, so that ceiling is always refused).
fn min_p(inputs: &CeilingInputs) -> Amount {
    match plan_ceiling(&CeilingInputs {
        ceiling: minor(&inputs.currency),
        ..inputs.clone()
    }) {
        Err(CeilingError::Refused(refusal)) => refusal.min_p,
        other => panic!("{inputs:?} → {other:?}"),
    }
}

/// `x · 1024` for the per-instance monthly formulas, exactly: `count · seconds ·
/// (cpu · cpu_price · 1024 + memory_mib · memory_price)`.
fn instance_cost_1024(
    count: u32,
    seconds: i64,
    cpu: u32,
    memory_mib: u32,
    cpu_price: Amount,
    memory_price: Amount,
) -> Amount {
    let per_second = add(
        mul(cpu_price, i64::from(cpu) * 1024),
        mul(memory_price, i64::from(memory_mib)),
    );
    mul(mul(per_second, i64::from(count)), seconds)
}

/// The oracle of one plan: the rounding of each part, and acceptance exactly by the invariant.
fn check_plan(inputs: &CeilingInputs, plan: &CeilingPlan, accepted: bool) {
    let one = minor(&inputs.currency);
    let alert = inputs.on_ceiling == OnCeiling::Alert;
    let context = format!("{inputs:?} → {plan:?}");
    for part in [plan.f, plan.r, plan.t, plan.m, plan.min_cap] {
        assert!(fits_minor_units(part, &inputs.currency), "{context}");
        assert!(part >= Amount::ZERO, "{context}");
    }
    // F: the sum, rounded up to a minor unit.
    let fixed = inputs
        .fixed
        .iter()
        .fold(Amount::ZERO, |sum, cost| add(sum, cost.monthly));
    assert!(plan.f >= fixed && sub(plan.f, one) < fixed, "F {context}");
    // R = max(R_min, 1.5 · V_other), rounded up.
    let reserve_min = inputs.reserve_min.expect("planned with R_min");
    assert!(plan.r >= reserve_min, "R {context}");
    assert!(
        mul(plan.r, 2) >= mul(inputs.variable_other, 3),
        "R {context}"
    );
    assert!(
        plan.r == reserve_min || mul(sub(plan.r, one), 2) < mul(inputs.variable_other, 3),
        "R {context}"
    );
    // M and T, times 1024 to stay exact.
    let prices = inputs.run_prices;
    let m = instance_cost_1024(
        inputs.min_instances,
        2_628_000,
        inputs.cpu,
        inputs.memory_mib,
        prices.cpu_idle,
        prices.memory_idle,
    );
    assert!(
        mul(plan.m, 1024) >= m && mul(sub(plan.m, one), 1024) < m,
        "M {context}"
    );
    if alert {
        assert_eq!(plan.t, Amount::ZERO, "no spend cap, no tail: {context}");
    } else {
        let t = instance_cost_1024(
            inputs.max_instances,
            900,
            inputs.cpu,
            inputs.memory_mib,
            prices.cpu_active,
            prices.memory_active,
        );
        assert!(
            mul(plan.t, 1024) >= t && mul(sub(plan.t, one), 1024) < t,
            "T {context}"
        );
    }
    // min_cap = M + 1.5 · V_run rounded up, at least one minor unit.
    let need = add(mul(plan.m, 2), mul(inputs.variable_run, 3));
    assert!(
        mul(plan.min_cap, 2) >= need && plan.min_cap >= one,
        "{context}"
    );
    assert!(
        plan.min_cap == one || mul(sub(plan.min_cap, one), 2) < need,
        "{context}"
    );

    let Some(cap) = plan.c else {
        assert!(
            alert && accepted,
            "(d) alert has no cap and is never refused: {context}"
        );
        return;
    };
    assert!(!alert, "{context}");
    let others = add(add(plan.f, plan.r), plan.t);
    assert_eq!(plan.auto_cap, inputs.cloud_run_cap.is_none(), "{context}");
    match inputs.cloud_run_cap {
        Some(explicit) => assert_eq!(cap, explicit, "{context}"),
        None => assert_eq!(cap, sub(inputs.ceiling, others), "auto: {context}"),
    }
    // (a) accepted ⇔ C + F + R + T ≤ P and C ≥ M + 1.5 · V_run (and C is not zero).
    let invariant = add(cap, others) <= inputs.ceiling
        && mul(cap, 2) >= add(mul(plan.m, 2), mul(inputs.variable_run, 3))
        && cap >= one;
    assert_eq!(accepted, invariant, "(a) {context}");
}

#[test]
fn a_plan_is_accepted_exactly_when_the_invariant_holds() {
    let mut cases = 0;
    let mut refused = 0;
    for on_ceiling in [OnCeiling::Stop, OnCeiling::Unlink, OnCeiling::Alert] {
        for base in grid(on_ceiling) {
            let one = minor(&base.currency);
            let mut ceilings = vec![one, amount("1"), amount("10"), amount("25"), amount("1000")];
            if on_ceiling != OnCeiling::Alert {
                let lowest = min_p(&base);
                ceilings.extend([sub(lowest, one), lowest, add(lowest, one)]);
            }
            let auto = plan_ceiling(&CeilingInputs {
                ceiling: amount("1000"),
                ..base.clone()
            });
            let auto_min_cap = numbers(&auto).expect("valid").0.min_cap;
            let caps = [
                None,
                Some(Amount::ZERO),
                Some(amount("1")),
                Some(amount("15")),
                Some(auto_min_cap),
                Some(sub(auto_min_cap, one)).filter(|cap| *cap >= Amount::ZERO),
            ];
            for ceiling in ceilings.into_iter().filter(|p| p.is_positive()) {
                for cap in caps {
                    let inputs = CeilingInputs {
                        ceiling,
                        cloud_run_cap: cap,
                        ..base.clone()
                    };
                    let result = plan_ceiling(&inputs);
                    let (plan, accepted) = numbers(&result)
                        .unwrap_or_else(|| panic!("valid inputs: {inputs:?} → {result:?}"));
                    check_plan(&inputs, plan, accepted);
                    cases += 1;
                    refused += usize::from(!accepted);
                }
            }
        }
    }
    assert!(
        cases > 30_000 && refused > 5_000,
        "{cases} cases, {refused} refused"
    );
}

#[test]
fn b_min_p_passes_and_one_minor_unit_less_does_not() {
    for on_ceiling in [OnCeiling::Stop, OnCeiling::Unlink] {
        for base in grid(on_ceiling) {
            let one = minor(&base.currency);
            let auto_min_cap = numbers(&plan_ceiling(&base)).expect("valid").0.min_cap;
            for cap in [
                None,
                Some(auto_min_cap),
                Some(add(auto_min_cap, amount("3"))),
                Some(Amount::ZERO),
                Some(sub(auto_min_cap, one)).filter(|cap| *cap >= Amount::ZERO),
            ] {
                let inputs = CeilingInputs {
                    cloud_run_cap: cap,
                    ..base.clone()
                };
                let lowest = min_p(&inputs);
                let cap_too_small = cap.is_some_and(|cap| cap < auto_min_cap);
                // With a cap below the minimum no ceiling helps; with the minimum cap it does.
                let fixed_cap = if cap_too_small {
                    assert!(
                        plan_ceiling(&CeilingInputs {
                            ceiling: lowest,
                            ..inputs.clone()
                        })
                        .is_err()
                    );
                    Some(auto_min_cap)
                } else {
                    cap
                };
                let at = |ceiling| {
                    plan_ceiling(&CeilingInputs {
                        ceiling,
                        cloud_run_cap: fixed_cap,
                        ..inputs.clone()
                    })
                };
                assert!(at(lowest).is_ok(), "{inputs:?}: min_p {lowest}");
                let below = sub(lowest, one);
                if below.is_positive() {
                    assert!(
                        matches!(at(below), Err(CeilingError::Refused(_))),
                        "{inputs:?}: {below} must be refused"
                    );
                }
                // The same minimum from any refused ceiling.
                let again = sub(lowest, one).max(one);
                if let Err(CeilingError::Refused(other)) = plan_ceiling(&CeilingInputs {
                    ceiling: again,
                    ..inputs.clone()
                }) {
                    assert_eq!(other.min_p, lowest, "{inputs:?}");
                }
            }
        }
    }
}

#[test]
fn d_alert_skips_the_invariant() {
    for base in grid(OnCeiling::Alert) {
        let one = minor(&base.currency);
        for (ceiling, cap) in [
            (one, None),
            (one, Some(Amount::ZERO)),
            (amount("1"), Some(amount("99"))),
        ] {
            let inputs = CeilingInputs {
                ceiling,
                cloud_run_cap: cap,
                ..base.clone()
            };
            let plan = plan_ceiling(&inputs).unwrap_or_else(|err| panic!("{inputs:?}: {err}"));
            assert_eq!(plan.c, None);
            assert_eq!(plan.t, Amount::ZERO);
            assert!(plan.summary().contains("alert only"), "{}", plan.summary());
            // The same inputs with a stop are refused when the parts do not fit.
            let stop = plan_ceiling(&CeilingInputs {
                on_ceiling: OnCeiling::Stop,
                ..inputs.clone()
            });
            if ceiling == one && cap.is_none() {
                assert!(matches!(stop, Err(CeilingError::Refused(_))), "{stop:?}");
            }
        }
    }
}

fn sample_inputs() -> CeilingInputs {
    CeilingInputs {
        currency: "EUR".to_owned(),
        ceiling: amount("30"),
        on_ceiling: OnCeiling::Stop,
        cloud_run_cap: None,
        fixed: fixed_sets().remove(1),
        min_instances: 1,
        max_instances: 10,
        cpu: 1,
        memory_mib: 512,
        run_prices: run_prices()[0],
        variable_run: amount("0.4"),
        variable_other: amount("0.2"),
        reserve_min: Some(amount("1")),
    }
}

#[test]
fn the_plan_prints_how_the_ceiling_splits() {
    let plan = plan_ceiling(&sample_inputs()).expect("passes");
    // F 6.98; R = 1; T = 900 · 10 · (0.000021853 + 0.5 · 0.000002276) = 0.20691 → 0.21;
    // M = 2 628 000 · (0.0000023 + 0.5 · 0.00000025) = 6.3729 → 6.38; C = 30 − 6.98 − 1 − 0.21.
    assert_eq!(
        (plan.f, plan.r, plan.t, plan.m),
        (amount("6.98"), amount("1"), amount("0.21"), amount("6.38"))
    );
    assert_eq!(plan.c, Some(amount("21.81")));
    assert_eq!(plan.min_cap, amount("6.98"));
    assert_eq!(
        plan.summary(),
        "ceiling 30.00 EUR = cap 21.81 EUR + fixed 6.98 EUR + reserve 1.00 EUR + cap tail 0.21 EUR"
    );
    let explicit = plan_ceiling(&CeilingInputs {
        cloud_run_cap: Some(amount("10")),
        ..sample_inputs()
    })
    .expect("passes");
    assert_eq!(
        explicit.summary(),
        "ceiling 30.00 EUR = cap 10.00 EUR + fixed 6.98 EUR + reserve 1.00 EUR + cap tail \
         0.21 EUR + headroom 11.81 EUR"
    );
}

#[test]
fn a_refusal_names_the_smallest_ceiling() {
    let Err(CeilingError::Refused(refusal)) = plan_ceiling(&CeilingInputs {
        ceiling: amount("10"),
        ..sample_inputs()
    }) else {
        panic!("10 EUR is too low");
    };
    // 6.98 + 6.98 + 1 + 0.21.
    assert_eq!(refusal.min_p, amount("15.17"));
    assert_eq!(
        refusal.to_string(),
        "ceiling 10.00 EUR is too low: the Cloud Run cap must be at least 6.98 EUR (idle \
         minimum instances 6.38 EUR plus 1.5 times the current Cloud Run spend), and with fixed \
         6.98 EUR, reserve 1.00 EUR and cap tail 0.21 EUR the ceiling must be at least 15.17 EUR"
    );
    let Err(CeilingError::Refused(low_cap)) = plan_ceiling(&CeilingInputs {
        cloud_run_cap: Some(amount("2")),
        ..sample_inputs()
    }) else {
        panic!("a cap of 2 EUR is too low");
    };
    assert_eq!(low_cap.min_p, amount("15.17"));
    assert!(
        low_cap
            .to_string()
            .ends_with("; cloud_run_cap 2.00 EUR is below that minimum"),
        "{low_cap}"
    );
}

#[test]
fn invalid_inputs_are_not_planned() {
    let invalid = |change: &dyn Fn(&mut CeilingInputs)| {
        let mut inputs = sample_inputs();
        change(&mut inputs);
        match plan_ceiling(&inputs) {
            Err(CeilingError::Invalid(message)) => message,
            other => panic!("{inputs:?} → {other:?}"),
        }
    };
    assert!(invalid(&|i| i.currency = "XAU".to_owned()).contains("not an ISO 4217"));
    assert!(invalid(&|i| i.currency = "eur".to_owned()).contains("not an ISO 4217"));
    assert!(invalid(&|i| i.ceiling = Amount::ZERO).contains("greater than zero"));
    // Without R_min (1 EUR in the account's currency) no plan: fail closed.
    assert!(invalid(&|i| i.reserve_min = None).contains("smallest reserve"));
    assert!(invalid(&|i| i.reserve_min = Some(Amount::ZERO)).contains("smallest reserve"));
    assert!(invalid(&|i| i.reserve_min = Some(amount("-1"))).contains("smallest reserve"));
    assert!(invalid(&|i| i.ceiling = amount("-5")).contains("greater than zero"));
    assert!(invalid(&|i| i.ceiling = amount("20.001")).contains("EUR allows (2)"));
    let yen = invalid(&|i| {
        i.currency = "JPY".to_owned();
        i.ceiling = amount("3000.5");
    });
    assert!(yen.contains("JPY allows (0)"), "{yen}");
    assert!(invalid(&|i| i.cloud_run_cap = Some(amount("5.555"))).contains("cloud_run_cap"));
    assert!(invalid(&|i| i.cloud_run_cap = Some(amount("-1"))).contains("negative"));
    assert!(invalid(&|i| i.variable_run = amount("-0.1")).contains("negative"));
    assert!(invalid(&|i| i.run_prices.memory_idle = amount("-0.1")).contains("negative"));
    assert!(
        invalid(&|i| i.fixed[0].monthly = amount("-1")).contains("negative"),
        "fixed costs"
    );
    assert!(
        invalid(&|i| i.run_prices.cpu_idle = amount("99999999999999999999")).contains("too large"),
        "overflow is a refusal, not a panic"
    );
}

#[test]
fn currencies_use_their_iso_4217_minor_units() {
    for (code, digits) in [
        ("EUR", 2),
        ("USD", 2),
        ("JPY", 0),
        ("KRW", 0),
        ("KWD", 3),
        ("CLF", 4),
    ] {
        assert_eq!(minor_units(code), Some(digits), "{code}");
    }
    for code in ["XAU", "XXX", "eur", "", "EURO"] {
        assert_eq!(minor_units(code), None, "{code}");
    }
    assert!(fits_minor_units(amount("20.5"), "EUR"));
    assert!(!fits_minor_units(amount("20.005"), "EUR"));
    assert!(fits_minor_units(amount("2000"), "JPY"));
    assert!(!fits_minor_units(amount("0.5"), "JPY"));
    assert!(!fits_minor_units(amount("1"), "XAU"));
    assert_eq!(format_money(amount("20"), "EUR"), "20.00 EUR");
    assert_eq!(format_money(amount("20.5"), "EUR"), "20.50 EUR");
    assert_eq!(format_money(amount("0.001"), "EUR"), "0.001 EUR");
    assert_eq!(format_money(amount("2000"), "JPY"), "2000 JPY");
    assert_eq!(format_money(amount("1.5"), "KWD"), "1.500 KWD");
    assert_eq!(format_money(amount("1"), "XAU"), "1 XAU");
}

fn prices_with(items: &[(PriceKind, &str, &str)]) -> GraduatePrices {
    GraduatePrices::new(
        "EUR",
        Timestamp::parse("2026-12-11T09:00:00Z").expect("timestamp"),
        amount("1"),
        items
            .iter()
            .enumerate()
            .map(|(index, (kind, unit, price))| {
                (
                    format!("0000-0000-{index:04}"),
                    PriceItem {
                        kind: *kind,
                        unit: (*unit).to_owned(),
                        price: amount(price),
                    },
                )
            })
            .collect(),
    )
}

fn full_prices() -> GraduatePrices {
    prices_with(&[
        (PriceKind::RunCpuActive, "s", "0.000021853"),
        (PriceKind::RunMemoryActive, "GiBy.s", "0.000002276"),
        (PriceKind::RunCpuIdle, "s", "0.0000023"),
        (PriceKind::RunMemoryIdle, "GiBy.s", "0.00000025"),
        (PriceKind::HostingEgress, "GiBy", "0.1347"),
    ])
}

#[test]
fn run_prices_come_from_the_prices_object_in_the_right_units() {
    assert_eq!(
        RunPrices::from_prices(&full_prices()),
        Some(run_prices()[0])
    );
    let wrong_unit = prices_with(&[
        (PriceKind::RunCpuActive, "h", "0.08"),
        (PriceKind::RunMemoryActive, "GiBy.s", "0.000002276"),
        (PriceKind::RunCpuIdle, "s", "0.0000023"),
        (PriceKind::RunMemoryIdle, "GiBy.s", "0.00000025"),
    ]);
    assert_eq!(RunPrices::from_prices(&wrong_unit), None);
    let missing = prices_with(&[(PriceKind::RunCpuActive, "s", "0.000021853")]);
    assert_eq!(RunPrices::from_prices(&missing), None);
}

// ---------------------------------------------------------------------------------------------
// (c) the stop threshold
// ---------------------------------------------------------------------------------------------

fn ts(text: &str) -> Timestamp {
    Timestamp::parse(text).expect("timestamp")
}

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_system_time(
        UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).expect("> 0")),
    )
}

fn seconds(timestamp: &Timestamp) -> i64 {
    zcd_core::reconcile::revive::history::instant(timestamp).0
}

/// (`costIntervalStart`, start of the next billing month): a 30-day month that ends with the
/// end of daylight time, one that starts it, February, December → January.
const MONTHS: [(&str, &str); 4] = [
    ("2026-11-01T07:00:00Z", "2026-12-01T08:00:00Z"),
    ("2027-03-01T08:00:00Z", "2027-04-01T07:00:00Z"),
    ("2028-02-01T08:00:00Z", "2028-03-01T08:00:00Z"),
    ("2026-12-01T08:00:00Z", "2027-01-01T08:00:00Z"),
];

#[test]
fn c_the_threshold_is_monotone_in_cost_time_and_rate() {
    let costs = ["-0.5", "0", "0.5", "1", "5", "9.99", "10", "15"].map(amount);
    let rates = ["0", "0.01", "0.1", "0.5", "1", "3"].map(amount);
    let mut checked = 0;
    for (start, end) in MONTHS {
        let interval = ts(start);
        let (begin, finish) = (seconds(&interval), seconds(&ts(end)));
        let span = finish - begin;
        let times: Vec<i64> = [
            begin - 3600,
            begin,
            begin + 1,
            begin + span / 3,
            begin + span / 2,
            finish - 3600,
            finish - 1,
            finish,
            finish + 86_400,
        ]
        .to_vec();
        for fixed in ["0", "3", "7.3", "6.98"].map(amount) {
            for ceiling in ["10", "20"].map(amount) {
                let reached = |c: Amount, t: i64, r: Amount| {
                    stop_threshold(c, fixed, &interval, &at(t), r, ceiling)
                };
                for &t in &times {
                    for &r in &rates {
                        for pair in costs.windows(2) {
                            assert!(!reached(pair[0], t, r) || reached(pair[1], t, r));
                        }
                    }
                    for &c in &costs {
                        for pair in rates.windows(2) {
                            assert!(!reached(c, t, pair[0]) || reached(c, t, pair[1]));
                        }
                    }
                }
                for &c in &costs {
                    for &r in &rates {
                        for pair in times.windows(2) {
                            // Later in the month, less of F is still ahead: never more reached.
                            assert!(!reached(c, pair[1], r) || reached(c, pair[0], r));
                        }
                        for &t in &times {
                            let level = ceiling_level(c, fixed, &interval, &at(t), r, ceiling);
                            let want = if c >= ceiling {
                                TripLevel::L100
                            } else if reached(c, t, r) {
                                TripLevel::L50
                            } else {
                                TripLevel::L0
                            };
                            assert_eq!(level, want);
                            checked += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(checked > 3000, "{checked}");
}

#[test]
fn the_projection_counts_the_rest_of_the_fixed_cost_and_14_hours_of_rate() {
    // F = 7.3 per 730 hours is 0.01 an hour; 14 hours of the rate 0.1 are 1.4.
    for (start, end) in MONTHS {
        let interval = ts(start);
        let (begin, finish) = (seconds(&interval), seconds(&ts(end)));
        let project = |t: i64| {
            projected_spend(amount("2"), amount("7.3"), &interval, &at(t), amount("0.1"))
                .expect("in range")
        };
        // 3.4 + 0.01 · the hours of the month, as canonical text.
        let cents = 340 + (finish - begin) / 3600;
        let text = format!("{}.{:02}", cents / 100, cents % 100);
        let whole = amount(text.trim_end_matches('0').trim_end_matches('.'));
        // The whole month at its start (and before it): its own hours, not 730.
        assert_eq!(project(begin), whole, "{start}");
        assert_eq!(project(begin - 86_400), whole, "{start}");
        // At its end 14 hours of F are still due, from 14 hours after it none.
        assert_eq!(project(finish), amount("3.54"), "{start}");
        assert_eq!(project(finish + 14 * 3600), amount("3.4"), "{start}");
        assert_eq!(project(finish + 14 * 3600 + 1), amount("3.4"), "{start}");
        // 346 hours before the end plus the 14 hours of delay: 3.6 of F.
        assert_eq!(project(finish - 346 * 3600), amount("7"), "{start}");
    }
    // An interval string with an offset is the same month: 721 of 730 hours, rounded up.
    let offset = ts("2026-11-01T00:00:00-07:00");
    assert_eq!(
        projected_spend(Amount::ZERO, amount("30"), &offset, &offset, Amount::ZERO),
        Some(amount("29.630136986301369864"))
    );
    // The level of the design: 50 once the projection reaches P, 100 at the ceiling itself.
    let interval = ts("2026-11-01T07:00:00Z");
    let start = seconds(&interval);
    let level = |cost: &str, rate: &str| {
        ceiling_level(
            amount(cost),
            amount("7.3"),
            &interval,
            &at(start),
            amount(rate),
            amount("20"),
        )
    };
    assert_eq!(level("12.78", "0"), TripLevel::L0);
    assert_eq!(level("12.79", "0"), TripLevel::L50);
    assert_eq!(
        level("10", "0.3"),
        TripLevel::L50,
        "10 + 7.21 + 14 · 0.3 = 21.41"
    );
    assert_eq!(level("20", "0"), TripLevel::L100);
}

// ---------------------------------------------------------------------------------------------
// (e) mirrors
// ---------------------------------------------------------------------------------------------

fn state_for(
    currency: &str,
    ceiling: &str,
    fixed: &str,
    on_ceiling: OnCeiling,
    budget_id: &str,
    prices_sha256: &str,
) -> GraduateState {
    GraduateState {
        app: "shop".to_owned(),
        ceiling: amount(ceiling),
        currency: currency.to_owned(),
        fixed_monthly: amount(fixed),
        on_ceiling,
        budget_id: budget_id.to_owned(),
        prices_sha256: prices_sha256.to_owned(),
        ceiling_alert: None,
    }
}

const BUDGETS: [&str; 3] = [
    "4f2b6a1e-9c3d-4e5f-8a7b-0c1d2e3f4a5b",
    "b",
    "budget_with_underscores-and-dashes-0123456789-abcdefghijklmnopq",
];

#[test]
fn e_mirrors_encode_and_parse_back() {
    let mut checked = 0;
    for (currency, ceilings, fixeds) in [
        (
            "EUR",
            ["0.01", "20", "20.5", "123456.78"],
            ["0", "6.98", "0.1", "6.981"],
        ),
        (
            "JPY",
            ["1", "3000", "45000", "999999999"],
            ["0", "1500", "7", "7.2"],
        ),
        (
            "KWD",
            ["0.001", "5", "5.125", "70.5"],
            ["0", "2.5", "0.001", "0.0001"],
        ),
    ] {
        let prices = prices_in(currency);
        let sha = prices.prices_sha256().expect("hash");
        for ceiling in ceilings {
            for fixed in fixeds {
                for on_ceiling in [OnCeiling::Alert, OnCeiling::Stop, OnCeiling::Unlink] {
                    for budget in BUDGETS {
                        let state = state_for(currency, ceiling, fixed, on_ceiling, budget, &sha);
                        let mirrors = Mirrors::from_state(&state)
                            .unwrap_or_else(|| panic!("{state:?} mirrors"));
                        let labels = mirrors.to_labels();
                        assert_eq!(labels.keys().map(String::as_str).collect::<Vec<_>>(), {
                            let mut keys = MIRROR_LABELS.to_vec();
                            keys.sort_unstable();
                            keys
                        });
                        for value in labels.values() {
                            assert!(
                                !value.is_empty()
                                    && value.len() <= 63
                                    && value.bytes().all(|b| b.is_ascii_lowercase()
                                        || b.is_ascii_digit()
                                        || b == b'_'
                                        || b == b'-'),
                                "label value {value:?}"
                            );
                        }
                        assert_eq!(Mirrors::parse(&labels).as_ref(), Some(&mirrors));
                        assert!(mirrors.matches(&labels));
                        // Other labels of the project do not matter.
                        let mut project = labels.clone();
                        project.insert("zcd-graduate".to_owned(), "shop".to_owned());
                        project.insert("zcd-ks-level".to_owned(), "50".to_owned());
                        assert_eq!(Mirrors::parse(&project).as_ref(), Some(&mirrors));

                        // Back to the state: exact, except F rounded up to a minor unit.
                        let one = minor(currency);
                        assert_eq!(mirrors.ceiling(), state.ceiling);
                        assert!(
                            mirrors.fixed_monthly() >= state.fixed_monthly
                                && sub(mirrors.fixed_monthly(), one) < state.fixed_monthly
                        );
                        let rebuilt = mirrors.rebuild("shop", &prices).expect("rebuilds");
                        assert_eq!(
                            rebuilt,
                            GraduateState {
                                fixed_monthly: mirrors.fixed_monthly(),
                                ..state.clone()
                            }
                        );
                        if fits_minor_units(state.fixed_monthly, currency) {
                            assert_eq!(rebuilt, state);
                        }
                        checked += 1;
                    }
                }
            }
        }
    }
    assert_eq!(checked, 3 * 4 * 4 * 3 * 3);
}

/// A valid prices object in `currency`.
fn prices_in(currency: &str) -> GraduatePrices {
    GraduatePrices {
        currency: currency.to_owned(),
        ..full_prices()
    }
}

#[test]
fn mirrors_rebuild_the_state_only_with_the_pinned_prices() {
    let prices = full_prices();
    let sha = prices.prices_sha256().expect("hash");
    let mut state = state_for("EUR", "20", "6.98", OnCeiling::Stop, BUDGETS[0], &sha);
    let mirrors = Mirrors::from_state(&state).expect("mirrors");
    assert_eq!(mirrors.rebuild("shop", &prices), Some(state.clone()));
    // A recorded alert is not mirrored: the rebuilt state starts without one.
    state.ceiling_alert = Some(CeilingAlert {
        interval: ts("2026-12-01T08:00:00Z"),
        cost: amount("20"),
        at: ts("2026-12-13T10:00:00Z"),
    });
    let rebuilt = Mirrors::from_state(&state)
        .expect("mirrors")
        .rebuild("shop", &prices)
        .expect("rebuilds");
    assert_eq!(rebuilt.ceiling_alert, None);
    // Fail closed: other prices, another currency, an empty app, invalid prices.
    let other = prices_with(&[(PriceKind::RunCpuActive, "s", "0.00002")]);
    assert_eq!(mirrors.rebuild("shop", &other), None);
    assert_eq!(mirrors.rebuild("shop", &prices_in("USD")), None);
    assert_eq!(mirrors.rebuild("", &prices), None);
    let mut broken = prices.clone();
    broken.schema = 1;
    assert_eq!(mirrors.rebuild("shop", &broken), None);
}

#[test]
fn states_that_cannot_be_mirrored_have_no_mirrors() {
    let sha = "ab".repeat(32);
    let state = |currency: &str, ceiling: &str, budget: &str| {
        state_for(currency, ceiling, "0", OnCeiling::Stop, budget, &sha)
    };
    assert!(Mirrors::from_state(&state("EUR", "20", BUDGETS[0])).is_some());
    assert!(Mirrors::from_state(&state("EUR", "20.001", BUDGETS[0])).is_none());
    assert!(Mirrors::from_state(&state("JPY", "20.5", BUDGETS[0])).is_none());
    assert!(Mirrors::from_state(&state("XAU", "20", BUDGETS[0])).is_none());
    assert!(Mirrors::from_state(&state("EUR", "20", "Budget-Upper")).is_none());
    assert!(Mirrors::from_state(&state("EUR", "20", &"a".repeat(64))).is_none());
    assert!(Mirrors::from_state(&state("EUR", "20", "budgets/x")).is_none());
    let mut short_hash = state("EUR", "20", BUDGETS[0]);
    short_hash.prices_sha256 = "abc".to_owned();
    assert!(Mirrors::from_state(&short_hash).is_none());
}

#[test]
fn e_labels_that_do_not_parse_give_no_mirrors() {
    let sha = "0123456789abcdef".repeat(4);
    let state = state_for("EUR", "20", "6.98", OnCeiling::Unlink, BUDGETS[0], &sha);
    let good: Labels = Mirrors::from_state(&state).expect("mirrors").to_labels();
    assert_eq!(
        good.get("zcd-grad-ceiling").map(String::as_str),
        Some("2000")
    );
    assert_eq!(good.get("zcd-grad-fixed").map(String::as_str), Some("698"));
    assert_eq!(
        good.get("zcd-grad-currency").map(String::as_str),
        Some("eur")
    );
    assert_eq!(
        good.get("zcd-grad-on-ceiling").map(String::as_str),
        Some("unlink")
    );
    assert_eq!(
        good.get("zcd-grad-prices").map(String::as_str),
        Some("0123456789ab")
    );

    let bad: BTreeMap<&str, Vec<&str>> = BTreeMap::from([
        (
            "zcd-grad-ceiling",
            vec![
                "",
                "0",
                "020",
                "-5",
                "20.00",
                "2e3",
                " 20",
                "18446744073709551616",
                "x",
            ],
        ),
        ("zcd-grad-fixed", vec!["", "00", "07", "-1", "6.98", "abc"]),
        (
            "zcd-grad-currency",
            vec!["", "EUR", "Eur", "eu", "euro", "xau", "xxx", "e1r"],
        ),
        (
            "zcd-grad-on-ceiling",
            vec!["", "Stop", "STOP", "halt", "unlink "],
        ),
        ("zcd-grad-budget", vec!["", "Budget", "a/b", "a.b"]),
        (
            "zcd-grad-prices",
            vec![
                "",
                "0123456789a",
                "0123456789abc",
                "0123456789AB",
                "0123456789ag",
            ],
        ),
    ]);
    let too_long = "a".repeat(64);
    let mut checked = 0;
    for key in MIRROR_LABELS {
        let mut missing = good.clone();
        missing.remove(key);
        assert_eq!(Mirrors::parse(&missing), None, "without {key}");
        let mut values = bad[key].clone();
        if key == "zcd-grad-budget" {
            values.push(&too_long);
        }
        for value in values {
            let mut labels = good.clone();
            labels.insert(key.to_owned(), value.to_owned());
            assert_eq!(Mirrors::parse(&labels), None, "{key}={value:?}");
            checked += 1;
        }
    }
    assert!(checked > 30);
    assert_eq!(Mirrors::parse(&Labels::new()), None);
}

#[test]
fn f_the_arithmetic_has_no_floating_point() {
    for (name, source) in [
        (
            "ceiling.rs",
            include_str!("../src/reconcile/graduate/ceiling.rs"),
        ),
        (
            "mirrors.rs",
            include_str!("../src/reconcile/graduate/mirrors.rs"),
        ),
    ] {
        for needle in ["f32", "f64", "as_secs_f", "powf", "from_f"] {
            assert!(!source.contains(needle), "{name} uses `{needle}`");
        }
    }
}
