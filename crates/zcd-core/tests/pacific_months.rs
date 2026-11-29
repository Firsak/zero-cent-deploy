//! The Rust billing-month starts (no time-zone database, US rule since 2007) against the
//! table Python generated once from tzdata (`killswitch/tests/fixtures/pacific_month_starts.txt`,
//! `YYYY-MM <UTC RFC 3339>`). Only 2007–2100 is compared: the US rule changed in 2007, and no
//! budget message carries an earlier interval. `zcd killswitch test` uses the same function
//! (`zcd-cli` re-exports `history::interval_start`).
//!
//! Reading the fixture needs `std::fs`, which the crate's clippy.toml forbids in library code.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, UNIX_EPOCH};

use zcd_core::ks_state::Timestamp;
use zcd_core::reconcile::revive::history::{
    billing_month, instant, interval_start, month_start, previous_interval_start,
};

fn table() -> Vec<(i64, i64, String)> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../killswitch/tests/fixtures/pacific_month_starts.txt");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            let (month, start) = line.split_once(' ').expect("`YYYY-MM <timestamp>`");
            let (year, month) = month.split_once('-').expect("YYYY-MM");
            (
                year.parse().expect("year"),
                month.parse().expect("month"),
                start.trim().to_owned(),
            )
        })
        .filter(|(year, _, _)| (2007..=2100).contains(year))
        .collect()
}

#[test]
fn month_starts_match_python_tzdata_from_2007_to_2100() {
    let rows = table();
    assert_eq!(
        rows.len(),
        94 * 12,
        "every month of 2007–2100 is in the table"
    );
    let at = |seconds: i64| UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).expect("> 0"));
    let mut previous: Option<String> = None;
    for (year, month, start) in rows {
        let want = Timestamp::parse(&start).expect("fixture timestamp");
        let seconds = instant(&want).0;
        assert_eq!(month_start(year, month), seconds, "{year}-{month:02}");
        // The instant itself opens the month; one second earlier is still the month before.
        assert_eq!(
            interval_start(at(seconds)).as_str(),
            start,
            "{year}-{month:02}"
        );
        assert_eq!(billing_month(&want), format!("{year:04}-{month:02}"));
        if let Some(before) = &previous {
            assert_eq!(interval_start(at(seconds - 1)).as_str(), before, "{start}");
            assert_eq!(previous_interval_start(&want).as_str(), before, "{start}");
        }
        previous = Some(start);
    }
}
