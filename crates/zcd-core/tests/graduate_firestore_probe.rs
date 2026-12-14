//! When a change of Firestore access counts as arrived: series of write probes shaped like the
//! live run (a change that flickers for minutes), the reset by a late flicker, the time limit,
//! and a seeded generator against the rule written out.

use std::time::{Duration, SystemTime};

use zcd_core::reconcile::graduate::firestore_probe::{
    Convergence, FirestoreConvergence, PLANNED_WINDOW, PROBE_INTERVAL, SETTLE, STREAK, TIMEOUT,
    Target, WriteProbe,
};

use WriteProbe::{Denied, Failed, Written};

fn change() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn at(secs: u64) -> SystemTime {
    change() + Duration::from_secs(secs)
}

/// A probe every 15 s from 5 s after the change up to `until` seconds, with the result `result`
/// gives for its second.
fn series(until: u64, result: impl Fn(u64) -> WriteProbe) -> Vec<(SystemTime, WriteProbe)> {
    (0..)
        .map(|i| 5 + i * PROBE_INTERVAL.as_secs())
        .take_while(|secs| *secs <= until)
        .map(|secs| (at(secs), result(secs)))
        .collect()
}

/// The first prefix of `series` that reaches the target, judged right after each probe.
fn first_reached(judge: &FirestoreConvergence, series: &[(SystemTime, WriteProbe)]) -> Option<u64> {
    (1..=series.len()).find_map(|n| match judge.judge(&series[..n], series[n - 1].0) {
        Convergence::Reached { at: when } => Some(when.duration_since(change()).unwrap().as_secs()),
        Convergence::Waiting { .. } => None,
        Convergence::TimedOut { .. } => panic!("timed out at probe {n}"),
    })
}

#[test]
fn the_rule_in_numbers() {
    assert_eq!(PROBE_INTERVAL, Duration::from_secs(15));
    assert_eq!(STREAK, 8);
    assert_eq!(SETTLE, Duration::from_secs(420));
    assert_eq!(TIMEOUT, Duration::from_secs(900));
    assert_eq!(
        PLANNED_WINDOW,
        (Duration::from_secs(420), Duration::from_secs(600))
    );
}

/// Turning read-only on as it went live: the first refusal 81 s after the change, refusals and
/// writes alternating until 210 s, then refusals only. Eight refusals in a row came long before
/// 7 minutes, and still nothing counts before them.
#[test]
fn read_only_like_the_live_run_is_reached_not_before_seven_minutes() {
    let probes = series(900, |secs| match secs {
        0..81 => Written,
        81..=210 if (secs / 15) % 2 == 0 => Written,
        _ => Denied,
    });
    let judge = FirestoreConvergence::new(Target::ReadOnly, change());
    // Eight refusals in a row by about 335 s; the rule waits for 7 minutes.
    assert_eq!(first_reached(&judge, &probes), Some(425));
}

/// Taking read-only off as it went live: the first write 87 s after the change, refusals again
/// at about 103 s and 258 s, then writes only.
#[test]
fn writable_like_the_live_run_is_reached_not_before_seven_minutes() {
    let probes = series(900, |secs| match secs {
        0..87 => Denied,
        110 | 260 => Denied,
        _ => Written,
    });
    let judge = FirestoreConvergence::new(Target::Writable, change());
    assert_eq!(first_reached(&judge, &probes), Some(425));
}

#[test]
fn a_flicker_after_seven_minutes_starts_the_count_again() {
    let probes = series(900, |secs| match secs {
        0..81 => Written,
        440 => Written,
        _ => Denied,
    });
    let judge = FirestoreConvergence::new(Target::ReadOnly, change());
    // 425 would have been enough, but the write at 440 resets the streak: eight more refusals,
    // 455 to 560.
    let upto_440 = probes
        .iter()
        .position(|(when, _)| *when == at(440))
        .unwrap();
    assert_eq!(
        judge.judge(&probes[..=upto_440], at(440)),
        Convergence::Waiting { streak: 0 }
    );
    assert_eq!(first_reached(&judge, &probes[upto_440 + 1..]), Some(560));
    let mut full = probes.clone();
    full.truncate(upto_440 + 8);
    assert_eq!(
        judge.judge(&full, at(545)),
        Convergence::Waiting { streak: 7 }
    );
    full = probes[..upto_440 + 9].to_vec();
    assert_eq!(
        judge.judge(&full, at(560)),
        Convergence::Reached { at: at(560) }
    );
}

#[test]
fn a_failed_probe_breaks_the_streak() {
    let probes = series(600, |secs| match secs {
        0..60 => Written,
        425 => Failed,
        _ => Denied,
    });
    let judge = FirestoreConvergence::new(Target::ReadOnly, change());
    assert_eq!(first_reached(&judge, &probes), Some(545));
}

#[test]
fn fifteen_minutes_of_flicker_stop_the_stage() {
    let probes = series(1000, |secs| {
        if (secs / 15) % 3 == 0 {
            Written
        } else {
            Denied
        }
    });
    let judge = FirestoreConvergence::new(Target::ReadOnly, change());
    let before: Vec<_> = probes
        .iter()
        .copied()
        .filter(|(when, _)| *when < at(900))
        .collect();
    assert!(matches!(
        judge.judge(&before, at(899)),
        Convergence::Waiting { .. }
    ));
    assert!(matches!(
        judge.judge(&before, at(900)),
        Convergence::TimedOut { .. }
    ));
    assert!(matches!(
        judge.judge(&probes, at(1000)),
        Convergence::TimedOut { .. }
    ));
    // A target reached in time stays reached when judged late.
    let steady = series(900, |_| Denied);
    assert!(matches!(
        judge.judge(&steady, at(2000)),
        Convergence::Reached { .. }
    ));
}

#[test]
fn no_probes_wait_until_the_time_limit() {
    let judge = FirestoreConvergence::new(Target::Writable, change());
    assert_eq!(judge.judge(&[], at(60)), Convergence::Waiting { streak: 0 });
    assert_eq!(
        judge.judge(&[], at(900)),
        Convergence::TimedOut { streak: 0 }
    );
}

#[test]
fn probes_from_before_the_change_do_not_count() {
    let mut probes: Vec<(SystemTime, WriteProbe)> = (1..=20)
        .map(|i| (change() - Duration::from_secs(15 * i), Denied))
        .rev()
        .collect();
    probes.extend(series(120, |_| Denied));
    let judge = FirestoreConvergence::new(Target::ReadOnly, change());
    assert_eq!(
        judge.judge(&probes, at(125)),
        Convergence::Waiting { streak: 8 }
    );
    probes.extend(series(500, |_| Denied).into_iter().skip(9));
    assert_eq!(first_reached(&judge, &probes), Some(425));
}

/// A small deterministic generator (no extra crate): xorshift64*.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The rule written out once more, plainly, for the generated series.
fn reference(target: Target, series: &[(SystemTime, WriteProbe)], now: SystemTime) -> Convergence {
    let expected = target.expected();
    let after: Vec<_> = series
        .iter()
        .filter(|(when, _)| *when >= change())
        .collect();
    let mut streak = 0;
    for (_, result) in &after {
        streak = if *result == expected { streak + 1 } else { 0 };
    }
    if let Some((last, _)) = after.last()
        && streak >= 8
        && last.duration_since(change()).unwrap() >= Duration::from_secs(420)
    {
        return Convergence::Reached { at: *last };
    }
    let latest = after.last().map_or(now, |(when, _)| (*when).max(now));
    if latest.duration_since(change()).unwrap_or_default() >= Duration::from_secs(900) {
        Convergence::TimedOut { streak }
    } else {
        Convergence::Waiting { streak }
    }
}

#[test]
fn generated_series_follow_the_rule() {
    let mut rng = Rng(0x5eed_2026_1213_0001);
    let mut reached = 0;
    let mut timed_out = 0;
    for _ in 0..3000 {
        let target = if rng.below(2) == 0 {
            Target::ReadOnly
        } else {
            Target::Writable
        };
        let expected = target.expected();
        // How often a probe sees the target, so some series converge and some flicker.
        let agree = 50 + rng.below(50);
        let mut secs = rng.below(30);
        let mut probes = Vec::new();
        let start_before = rng.below(4) == 0;
        if start_before {
            probes.push((change() - Duration::from_secs(10), expected));
        }
        for _ in 0..rng.below(90) {
            secs += 10 + rng.below(11);
            let result = if rng.below(100) < agree {
                expected
            } else {
                [Written, Denied, Failed][rng.below(3) as usize]
            };
            probes.push((at(secs), result));
        }
        let now = at(secs + rng.below(60));
        let judge = FirestoreConvergence::new(target, change());
        let verdict = judge.judge(&probes, now);
        assert_eq!(verdict, reference(target, &probes, now), "{probes:?}");
        match verdict {
            Convergence::Reached { at: when } => {
                reached += 1;
                assert!(when.duration_since(change()).unwrap() >= SETTLE);
                let tail: Vec<_> = probes.iter().rev().take(STREAK).collect();
                assert!(
                    tail.iter()
                        .all(|(t, result)| *result == expected && *t >= change())
                );
            }
            Convergence::TimedOut { .. } => timed_out += 1,
            Convergence::Waiting { .. } => {}
        }
    }
    assert!(reached > 100 && timed_out > 100, "{reached} {timed_out}");
}
