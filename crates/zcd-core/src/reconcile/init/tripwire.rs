//! The traffic tripwire's part of `zcd init`: its threshold setting (`--tripwire`) and the
//! opt-in fast alerts (`--fast-alerts`).
//!
//! **Threshold.** The kill switch reads the project's Cloud Monitoring metrics on every budget
//! message and trips at 50 % when the estimated spend per hour reaches `percent` of the budget
//! per hour (at least [`MIN_TRIPWIRE_PER_HOUR`]). The setting lives in `killswitch/state.json`
//! (`tripwire.percent_per_hour`, written with a CAS write) and is mirrored in the project label
//! `zcd-tripwire`, after the state, like the hard stop. `--tripwire` sets it; without the flag an
//! existing setting is kept and a new state gets the default.
//!
//! **Fast alerts** (`--fast-alerts`, not sticky: every `zcd init` without the flag removes what
//! an earlier one created, and the plan shows it). One alert policy with two metric-threshold
//! conditions (Hosting egress and Cloud Run egress to the internet, the costly signals that move
//! within minutes), combined with OR, notifying one `pubsub` notification channel on the budget
//! topic; the Monitoring notification service agent
//! `service-<number>@gcp-sa-monitoring-notification.iam.gserviceaccount.com` gets
//! `roles/pubsub.publisher` on that topic only. Each condition's threshold is the byte rate whose
//! egress alone would cost the tripwire threshold per hour (the free Hosting share per hour
//! added). Policy and channel carry the user label `zcd-purpose=tripwire`; the policy also
//! `zcd-spec=<hash>` of what it checks, so a changed threshold replaces it.
//!
//! **Price** (cloud.google.com/monitoring/pricing, read 2026-11-13): Google charges for alerting
//! "starting no sooner than September 1, 2027": $0.35 per month for each metric reference (each
//! condition here) plus $0.50 per million points returned by the condition queries. zcd's two
//! conditions run every 30 s and return about one point each: about 175,000 points a month, so
//! about $0.70 + $0.09 = $0.79 a month once charged, most of the 1-unit budget. Until then
//! Google charges nothing for them. The plan says so before apply.

use std::collections::BTreeSet;
use std::time::Duration;

use crate::ks_state::{
    Amount, DEFAULT_TRIPWIRE_PERCENT, KsState, LABEL_FAST_ALERTS, LABEL_TRIPWIRE,
    MIN_TRIPWIRE_PER_HOUR, Tripwire,
};
use crate::plan::sha256_hex;
use crate::ports::{
    AlertCondition, AlertPolicy, AlertPolicySpec, Labels, NotificationChannel,
    NotificationChannelSpec, ProjectId, ProjectNumber,
};

/// User label on zcd's alert policy and notification channel.
pub const ALERT_LABEL_KEY: &str = "zcd-purpose";
/// Its value (the kill switch only acts on incidents of a policy with this label).
pub const ALERT_LABEL_VALUE: &str = "tripwire";
/// User label with the hash of what the policy checks.
pub const ALERT_SPEC_LABEL: &str = "zcd-spec";
/// Display name of zcd's alert policy.
pub const ALERT_POLICY_NAME: &str = "zcd traffic tripwire";
/// Display name of zcd's notification channel.
pub const ALERT_CHANNEL_NAME: &str = "zcd kill switch (budget topic)";
/// Role the Monitoring notification service agent gets on the budget topic.
pub const ROLE_PUBLISHER: &str = "roles/pubsub.publisher";
/// Conditions zcd's policy has: one metric reference each.
pub const ALERT_CONDITIONS: usize = 2;
/// Monthly price per metric reference once Google charges for alerting, in USD.
pub const PRICE_PER_CONDITION_USD: &str = "0.35";
/// Price per million points returned, in USD.
pub const PRICE_PER_MILLION_POINTS_USD: &str = "0.50";
/// First day Google may charge for alerting.
pub const ALERTING_CHARGED_FROM: &str = "2027-09-01";
/// Points a condition returns in a month: one per 30-second execution.
const POINTS_PER_CONDITION_MONTH: u64 = 2 * 60 * 730;
/// Alignment of both conditions: the rate over 5 minutes.
const ALIGNMENT: Duration = Duration::from_secs(300);
/// An incident without new data closes after this long.
const AUTO_CLOSE: Duration = Duration::from_secs(1800);
/// Prices the thresholds use (the kill switch's `tripwire.py`, with their sources there): Hosting
/// egress beyond the free share, and Cloud Run egress to the internet, per GiB.
const HOSTING_PER_GIB: f64 = 0.1347;
const RUN_EGRESS_PER_GIB: f64 = 0.108;
/// Free Hosting egress per hour: 360 MiB per day and project / 24.
const HOSTING_FREE_BYTES_PER_HOUR: f64 = 360.0 * 1024.0 * 1024.0 / 24.0;
const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

/// The Monitoring notification service agent of a project.
pub fn notification_agent(number: ProjectNumber) -> String {
    format!(
        "serviceAccount:service-{}@gcp-sa-monitoring-notification.iam.gserviceaccount.com",
        number.0
    )
}

/// `true` for a policy or channel zcd made for the tripwire.
pub fn is_zcd(labels: &Labels) -> bool {
    labels.get(ALERT_LABEL_KEY).map(String::as_str) == Some(ALERT_LABEL_VALUE)
}

/// zcd's alert policies of a listing.
pub fn zcd_policies(policies: Vec<AlertPolicy>) -> Vec<AlertPolicy> {
    policies
        .into_iter()
        .filter(|policy| is_zcd(&policy.user_labels))
        .collect()
}

/// zcd's notification channels of a listing.
pub fn zcd_channels(channels: Vec<NotificationChannel>) -> Vec<NotificationChannel> {
    channels
        .into_iter()
        .filter(|channel| is_zcd(&channel.user_labels))
        .collect()
}

/// The percent `zcd init` leaves in the state: `--tripwire` when given, else the existing
/// setting (`None` = the default).
pub fn wanted_percent(requested: Option<u8>, state: Option<&KsState>) -> Option<u8> {
    requested.or_else(|| {
        state
            .and_then(|s| s.tripwire.as_ref())
            .and_then(|tw| tw.percent_per_hour)
    })
}

/// The percent in effect for `wanted`.
pub fn effective_percent(wanted: Option<u8>) -> u8 {
    wanted.unwrap_or(DEFAULT_TRIPWIRE_PERCENT)
}

/// The project labels mirroring the tripwire settings.
pub fn mirror_labels(percent: u8, fast_alerts: bool) -> [(&'static str, String); 2] {
    [
        (LABEL_TRIPWIRE, Tripwire::label(percent)),
        (
            LABEL_FAST_ALERTS,
            if fast_alerts { "on" } else { "off" }.to_owned(),
        ),
    ]
}

/// The threshold per hour at the zcd budget of 1 unit; `None` when the tripwire is off.
pub fn threshold_per_hour(percent: u8) -> Option<Amount> {
    Tripwire::threshold(percent, Amount::ONE)
}

fn as_f64(amount: Amount) -> f64 {
    amount.to_string().parse().unwrap_or(0.0)
}

/// The two conditions for `percent` (`None` when the tripwire is off).
pub fn conditions(percent: u8) -> Option<Vec<AlertCondition>> {
    let per_hour = as_f64(threshold_per_hour(percent)?);
    let bytes_per_second = |bytes_per_hour: f64| (bytes_per_hour / 3600.0).ceil() as u64;
    Some(vec![
        AlertCondition {
            display_name: "Firebase Hosting egress".to_owned(),
            filter: "metric.type = \"firebasehosting.googleapis.com/network/sent_bytes_count\" \
                     AND resource.type = \"firebase_domain\""
                .to_owned(),
            threshold: bytes_per_second(
                per_hour / HOSTING_PER_GIB * GIB + HOSTING_FREE_BYTES_PER_HOUR,
            ),
            alignment: ALIGNMENT,
        },
        AlertCondition {
            display_name: "Cloud Run egress to the internet".to_owned(),
            filter: "metric.type = \"run.googleapis.com/container/network/sent_bytes_count\" \
                     AND resource.type = \"cloud_run_revision\" AND metric.labels.kind = \
                     \"internet\""
                .to_owned(),
            threshold: bytes_per_second(per_hour / RUN_EGRESS_PER_GIB * GIB),
            alignment: ALIGNMENT,
        },
    ])
}

/// `zcd-spec`: 12 hex digits of the sha256 of what the conditions check.
pub fn spec_hash(conditions: &[AlertCondition]) -> String {
    let text: String = conditions
        .iter()
        .map(|c| {
            format!(
                "{}|{}|{}|{}\n",
                c.display_name,
                c.filter,
                c.threshold,
                c.alignment.as_secs()
            )
        })
        .collect();
    sha256_hex(text.as_bytes())[..12].to_owned()
}

/// The policy zcd creates for `percent`, notifying `channel`.
pub fn policy_spec(project: &ProjectId, percent: u8, channel: &str) -> Option<AlertPolicySpec> {
    let conditions = conditions(percent)?;
    let threshold = threshold_per_hour(percent)?;
    let user_labels: Labels = [
        (ALERT_LABEL_KEY.to_owned(), ALERT_LABEL_VALUE.to_owned()),
        (ALERT_SPEC_LABEL.to_owned(), spec_hash(&conditions)),
    ]
    .into();
    Some(AlertPolicySpec {
        display_name: ALERT_POLICY_NAME.to_owned(),
        user_labels,
        conditions,
        notification_channels: vec![channel.to_owned()],
        documentation: format!(
            "Created by `zcd init --fast-alerts` for {project}. An opened incident makes the zcd \
             kill switch close the project's services (level 50, reversible): the egress rate \
             would cost about {threshold} or more per hour ({percent} % of the budget). \
             `zcd killswitch status --project {project}` shows it, `zcd revive --project \
             {project}` opens everything again."
        ),
        auto_close: AUTO_CLOSE,
    })
}

/// The channel zcd creates on the budget topic.
pub fn channel_spec(topic: &str) -> NotificationChannelSpec {
    NotificationChannelSpec {
        display_name: ALERT_CHANNEL_NAME.to_owned(),
        topic: topic.to_owned(),
        user_labels: [(ALERT_LABEL_KEY.to_owned(), ALERT_LABEL_VALUE.to_owned())].into(),
    }
}

/// `true` when `policy` checks what `percent` wants and notifies `channel`.
pub fn policy_up_to_date(policy: &AlertPolicy, percent: u8, channel: Option<&str>) -> bool {
    let Some(conditions) = conditions(percent) else {
        return false;
    };
    let Some(channel) = channel else {
        return false;
    };
    policy.user_labels.get(ALERT_SPEC_LABEL) == Some(&spec_hash(&conditions))
        && policy.notification_channels == [channel.to_owned()]
        && policy.conditions == ALERT_CONDITIONS
}

/// The plan note on the price of fast alerts.
pub fn price_note(percent: u8) -> String {
    let points = POINTS_PER_CONDITION_MONTH * ALERT_CONDITIONS as u64;
    let per_condition: f64 = PRICE_PER_CONDITION_USD.parse().unwrap_or(0.0);
    let per_million: f64 = PRICE_PER_MILLION_POINTS_USD.parse().unwrap_or(0.0);
    let monthly = per_condition * ALERT_CONDITIONS as f64 + per_million * points as f64 / 1e6;
    format!(
        "fast alerts: NOT FREE once Google charges for alerting. zcd creates 1 alert policy with \
         {ALERT_CONDITIONS} conditions (Hosting egress, Cloud Run egress to the internet) that \
         notifies the kill switch through the budget topic within minutes when the egress would \
         cost {} or more per hour ({percent} % of the budget). Google's price \
         (cloud.google.com/monitoring/pricing): ${PRICE_PER_CONDITION_USD} a month per metric \
         reference (one per condition) plus ${PRICE_PER_MILLION_POINTS_USD} per million points returned, starting no \
         sooner than {ALERTING_CHARGED_FROM}; free until then. Estimate: {} conditions × \
         ${PRICE_PER_CONDITION_USD} + about {} points × ${PRICE_PER_MILLION_POINTS_USD}/million \
         ≈ ${monthly:.2} a month, which the 1-unit budget sees as spend. Without \
         --fast-alerts the kill switch still reads the metrics itself on every budget message \
         (free, a trip within about 20–40 minutes); the next `zcd init` without the flag \
         removes the policy and the channel.",
        threshold_per_hour(percent).map_or_else(|| "?".to_owned(), |a| a.to_string()),
        ALERT_CONDITIONS,
        points,
    )
}

/// The plan note on the tripwire setting.
pub fn tripwire_note(percent: u8) -> String {
    match threshold_per_hour(percent) {
        None => "traffic tripwire: OFF (`--tripwire off`). Only the budget, whose data lags \
                 10–12 hours behind the spend, can trip the kill switch; `zcd init \
                 --tripwire <percent>` turns it on again."
            .to_owned(),
        Some(threshold) => format!(
            "traffic tripwire: on at {percent} % of the budget per hour (a spend rate of \
             {threshold} or more per hour; never below {MIN_TRIPWIRE_PER_HOUR}). On every budget \
             message (about every 20 minutes) the kill switch reads the last hour of Cloud \
             Monitoring metrics (Hosting and Cloud Run egress, instance time, requests; free \
             within the 1 million series a billing account may read each month) and closes \
             the project at 50 % when the estimate reaches it. `--tripwire <1-100|off>` \
             changes it."
        ),
    }
}

/// The names of `items` not in `keep`, sorted.
pub fn extra<'a>(items: impl Iterator<Item = &'a str>, keep: Option<&str>) -> Vec<String> {
    items
        .filter(|name| Some(*name) != keep)
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds_follow_the_percent_and_the_floor() {
        assert_eq!(threshold_per_hour(10), Some("0.1".parse().expect("amount")));
        assert_eq!(threshold_per_hour(1), Some("0.05".parse().expect("amount")));
        assert_eq!(threshold_per_hour(0), None);
        let at10 = conditions(10).expect("on");
        // 0.1 per hour: (0.1 / 0.1347) GiB + 15 MiB per hour, and 0.1 / 0.108 GiB per hour.
        assert_eq!(at10[0].threshold, 225_796);
        assert_eq!(at10[1].threshold, 276_169);
        let at20 = conditions(20).expect("on");
        assert!(at20[1].threshold > at10[1].threshold);
        assert_ne!(spec_hash(&at10), spec_hash(&at20));
        assert_eq!(spec_hash(&at10).len(), 12);
    }

    #[test]
    fn the_policy_is_labelled_and_names_the_channel() {
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        let spec = policy_spec(&project, 10, "projects/p/notificationChannels/1").expect("on");
        assert!(is_zcd(&spec.user_labels));
        assert_eq!(spec.conditions.len(), ALERT_CONDITIONS);
        let policy = AlertPolicy {
            name: "projects/p/alertPolicies/9".into(),
            display_name: spec.display_name.clone(),
            user_labels: spec.user_labels.clone(),
            notification_channels: spec.notification_channels.clone(),
            conditions: spec.conditions.len(),
        };
        assert!(policy_up_to_date(
            &policy,
            10,
            Some("projects/p/notificationChannels/1")
        ));
        assert!(!policy_up_to_date(
            &policy,
            20,
            Some("projects/p/notificationChannels/1")
        ));
        assert!(!policy_up_to_date(
            &policy,
            10,
            Some("projects/p/notificationChannels/2")
        ));
        assert!(!policy_up_to_date(&policy, 10, None));
        assert!(policy_spec(&project, 0, "c").is_none());
    }

    #[test]
    fn notes_name_the_price_and_the_setting() {
        let note = price_note(10);
        assert!(
            note.contains("$0.35 a month per metric reference"),
            "{note}"
        );
        assert!(note.contains("2027-09-01"), "{note}");
        assert!(note.contains("≈ $0.79 a month"), "{note}");
        assert!(tripwire_note(0).contains("OFF"));
        assert!(tripwire_note(25).contains("0.25 or more per hour"));
        assert_eq!(
            notification_agent(ProjectNumber(42)),
            "serviceAccount:service-42@gcp-sa-monitoring-notification.iam.gserviceaccount.com"
        );
        assert_eq!(
            extra(["b", "a", "c"].into_iter(), Some("c")),
            vec!["a".to_owned(), "b".to_owned()]
        );
    }
}
