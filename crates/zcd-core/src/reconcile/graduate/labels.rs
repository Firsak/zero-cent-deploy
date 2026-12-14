//! Labels of a moved app. The Python kill switch reads the same names; they must stay equal on
//! both sides.
//!
//! On the paid project: [`LABEL_GRADUATE`] (the app) and the mirrors of its ceiling settings
//! ([`MIRROR_LABELS`]), from which the kill switch rebuilds them when its state object is lost.
//! On services: [`LABEL_GRADUATED_TO`] (the old service, deploys refused with exit 22),
//! [`LABEL_GRADUATE_PRIVATE`] (the new service before the switch stage, no `allUsers`) and
//! [`LABEL_MAINTENANCE`] (maintenance mode, deploys refused with exit 23).

/// On the paid project: the app it was made for.
pub const LABEL_GRADUATE: &str = "zcd-graduate";
/// On the old service and its preview: the paid project the app moved to.
pub const LABEL_GRADUATED_TO: &str = "zcd-graduated-to";
/// On the new service until the switch stage: a deploy grants no `allUsers`.
pub const LABEL_GRADUATE_PRIVATE: &str = "zcd-graduate-private";
/// On a service in maintenance mode, with the value [`MAINTENANCE_ON`].
pub const LABEL_MAINTENANCE: &str = "zcd-maintenance";
/// Value of [`LABEL_MAINTENANCE`] while maintenance mode is on.
pub const MAINTENANCE_ON: &str = "on";

/// Mirror of the monthly ceiling, in minor units of the currency.
pub const LABEL_GRAD_CEILING: &str = "zcd-grad-ceiling";
/// Mirror of the fixed monthly cost, in minor units of the currency.
pub const LABEL_GRAD_FIXED: &str = "zcd-grad-fixed";
/// Mirror of the currency: the ISO 4217 code in lower case.
pub const LABEL_GRAD_CURRENCY: &str = "zcd-grad-currency";
/// Mirror of `on_ceiling`: `alert`, `stop` or `unlink`.
pub const LABEL_GRAD_ON_CEILING: &str = "zcd-grad-on-ceiling";
/// Mirror of the budget ID.
pub const LABEL_GRAD_BUDGET: &str = "zcd-grad-budget";
/// Mirror of the prices object: the first 12 hex digits of its sha256.
pub const LABEL_GRAD_PRICES: &str = "zcd-grad-prices";

/// Every mirror label of the paid project.
pub const MIRROR_LABELS: [&str; 6] = [
    LABEL_GRAD_CEILING,
    LABEL_GRAD_FIXED,
    LABEL_GRAD_CURRENCY,
    LABEL_GRAD_ON_CEILING,
    LABEL_GRAD_BUDGET,
    LABEL_GRAD_PRICES,
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn labels_are_distinct_valid_zcd_keys() {
        let all = [
            LABEL_GRADUATE,
            LABEL_GRADUATED_TO,
            LABEL_GRADUATE_PRIVATE,
            LABEL_MAINTENANCE,
        ]
        .into_iter()
        .chain(MIRROR_LABELS)
        .collect::<Vec<_>>();
        assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), all.len());
        for key in all {
            // Google label keys: at most 63 characters of a-z, 0-9, `_` and `-`, starting with
            // a letter.
            assert!(key.starts_with("zcd-") && key.len() <= 63, "{key}");
            assert!(
                key.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{key}"
            );
        }
        assert!(MIRROR_LABELS.iter().all(|key| key.starts_with("zcd-grad-")));
    }
}
