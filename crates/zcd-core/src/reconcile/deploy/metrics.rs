//! Revision labels of a deploy: the four numeric metrics plus commit and
//! trigger. Revisions are immutable, so all of them are set when the candidate revision is
//! created.
//!
//! Meaning of the numbers:
//! * `zcd-image-mb`: compressed image size in Artifact Registry, decimal megabytes;
//! * `zcd-build-s`: local `docker buildx` build plus push, seconds;
//! * `zcd-cold-ms`: local container start until the first 200, milliseconds (a proxy, not Cloud
//!   Run's cold start);
//! * `zcd-peak-mib`: highest local `docker stats` memory sample, MiB (a proxy as well).
//!
//! Label values are whole numbers: labels allow only `a-z0-9_-`.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::ports::Labels;

/// Compressed image size, decimal MB.
pub const LABEL_IMAGE_MB: &str = "zcd-image-mb";
/// Build and push time, seconds.
pub const LABEL_BUILD_S: &str = "zcd-build-s";
/// Local start until the first 200, milliseconds.
pub const LABEL_COLD_MS: &str = "zcd-cold-ms";
/// Peak local memory, MiB.
pub const LABEL_PEAK_MIB: &str = "zcd-peak-mib";
/// Commit the image was built from.
pub const LABEL_COMMIT: &str = "zcd-commit";
/// What started the deploy: `push`, `schedule` or `manual`.
pub const LABEL_TRIGGER: &str = "zcd-trigger";
/// The four numeric labels every zcd revision carries.
pub const METRIC_LABELS: [&str; 4] = [LABEL_IMAGE_MB, LABEL_BUILD_S, LABEL_COLD_MS, LABEL_PEAK_MIB];

const MB: u64 = 1_000_000;
const MIB: u64 = 1024 * 1024;

/// What started a deploy (`zcd-trigger`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Trigger {
    /// A push to the deploy branch.
    Push,
    /// A GitHub Actions `schedule` run: built without the layer cache.
    Schedule,
    /// A person (`zcd deploy` in a terminal, `workflow_dispatch`).
    Manual,
}

impl Trigger {
    /// The label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::Schedule => "schedule",
            Self::Manual => "manual",
        }
    }

    /// From `GITHUB_EVENT_NAME`: `push` and `schedule` keep their names, anything else
    /// (`workflow_dispatch`, ...) counts as manual.
    pub fn from_github_event(event: &str) -> Self {
        match event {
            "push" => Self::Push,
            "schedule" => Self::Schedule,
            _ => Self::Manual,
        }
    }
}

/// Measurements of one deploy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Metrics {
    pub image_bytes: u64,
    pub build: Duration,
    pub cold_start: Duration,
    pub peak_memory_bytes: u64,
}

/// `value / unit`, rounded half up.
fn rounded(value: u64, unit: u64) -> u64 {
    value.saturating_add(unit / 2) / unit
}

impl Metrics {
    /// The four numeric labels.
    pub fn labels(&self) -> Labels {
        let build_ms = u64::try_from(self.build.as_millis()).unwrap_or(u64::MAX);
        let cold_ms = u64::try_from(self.cold_start.as_millis()).unwrap_or(u64::MAX);
        Labels::from([
            (
                LABEL_IMAGE_MB.to_owned(),
                rounded(self.image_bytes, MB).to_string(),
            ),
            (
                LABEL_BUILD_S.to_owned(),
                rounded(build_ms, 1000).to_string(),
            ),
            (LABEL_COLD_MS.to_owned(), cold_ms.to_string()),
            (
                LABEL_PEAK_MIB.to_owned(),
                rounded(self.peak_memory_bytes, MIB).to_string(),
            ),
        ])
    }
}

/// A commit id usable as a label value: 7 to 40 lowercase hex digits (a git SHA-1 or its short
/// form). Anything else is left out instead of being mangled.
pub fn commit_label(commit: &str) -> Option<String> {
    let commit = commit.trim().to_ascii_lowercase();
    let valid = (7..=40).contains(&commit.len()) && commit.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then_some(commit)
}

/// Every label of a candidate revision.
pub fn revision_labels(metrics: &Metrics, trigger: Trigger, commit: Option<&str>) -> Labels {
    let mut labels = metrics.labels();
    labels.insert(LABEL_TRIGGER.to_owned(), trigger.label().to_owned());
    if let Some(commit) = commit.and_then(commit_label) {
        labels.insert(LABEL_COMMIT.to_owned(), commit);
    }
    labels
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_become_whole_numbers() {
        let metrics = Metrics {
            image_bytes: 48_300_000,
            build: Duration::from_millis(83_600),
            cold_start: Duration::from_millis(812),
            peak_memory_bytes: 40 * MIB + MIB / 2,
        };
        let labels = revision_labels(&metrics, Trigger::Schedule, Some("ABCDEF0123456"));
        assert_eq!(
            labels,
            Labels::from([
                ("zcd-image-mb".to_owned(), "48".to_owned()),
                ("zcd-build-s".to_owned(), "84".to_owned()),
                ("zcd-cold-ms".to_owned(), "812".to_owned()),
                ("zcd-peak-mib".to_owned(), "41".to_owned()),
                ("zcd-trigger".to_owned(), "schedule".to_owned()),
                ("zcd-commit".to_owned(), "abcdef0123456".to_owned()),
            ])
        );
        for key in METRIC_LABELS {
            assert!(labels[key].bytes().all(|b| b.is_ascii_digit()), "{key}");
        }
    }

    #[test]
    fn odd_commits_are_left_out_and_triggers_follow_github() {
        assert_eq!(commit_label("abc"), None);
        assert_eq!(commit_label("not-a-sha-at-all"), None);
        assert_eq!(commit_label(&"a".repeat(41)), None);
        assert_eq!(commit_label(" 0123abc\n").as_deref(), Some("0123abc"));
        assert_eq!(Trigger::from_github_event("push"), Trigger::Push);
        assert_eq!(Trigger::from_github_event("schedule"), Trigger::Schedule);
        assert_eq!(
            Trigger::from_github_event("workflow_dispatch"),
            Trigger::Manual
        );
    }
}
