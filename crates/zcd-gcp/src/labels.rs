//! Label codec and read-modify-write merging.
//!
//! zcd keeps its state in labels: metric labels on revisions (`zcd-image-mb`,
//! `zcd-cold-ms`, ...), mirrors on services and projects (`zcd-prev-ingress`, `zcd-ks-level`,
//! `zcd-hard-stop`). The codec is deliberately stricter than GCP: keys start with `a-z`, keys and
//! values use only `a-z0-9_-` and are at most 63 characters, numbers are plain integers without
//! dots (store cents, not euros).
//!
//! Cloud Run's `updateMask=labels` **replaces the whole map**, so labels are only ever
//! changed through [`merge`] / [`merge_service_labels`]: read the current map, apply a
//! [`LabelPatch`], write the result. Cloud Run does not enforce the etag on PATCH, so the
//! write is not compare-and-swap; a concurrent label write between read and write can be lost.
//! Callers that care (kill-switch mirrors) re-read afterwards.

use std::collections::BTreeSet;

use zcd_core::ports::{
    Ingress, Labels, PortError, Project, ProjectId, ProjectsApi, RunApi, Service, ServiceName,
};

/// How often a project label merge is retried after a concurrent change (etag → `Conflict`).
const PROJECT_LABEL_ATTEMPTS: u32 = 3;

/// Longest key or value GCP accepts.
pub const MAX_LEN: usize = 63;
/// Most labels one resource may carry.
pub const MAX_LABELS: usize = 64;

/// Why a label key or value was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LabelError {
    #[error("label key is empty")]
    EmptyKey,
    #[error("label key `{0}` must start with a lowercase letter")]
    KeyStart(String),
    #[error("label {what} `{text}` is longer than 63 characters")]
    TooLong { what: &'static str, text: String },
    #[error("label {what} `{text}` may only contain a-z, 0-9, `_` and `-`")]
    InvalidChar { what: &'static str, text: String },
    #[error(
        "label value `{0}` is not a canonical non-negative integer (no dots, signs or leading zeros)"
    )]
    NotANumber(String),
    #[error("label value `{value}` is not one of {expected}")]
    UnknownValue {
        value: String,
        expected: &'static str,
    },
    #[error("a resource may carry at most 64 labels, the merge would leave {0}")]
    TooMany(usize),
}

impl From<LabelError> for PortError {
    fn from(err: LabelError) -> Self {
        PortError::InvalidArgument {
            message: err.to_string(),
        }
    }
}

fn allowed(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
}

fn check_text(what: &'static str, text: &str) -> Result<(), LabelError> {
    if text.len() > MAX_LEN {
        return Err(LabelError::TooLong {
            what,
            text: text.to_owned(),
        });
    }
    if !text.bytes().all(allowed) {
        return Err(LabelError::InvalidChar {
            what,
            text: text.to_owned(),
        });
    }
    Ok(())
}

/// Validates a label key: 1–63 characters of `a-z0-9_-`, starting with a letter.
pub fn validate_key(key: &str) -> Result<(), LabelError> {
    let first = key.bytes().next().ok_or(LabelError::EmptyKey)?;
    check_text("key", key)?;
    if !first.is_ascii_lowercase() {
        return Err(LabelError::KeyStart(key.to_owned()));
    }
    Ok(())
}

/// Validates a label value: 0–63 characters of `a-z0-9_-`.
pub fn validate_value(value: &str) -> Result<(), LabelError> {
    check_text("value", value)
}

/// Validates every entry and the label count of a map zcd writes.
pub fn validate(labels: &Labels) -> Result<(), LabelError> {
    if labels.len() > MAX_LABELS {
        return Err(LabelError::TooMany(labels.len()));
    }
    for (key, value) in labels {
        validate_key(key)?;
        validate_value(value)?;
    }
    Ok(())
}

/// Encodes a non-negative integer (bytes, milliseconds, cents). `u64::MAX` has 20 digits.
pub fn encode_number(value: u64) -> String {
    value.to_string()
}

/// Decodes [`encode_number`] output. Only the canonical form is accepted: digits, no sign, no
/// dot, no leading zero (except `0` itself), so `decode → encode` is the identity.
pub fn decode_number(value: &str) -> Result<u64, LabelError> {
    let canonical = !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'));
    if !canonical {
        return Err(LabelError::NotANumber(value.to_owned()));
    }
    value
        .parse()
        .map_err(|_| LabelError::NotANumber(value.to_owned()))
}

/// Encodes an on/off switch (`zcd-hard-stop=on|off`).
pub fn encode_flag(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// Decodes [`encode_flag`] output.
pub fn decode_flag(value: &str) -> Result<bool, LabelError> {
    match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(LabelError::UnknownValue {
            value: value.to_owned(),
            expected: "`on`, `off`",
        }),
    }
}

/// Encodes an ingress setting for the `zcd-prev-ingress` mirror (the kill switch never writes
/// `internal` there; the value exists so a corrupt mirror is still readable).
pub fn encode_ingress(ingress: Ingress) -> &'static str {
    match ingress {
        Ingress::All => "all",
        Ingress::Internal => "internal",
        Ingress::InternalAndCloudLoadBalancing => "internal-and-cloud-load-balancing",
    }
}

/// Decodes [`encode_ingress`] output.
pub fn decode_ingress(value: &str) -> Result<Ingress, LabelError> {
    match value {
        "all" => Ok(Ingress::All),
        "internal" => Ok(Ingress::Internal),
        "internal-and-cloud-load-balancing" => Ok(Ingress::InternalAndCloudLoadBalancing),
        _ => Err(LabelError::UnknownValue {
            value: value.to_owned(),
            expected: "`all`, `internal`, `internal-and-cloud-load-balancing`",
        }),
    }
}

/// Turns free text (a branch name, a commit subject) into a valid label value: lowercase, every
/// other character becomes `-`, cut to 63 characters. Valid values come back unchanged.
pub fn sanitize_value(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            let lower = c.to_ascii_lowercase();
            if lower.is_ascii() && allowed(lower as u8) {
                lower
            } else {
                '-'
            }
        })
        .take(MAX_LEN)
        .collect()
}

/// Label changes zcd wants on top of whatever is there now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabelPatch {
    /// Keys to add or overwrite.
    pub set: Labels,
    /// Keys to delete (missing keys are fine).
    pub remove: BTreeSet<String>,
}

impl LabelPatch {
    /// Adds or overwrites `key`.
    pub fn set(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.set.insert(key.into(), value.into());
        self
    }

    /// Deletes `key`.
    pub fn remove(mut self, key: impl Into<String>) -> Self {
        self.remove.insert(key.into());
        self
    }

    /// `true` if applying the patch to `current` changes nothing.
    pub fn is_noop_for(&self, current: &Labels) -> bool {
        self.set
            .iter()
            .all(|(key, value)| current.get(key) == Some(value))
            && self.remove.iter().all(|key| !current.contains_key(key))
    }
}

/// Applies `patch` to `current`. Labels zcd does not mention (other tools', the user's) are kept
/// as they are and are not re-validated; the keys and values zcd sets must pass the codec.
pub fn merge(current: &Labels, patch: &LabelPatch) -> Result<Labels, LabelError> {
    for (key, value) in &patch.set {
        validate_key(key)?;
        validate_value(value)?;
    }
    let mut merged = current.clone();
    for key in &patch.remove {
        merged.remove(key);
    }
    merged.extend(patch.set.iter().map(|(k, v)| (k.clone(), v.clone())));
    if merged.len() > MAX_LABELS {
        return Err(LabelError::TooMany(merged.len()));
    }
    Ok(merged)
}

/// Read-modify-write of a Cloud Run service's labels: reads the service, merges `patch` into its
/// current map and writes the whole merged map back (`updateMask=labels` replaces everything).
/// Skips the write when nothing would change. Works with any [`RunApi`] (REST or fake).
pub async fn merge_service_labels(
    run: &dyn RunApi,
    name: &ServiceName,
    patch: &LabelPatch,
) -> Result<Service, PortError> {
    let current = run
        .get_service(name)
        .await?
        .ok_or_else(|| PortError::NotFound {
            resource: format!(
                "projects/{}/locations/{}/services/{}",
                name.project, name.region, name.service
            ),
        })?;
    if patch.is_noop_for(&current.labels) {
        return Ok(current);
    }
    let merged = merge(&current.labels, patch)?;
    run.set_labels(name, &merged).await
}

/// Read-modify-write of a project's labels (`zcd-host`, `zcd-hard-stop` mirror): reads the
/// project, merges `patch` and writes the whole map back with the read's etag; re-reads and
/// re-merges after a concurrent change. Skips the write when nothing would change. Works with
/// any [`ProjectsApi`] (REST or fake).
pub async fn merge_project_labels(
    projects: &dyn ProjectsApi,
    id: &ProjectId,
    patch: &LabelPatch,
) -> Result<Project, PortError> {
    let mut attempt = 1;
    loop {
        let current = projects
            .get_project(id)
            .await?
            .ok_or_else(|| PortError::NotFound {
                resource: format!("projects/{id}"),
            })?;
        if patch.is_noop_for(&current.labels) {
            return Ok(current);
        }
        let merged = merge(&current.labels, patch)?;
        match projects
            .set_labels(id, &merged, current.etag.as_deref())
            .await
        {
            Err(PortError::Conflict { .. }) if attempt < PROJECT_LABEL_ATTEMPTS => attempt += 1,
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(pairs: &[(&str, &str)]) -> Labels {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn keys_and_values_follow_the_strict_codec() {
        for key in ["zcd-project", "zcd_image_mb", "a", &"k".repeat(63)] {
            assert_eq!(validate_key(key), Ok(()), "{key}");
        }
        assert_eq!(validate_key(""), Err(LabelError::EmptyKey));
        assert!(matches!(validate_key("1abc"), Err(LabelError::KeyStart(_))));
        assert!(matches!(validate_key("-abc"), Err(LabelError::KeyStart(_))));
        assert!(matches!(
            validate_key(&"k".repeat(64)),
            Err(LabelError::TooLong { .. })
        ));
        for bad in ["Zcd", "zcd.project", "zcd/project", "zcd project", "zcd-ü"] {
            assert!(
                matches!(validate_key(bad), Err(LabelError::InvalidChar { .. })),
                "{bad}"
            );
        }
        for value in ["", "all", "0", "105", "src-0123abcdef", &"v".repeat(63)] {
            assert_eq!(validate_value(value), Ok(()), "{value}");
        }
        for bad in ["1.05", "All", "a b", "€"] {
            assert!(validate_value(bad).is_err(), "{bad}");
        }
        assert!(matches!(
            validate_value(&"v".repeat(64)),
            Err(LabelError::TooLong { .. })
        ));
    }

    #[test]
    fn numbers_round_trip_without_dots() {
        for n in [
            0,
            1,
            9,
            10,
            99,
            105,
            256,
            1_000_000,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            let encoded = encode_number(n);
            assert_eq!(validate_value(&encoded), Ok(()));
            assert!(!encoded.contains('.'));
            assert_eq!(decode_number(&encoded), Ok(n), "{encoded}");
        }
        for canonical in ["0", "7", "4500", "18446744073709551615"] {
            let decoded = decode_number(canonical).expect("canonical number");
            assert_eq!(encode_number(decoded), canonical);
        }
        for bad in [
            "",
            "01",
            "00",
            "1.0",
            "1.05",
            "-1",
            "+1",
            "1e3",
            " 1",
            "18446744073709551616",
        ] {
            assert_eq!(
                decode_number(bad),
                Err(LabelError::NotANumber(bad.to_owned())),
                "{bad}"
            );
        }
    }

    #[test]
    fn flags_and_ingress_round_trip() {
        for on in [true, false] {
            assert_eq!(decode_flag(encode_flag(on)), Ok(on));
        }
        assert!(decode_flag("true").is_err());
        for ingress in [
            Ingress::All,
            Ingress::Internal,
            Ingress::InternalAndCloudLoadBalancing,
        ] {
            let encoded = encode_ingress(ingress);
            assert_eq!(validate_value(encoded), Ok(()));
            assert_eq!(decode_ingress(encoded), Ok(ingress));
        }
        // The value a live check left on a real service (recorded fixture).
        assert_eq!(decode_ingress("all"), Ok(Ingress::All));
        assert!(decode_ingress("INGRESS_TRAFFIC_ALL").is_err());
    }

    #[test]
    fn sanitize_always_produces_valid_values_and_keeps_valid_ones() {
        for raw in [
            "Feature/Login Page",
            "production",
            "ÄÖÜ-ß",
            "a.b.c",
            &"x".repeat(100),
            "",
        ] {
            let value = sanitize_value(raw);
            assert_eq!(validate_value(&value), Ok(()), "{raw} -> {value}");
            assert_eq!(sanitize_value(&value), value, "sanitize is idempotent");
        }
        assert_eq!(sanitize_value("Feature/Login Page"), "feature-login-page");
        assert_eq!(sanitize_value("src-0123abcdef"), "src-0123abcdef");
    }

    #[test]
    fn merge_keeps_foreign_labels_and_applies_the_patch() {
        let current = labels(&[
            ("zcd-project", "blog"),
            ("zcd-prev-ingress", "all"),
            ("team", "Ops"), // foreign, not codec-valid: kept untouched
        ]);
        let patch = LabelPatch::default()
            .set("zcd-project", "my-blog")
            .set("zcd-ks-level", "50")
            .remove("zcd-prev-ingress")
            .remove("never-there");
        let merged = merge(&current, &patch).expect("valid patch");
        assert_eq!(
            merged,
            labels(&[
                ("team", "Ops"),
                ("zcd-ks-level", "50"),
                ("zcd-project", "my-blog"),
            ])
        );
        assert!(!patch.is_noop_for(&current));
        assert!(patch.is_noop_for(&merged));
    }

    #[test]
    fn merge_rejects_invalid_entries_and_too_many_labels() {
        let patch = LabelPatch::default().set("zcd-cost", "1.05");
        assert!(matches!(
            merge(&Labels::new(), &patch),
            Err(LabelError::InvalidChar { .. })
        ));
        let full: Labels = (0..64).map(|i| (format!("k{i}"), String::new())).collect();
        assert_eq!(validate(&full), Ok(()));
        let patch = LabelPatch::default().set("one-more", "x");
        assert_eq!(merge(&full, &patch), Err(LabelError::TooMany(65)));
        assert!(matches!(
            PortError::from(LabelError::EmptyKey),
            PortError::InvalidArgument { .. }
        ));
    }
}
