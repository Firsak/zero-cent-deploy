//! JSON fixtures addressed relative to the calling crate's root.
//!
//! The [`fixture!`](crate::fixture) and [`recorded!`](crate::recorded) macros expand
//! `env!("CARGO_MANIFEST_DIR")` in the **calling** crate, so
//! `recorded!("tests/fixtures/recorded/run_services_get.json")` inside `zcd-gcp`'s tests reads
//! `crates/zcd-gcp/tests/fixtures/recorded/run_services_get.json` wherever `cargo test` runs.
//!
//! Recorded API responses are `{"status": <http status>, "body": <json>}` files captured from
//! real read-only GETs (scrubbed); see `crates/zcd-gcp/tests/fixtures/recorded/`.

use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

/// Why a fixture could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum FixtureError {
    #[error("fixture path `{0}` must be relative to the crate root and stay inside it")]
    Path(String),
    #[error("cannot read fixture {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("fixture {path} is not valid JSON: {source}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error(
        "fixture {path} is not a recorded response {{\"status\": <u16>, \"body\": ...}}: {source}"
    )]
    Shape {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
}

/// A recorded HTTP response.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedResponse {
    /// HTTP status code.
    pub status: u16,
    /// JSON body.
    pub body: Value,
}

/// `crate_root/relative`, refusing absolute paths and `..` so fixtures stay inside the crate.
pub fn fixture_path(crate_root: &str, relative: &str) -> Result<PathBuf, FixtureError> {
    let rel = Path::new(relative);
    let inside = !relative.is_empty()
        && rel
            .components()
            .all(|component| matches!(component, Component::Normal(_) | Component::CurDir));
    if !inside {
        return Err(FixtureError::Path(relative.to_owned()));
    }
    Ok(Path::new(crate_root).join(rel))
}

/// Reads a JSON fixture at `relative` under `crate_root`.
pub fn load_json(crate_root: &str, relative: &str) -> Result<Value, FixtureError> {
    let path = fixture_path(crate_root, relative)?;
    let bytes = std::fs::read(&path).map_err(|source| FixtureError::Io {
        path: path.clone(),
        source,
    })?;
    serde_json::from_slice(&bytes).map_err(|source| FixtureError::Json { path, source })
}

/// Reads a recorded response fixture at `relative` under `crate_root`.
pub fn load_recorded(crate_root: &str, relative: &str) -> Result<RecordedResponse, FixtureError> {
    let value = load_json(crate_root, relative)?;
    serde_json::from_value(value).map_err(|source| FixtureError::Shape {
        path: Path::new(crate_root).join(relative),
        source,
    })
}

/// Loads a JSON fixture relative to the calling crate's `Cargo.toml` directory.
#[macro_export]
macro_rules! fixture {
    ($relative:expr) => {
        $crate::fixtures::load_json(env!("CARGO_MANIFEST_DIR"), $relative)
    };
}

/// Loads a recorded response (`{"status", "body"}`) relative to the calling crate's root.
#[macro_export]
macro_rules! recorded {
    ($relative:expr) => {
        $crate::fixtures::load_recorded(env!("CARGO_MANIFEST_DIR"), $relative)
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_must_stay_inside_the_crate() {
        assert!(fixture_path("/crate", "tests/fixtures/a.json").is_ok());
        assert!(fixture_path("/crate", "./tests/a.json").is_ok());
        for bad in [
            "",
            "/etc/passwd",
            "../other/tests/a.json",
            "tests/../../x.json",
        ] {
            assert!(
                matches!(fixture_path("/crate", bad), Err(FixtureError::Path(_))),
                "{bad}"
            );
        }
    }
}
