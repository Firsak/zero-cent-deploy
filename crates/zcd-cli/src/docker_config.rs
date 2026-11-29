//! Does docker know how to log in to an Artifact Registry host? Looked up in the docker client
//! config (`$DOCKER_CONFIG/config.json`, else `~/.docker/config.json`) before a long local
//! build, so a missing credential helper stops the run before the build, not after the push.
//!
//! Only key names are read: `credHelpers` and `auths` are parsed into the names of their
//! entries and every value (an `auths` entry can hold a token) is skipped without being kept,
//! logged or printed.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::IgnoredAny;

/// What the docker config says about one registry host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryAuth {
    /// `credHelpers` or `auths` has an entry for the host.
    Configured,
    /// Only a global `credsStore` (or a config that cannot be read): cannot tell, so go on.
    Unknown,
    /// Nothing that could log in to the host.
    Missing,
}

/// The parts of `config.json` that matter; values are skipped, never stored.
#[derive(Deserialize)]
struct DockerConfig {
    #[serde(rename = "credHelpers", default)]
    cred_helpers: Option<BTreeMap<String, IgnoredAny>>,
    #[serde(default)]
    auths: Option<BTreeMap<String, IgnoredAny>>,
    #[serde(rename = "credsStore", default)]
    creds_store: Option<String>,
}

/// Classifies `host` (e.g. `europe-west1-docker.pkg.dev`) against the config text; `None` is a
/// config file that does not exist.
pub fn registry_auth(config: Option<&str>, host: &str) -> RegistryAuth {
    let Some(text) = config else {
        return RegistryAuth::Missing;
    };
    let Ok(parsed) = serde_json::from_str::<DockerConfig>(text) else {
        return RegistryAuth::Unknown;
    };
    // `docker login` writes the bare host; some tools write it with a scheme or a trailing slash.
    let matches = |key: &str| {
        let bare = key
            .strip_prefix("https://")
            .or_else(|| key.strip_prefix("http://"))
            .unwrap_or(key);
        bare.trim_end_matches('/') == host
    };
    let listed = |entries: &Option<BTreeMap<String, IgnoredAny>>| {
        entries
            .as_ref()
            .is_some_and(|map| map.keys().any(|key| matches(key)))
    };
    if listed(&parsed.cred_helpers) || listed(&parsed.auths) {
        RegistryAuth::Configured
    } else if parsed.creds_store.is_some_and(|store| !store.is_empty()) {
        RegistryAuth::Unknown
    } else {
        RegistryAuth::Missing
    }
}

/// Where docker keeps its client config; `None` when neither variable is set.
pub fn config_path(docker_config: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    match docker_config.filter(|dir| !dir.is_empty()) {
        Some(dir) => Some(PathBuf::from(dir).join("config.json")),
        None => home
            .filter(|dir| !dir.is_empty())
            .map(|dir| PathBuf::from(dir).join(".docker").join("config.json")),
    }
}

/// The command that gives docker a login for `host`.
pub fn fix_command(host: &str) -> String {
    format!("gcloud auth configure-docker {host}")
}

/// Reads the config at `path` (when there is one) through `read` and classifies `host`. A file
/// that exists but cannot be read counts as unknown.
pub fn registry_auth_at(
    path: Option<&Path>,
    host: &str,
    read: impl Fn(&Path) -> io::Result<String>,
) -> RegistryAuth {
    let Some(path) = path else {
        return RegistryAuth::Missing;
    };
    match read(path) {
        Ok(text) => registry_auth(Some(&text), host),
        Err(err) if err.kind() == io::ErrorKind::NotFound => RegistryAuth::Missing,
        Err(_) => RegistryAuth::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "europe-west1-docker.pkg.dev";

    fn auth(text: &str) -> RegistryAuth {
        registry_auth(Some(text), HOST)
    }

    #[test]
    fn a_credential_helper_for_the_host_is_enough() {
        let config = format!(r#"{{"credHelpers": {{"{HOST}": "gcloud"}}}}"#);
        assert_eq!(auth(&config), RegistryAuth::Configured);
    }

    #[test]
    fn an_auths_key_for_the_host_is_enough() {
        let config = format!(r#"{{"auths": {{"{HOST}": {{"auth": "c2VjcmV0"}}}}}}"#);
        assert_eq!(auth(&config), RegistryAuth::Configured);
    }

    #[test]
    fn an_auths_key_with_a_scheme_is_enough() {
        for key in [
            format!("https://{HOST}"),
            format!("https://{HOST}/"),
            format!("{HOST}/"),
        ] {
            let config = format!(r#"{{"auths": {{"{key}": {{}}}}}}"#);
            assert_eq!(auth(&config), RegistryAuth::Configured, "{key}");
        }
        let lookalike = format!(r#"{{"auths": {{"https://{HOST}.example.com": {{}}}}}}"#);
        assert_eq!(auth(&lookalike), RegistryAuth::Missing);
    }

    #[test]
    fn another_host_does_not_count() {
        let config = r#"{"credHelpers": {"us-docker.pkg.dev": "gcloud"},
                         "auths": {"https://index.docker.io/v1/": {}}}"#;
        assert_eq!(auth(config), RegistryAuth::Missing);
        assert_eq!(auth("{}"), RegistryAuth::Missing);
    }

    #[test]
    fn a_global_store_alone_cannot_be_judged() {
        assert_eq!(auth(r#"{"credsStore": "desktop"}"#), RegistryAuth::Unknown);
        assert_eq!(auth(r#"{"credsStore": ""}"#), RegistryAuth::Missing);
    }

    #[test]
    fn a_config_that_is_not_json_cannot_be_judged() {
        assert_eq!(auth("not json"), RegistryAuth::Unknown);
    }

    #[test]
    fn a_missing_file_is_missing() {
        assert_eq!(registry_auth(None, HOST), RegistryAuth::Missing);
    }

    #[test]
    fn docker_config_wins_over_home() {
        assert_eq!(
            config_path(Some("/cfg".into()), Some("/home/dev".into())),
            Some(PathBuf::from("/cfg/config.json"))
        );
        assert_eq!(
            config_path(Some("".into()), Some("/home/dev".into())),
            Some(PathBuf::from("/home/dev/.docker/config.json"))
        );
        assert_eq!(config_path(None, None), None);
    }

    #[test]
    fn reading_failures_are_told_apart() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("config.json");
        let read = |path: &Path| std::fs::read_to_string(path);
        assert_eq!(
            registry_auth_at(Some(&file), HOST, read),
            RegistryAuth::Missing
        );
        std::fs::write(
            &file,
            format!(r#"{{"credHelpers": {{"{HOST}": "gcloud"}}}}"#),
        )
        .expect("write");
        assert_eq!(
            registry_auth_at(Some(&file), HOST, read),
            RegistryAuth::Configured
        );
        // A directory in place of the file: exists, cannot be read.
        assert_eq!(
            registry_auth_at(Some(dir.path()), HOST, read),
            RegistryAuth::Unknown
        );
        assert_eq!(registry_auth_at(None, HOST, read), RegistryAuth::Missing);
    }
}
