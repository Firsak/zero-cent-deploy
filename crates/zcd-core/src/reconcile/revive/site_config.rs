//! `intent.sites.<site>.config_json` → [`HostingConfig`] for rebuilding a site whose prior
//! version is gone.
//!
//! The kill switch stores the Hosting REST `ServingConfig` of the released version verbatim
//! (camelCase wire form). This reads it with the same strict rules as the REST adapter in
//! `zcd-gcp/src/hosting.rs`: a field zcd does not model refuses the rebuild instead of dropping
//! rules of another app.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::ports::{
    HeaderRule, HostingConfig, Redirect, Rewrite, RewriteTarget, TrailingSlash, UrlPattern,
};

/// Cloud Run region Firebase uses when a rewrite omits it.
const DEFAULT_RUN_REGION: &str = "us-central1";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireConfig {
    #[serde(default)]
    rewrites: Vec<WireRewrite>,
    #[serde(default)]
    redirects: Vec<WireRedirect>,
    #[serde(default)]
    headers: Vec<WireHeader>,
    #[serde(default)]
    clean_urls: Option<bool>,
    #[serde(default)]
    trailing_slash_behavior: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireRewrite {
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    function: Option<String>,
    #[serde(default)]
    function_region: Option<String>,
    #[serde(default)]
    run: Option<WireRun>,
    #[serde(default)]
    dynamic_links: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireRun {
    service_id: String,
    #[serde(default)]
    region: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireRedirect {
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    regex: Option<String>,
    status_code: u16,
    location: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireHeader {
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

fn pattern(glob: Option<String>, regex: Option<String>) -> Result<UrlPattern, String> {
    match (glob, regex) {
        (Some(glob), None) => Ok(UrlPattern::Glob(glob)),
        (None, Some(regex)) => Ok(UrlPattern::Regex(regex)),
        _ => Err("a rule needs exactly one of `glob` and `regex`".to_owned()),
    }
}

/// Converts a stored `config_json`; `Err` names what zcd cannot rebuild faithfully.
pub fn hosting_config_from_json(config: &Map<String, Value>) -> Result<HostingConfig, String> {
    let wire: WireConfig = serde_json::from_value(Value::Object(config.clone()))
        .map_err(|err| format!("the stored config uses something zcd does not model ({err})"))?;
    let rewrites = wire
        .rewrites
        .into_iter()
        .map(|rule| {
            let pattern = pattern(rule.glob, rule.regex)?;
            let target = match (rule.run, rule.path, rule.function, rule.dynamic_links) {
                (Some(run), None, None, None | Some(false)) => RewriteTarget::Run {
                    service_id: run.service_id,
                    region: run.region.unwrap_or_else(|| DEFAULT_RUN_REGION.to_owned()),
                },
                (None, Some(path), None, None | Some(false)) => RewriteTarget::Path(path),
                (None, None, Some(function), None | Some(false)) => RewriteTarget::Function {
                    function,
                    region: rule.function_region,
                },
                (None, None, None, Some(true)) => RewriteTarget::DynamicLinks,
                _ => return Err("a rewrite needs exactly one target".to_owned()),
            };
            Ok(Rewrite { pattern, target })
        })
        .collect::<Result<_, String>>()?;
    let redirects = wire
        .redirects
        .into_iter()
        .map(|rule| {
            Ok(Redirect {
                pattern: pattern(rule.glob, rule.regex)?,
                location: rule.location,
                status_code: rule.status_code,
            })
        })
        .collect::<Result<_, String>>()?;
    let headers = wire
        .headers
        .into_iter()
        .map(|rule| {
            Ok(HeaderRule {
                pattern: pattern(rule.glob, rule.regex)?,
                headers: rule.headers,
            })
        })
        .collect::<Result<_, String>>()?;
    let trailing_slash = match wire.trailing_slash_behavior.as_deref() {
        None | Some("TRAILING_SLASH_BEHAVIOR_UNSPECIFIED") => None,
        Some("ADD") => Some(TrailingSlash::Add),
        Some("REMOVE") => Some(TrailingSlash::Remove),
        Some(other) => return Err(format!("unknown trailingSlashBehavior `{other}`")),
    };
    Ok(HostingConfig {
        rewrites,
        redirects,
        headers,
        clean_urls: wire.clean_urls,
        trailing_slash,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().expect("object").clone()
    }

    #[test]
    fn golden_site_config_converts() {
        let config = hosting_config_from_json(&map(json!({
            "headers": [{"glob": "/my-blog/_astro/**",
                         "headers": {"Cache-Control": "public, max-age=31536000, immutable"}}],
            "rewrites": [
                {"glob": "/my-blog/**",
                 "run": {"region": "europe-west1", "serviceId": "my-blog"}},
                {"glob": "/x/**", "run": {"serviceId": "x"}},
                {"regex": "^/p$", "path": "/index.html"}
            ],
            "redirects": [{"glob": "/old", "location": "/new", "statusCode": 301}],
            "cleanUrls": true,
            "trailingSlashBehavior": "REMOVE"
        })))
        .expect("modelled config");
        assert_eq!(config.rewrites.len(), 3);
        assert_eq!(
            config.rewrites[0].target,
            RewriteTarget::Run {
                service_id: "my-blog".into(),
                region: "europe-west1".into()
            }
        );
        assert_eq!(
            config.rewrites[1].target,
            RewriteTarget::Run {
                service_id: "x".into(),
                region: DEFAULT_RUN_REGION.into()
            }
        );
        assert_eq!(config.headers[0].headers.len(), 1);
        assert_eq!(config.redirects[0].status_code, 301);
        assert_eq!(config.clean_urls, Some(true));
        assert_eq!(config.trailing_slash, Some(TrailingSlash::Remove));
    }

    #[test]
    fn unmodelled_fields_refuse_the_rebuild() {
        for bad in [
            json!({"i18n": {"root": "/"}}),
            json!({"rewrites": [{"glob": "/a", "run": {"serviceId": "a", "tag": "t"}}]}),
            json!({"rewrites": [{"glob": "/a", "regex": "a", "path": "/b"}]}),
            json!({"rewrites": [{"glob": "/a"}]}),
            json!({"trailingSlashBehavior": "SIDEWAYS"}),
        ] {
            assert!(
                hosting_config_from_json(&map(bad.clone())).is_err(),
                "{bad}"
            );
        }
    }
}
