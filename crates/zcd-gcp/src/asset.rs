//! [`AssetApi`] over the Cloud Asset Inventory API `v1` (REST):
//! `GET projects/{p}:searchAllResources?query=labels.<key>:<value|*>` (paginated).
//!
//! * The query syntax `labels.<key>:*` was checked against the live API and the answer shape is pinned by a
//!   recorded fixture; `labels.<key>:<value>` is a token match per the reference, so the adapter
//!   keeps only results whose label equals `value` exactly.
//! * Key and value are spliced into the query: only label characters (`a-z0-9_-`) are allowed.
//! * The index lags about 45 s behind changes; callers that wait for an empty answer
//!   (`zcd down`) poll.

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use zcd_core::ports::{AssetApi, AssetRef, Labels, PortError, ProjectId};

use crate::http::{GcpClient, api_url};

/// Results per page (the API's maximum is 500).
const PAGE_SIZE: &str = "500";

/// Cloud Asset Inventory API v1 adapter.
pub struct AssetRest {
    client: Arc<GcpClient>,
}

impl AssetRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn search_url(&self, project: &ProjectId) -> Result<Url, PortError> {
        api_url(
            &api_url(&self.client.endpoints().asset, "v1/")?,
            &format!("projects/{project}:searchAllResources"),
        )
    }
}

/// The search query for label `key` (any value when `value` is `None`).
pub fn label_query(key: &str, value: Option<&str>) -> Result<String, PortError> {
    let label_text = |kind: &str, text: &str| {
        let valid = !text.is_empty()
            && text.len() <= 63
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if valid {
            Ok(())
        } else {
            Err(PortError::InvalidArgument {
                message: format!("`{text}` is not a valid label {kind}"),
            })
        }
    };
    label_text("key", key)?;
    match value {
        Some(value) => {
            label_text("value", value)?;
            Ok(format!("labels.{key}:{value}"))
        }
        None => Ok(format!("labels.{key}:*")),
    }
}

#[async_trait]
impl AssetApi for AssetRest {
    async fn search_by_label(
        &self,
        project: &ProjectId,
        key: &str,
        value: Option<&str>,
    ) -> Result<Vec<AssetRef>, PortError> {
        let mut url = self.search_url(project)?;
        url.query_pairs_mut()
            .append_pair("query", &label_query(key, value)?)
            .append_pair("pageSize", PAGE_SIZE);
        let mut assets = Vec::new();
        self.client
            .get_all_pages(url, |page: SearchPage| {
                for wire in page.results {
                    let matches = match (wire.labels.get(key), value) {
                        (Some(found), Some(wanted)) => found == wanted,
                        (Some(_), None) => true,
                        (None, _) => false,
                    };
                    if matches {
                        assets.push(AssetRef {
                            name: wire.name,
                            asset_type: wire.asset_type,
                            location: wire.location.filter(|location| !location.is_empty()),
                            labels: wire.labels,
                        });
                    }
                }
                Ok(page.next_page_token)
            })
            .await?;
        Ok(assets)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SearchPage {
    #[serde(default)]
    results: Vec<WireResult>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireResult {
    name: String,
    #[serde(default)]
    asset_type: String,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    labels: Labels,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_accept_only_label_characters() {
        assert_eq!(
            label_query("zcd-project", Some("blog")),
            Ok("labels.zcd-project:blog".into())
        );
        assert_eq!(
            label_query("zcd-purpose", None),
            Ok("labels.zcd-purpose:*".into())
        );
        for (key, value) in [
            ("", None),
            ("zcd project", None),
            ("zcd-project", Some("a OR labels.x:*")),
            ("zcd-project", Some("")),
            ("Zcd", None),
        ] {
            assert!(label_query(key, value).is_err(), "{key:?} {value:?}");
        }
    }
}
