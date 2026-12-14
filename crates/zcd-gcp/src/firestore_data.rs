//! [`FirestoreDataApi`] over the Firestore API v1 documents (`firestore.googleapis.com`).
//!
//! Every path below is `v1/projects/{p}/databases/{d}/documents...`; document IDs are
//! percent-encoded one segment at a time in URLs and sent raw inside request bodies:
//! * `GET documents/{parent...}/{collection}?showMissing=&pageSize=300&pageToken=`
//!   (`listDocuments`): a document that exists only as the parent of a subcollection comes
//!   with `showMissing` (a name without fields);
//! * `POST documents[/{document}]:listCollectionIds` with `pageSize` and `pageToken`, every
//!   page. A subcollection whose parent chain is gone (an orphan) is not found this way,
//!   verified live: that is what the collection group query is for;
//! * `POST documents:runQuery` with `from: [{collectionId, allDescendants: true}]` and
//!   `select: {fields: [{fieldPath: "__name__"}]}`: every document of a collection group at
//!   any depth, orphans included, without a composite index (verified live). A page is
//!   [`QUERY_PAGE`] names; the next page starts after the last name (`startAt` with
//!   `before: false` on the implicit `__name__` order), and its token is that path;
//! * `POST documents:batchGet` for the digests, at most [`BATCH_GET`] names per request. A
//!   digest is the sha256 of the document's `fields` as canonical JSON (keys sorted at every
//!   depth, no whitespace), with reference values cut to the path after `/documents/`: the
//!   same data in another project hashes the same. `createTime` and `updateTime` are left
//!   out, since an import sets new ones;
//! * `POST {database}:exportDocuments` / `:importDocuments` / `:bulkDeleteDocuments`: long-running
//!   operations, waited for. An empty list of collection IDs means "everything" to Google, so
//!   `bulk_delete` refuses it and export or import take `None` for everything instead;
//! * `POST documents:batchWrite` with `delete` writes, at most [`BATCH_WRITE`] per request; a
//!   non-zero status of any write is an error. Deleting a document that does not exist
//!   succeeds, so a repeat is harmless.
//!
//! Shapes follow the REST reference; reads by POST are retried like GETs, writes like POSTs.

use std::fmt::Write as _;
use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use zcd_core::plan::sha256_hex;
use zcd_core::ports::{DocPath, FirestoreDataApi, Page, PortError, ProjectId};

use crate::errors::{self, ApiStatus};
use crate::firestore::database_id;
use crate::http::{GcpClient, api_url, encoded_segment};
use crate::lro::{self, Operation};
use crate::wire::unsupported;

/// Names per `runQuery` page.
pub const QUERY_PAGE: usize = 1000;
/// Documents per `listDocuments` page.
pub const LIST_PAGE: usize = 300;
/// Names per `batchGet` request.
pub const BATCH_GET: usize = 100;
/// Writes per `batchWrite` request (Google's limit).
pub const BATCH_WRITE: usize = 500;
/// Pages of `listCollectionIds` followed at most.
const MAX_ID_PAGES: usize = 1000;

/// Firestore API v1 documents adapter.
pub struct FirestoreDataRest {
    client: Arc<GcpClient>,
}

impl FirestoreDataRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn root(&self) -> Result<Url, PortError> {
        api_url(&self.client.endpoints().firestore, "v1/")
    }

    /// `v1/projects/{p}/databases/{d}{tail}`.
    fn url(&self, project: &ProjectId, database: &str, tail: &str) -> Result<Url, PortError> {
        api_url(
            &self.root()?,
            &format!(
                "projects/{project}/databases/{}{tail}",
                database_id(database)?
            ),
        )
    }

    /// Waits for an export, import or bulk delete operation.
    async fn operation(&self, operation: Operation) -> Result<(), PortError> {
        lro::wait(&self.client, &self.root()?, operation)
            .await
            .map(|_| ())
    }
}

/// `projects/{p}/databases/{d}/documents`, the prefix of every document name.
fn documents_root(project: &ProjectId, database: &str) -> Result<String, PortError> {
    Ok(format!(
        "projects/{project}/databases/{}/documents",
        database_id(database)?
    ))
}

/// The segments of a document path: an even, non-zero number of non-empty segments.
fn document_segments(path: &DocPath) -> Result<Vec<&str>, PortError> {
    let segments: Vec<&str> = path.0.split('/').collect();
    let valid = !segments.is_empty()
        && segments.len().is_multiple_of(2)
        && segments.iter().all(|segment| !segment.is_empty());
    if valid {
        Ok(segments)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{}` is not a Firestore document path", path.0),
        })
    }
}

/// A collection ID: one segment, not reserved (`__x__`).
fn collection_id(id: &str) -> Result<&str, PortError> {
    let reserved = id.len() >= 4 && id.starts_with("__") && id.ends_with("__");
    if id.is_empty() || id.contains('/') || reserved || id == "." || id == ".." {
        Err(PortError::InvalidArgument {
            message: format!("`{id}` is not a Firestore collection ID"),
        })
    } else {
        Ok(id)
    }
}

/// `/{seg}/{seg}...` with every segment percent-encoded.
fn encoded_path(segments: &[&str]) -> Result<String, PortError> {
    let mut out = String::new();
    for segment in segments {
        out.push('/');
        out.push_str(&encoded_segment("document path segment", segment, &[])?);
    }
    Ok(out)
}

/// The full name of a document path.
fn full_name(root: &str, path: &DocPath) -> Result<String, PortError> {
    document_segments(path)?;
    Ok(format!("{root}/{}", path.0))
}

/// A document path from a full name of this database.
fn doc_path(root: &str, name: &str) -> Result<DocPath, PortError> {
    let relative = name
        .strip_prefix(root)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or_else(|| {
            unsupported(format!(
                "Firestore answered a document `{name}` outside {root}"
            ))
        })?;
    let path = DocPath(relative.to_owned());
    document_segments(&path).map_err(|_| {
        unsupported(format!(
            "Firestore answered `{name}`, which is not a document"
        ))
    })?;
    Ok(path)
}

/// Collection IDs for an export, import or bulk delete: none may be empty, and an empty list
/// is refused (Google reads it as every collection).
fn checked_ids(ids: &[String]) -> Result<Vec<&str>, PortError> {
    if ids.is_empty() {
        return Err(PortError::InvalidArgument {
            message: "an empty list of collection IDs means every collection to Firestore; \
                      pass the IDs"
                .into(),
        });
    }
    ids.iter().map(|id| collection_id(id)).collect()
}

fn checked_prefix(prefix: &str) -> Result<&str, PortError> {
    let bucket = prefix
        .strip_prefix("gs://")
        .and_then(|rest| rest.split('/').next());
    if bucket.is_some_and(|bucket| !bucket.is_empty()) {
        Ok(prefix)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{prefix}` is not a gs:// prefix"),
        })
    }
}

/// sha256 (hex) of the canonical JSON of `fields`.
pub fn fields_digest(fields: &Value) -> String {
    let mut out = String::new();
    canonical(fields, false, &mut out);
    sha256_hex(out.as_bytes())
}

/// Canonical JSON: object keys sorted by their bytes at every depth, no whitespace; a string
/// under `referenceValue` keeps only the path after `/documents/`.
fn canonical(value: &Value, reference: bool, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                canonical(&map[key], key == "referenceValue", out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(item, false, out);
            }
            out.push(']');
        }
        Value::String(text) if reference => {
            let relative = match text.split_once("/documents/") {
                Some((database, path)) if database.starts_with("projects/") => path,
                _ => text.as_str(),
            };
            let _ = write!(out, "{}", Value::String(relative.to_owned()));
        }
        other => {
            let _ = write!(out, "{other}");
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireDocuments {
    #[serde(default)]
    documents: Vec<WireDocument>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct WireDocument {
    name: String,
    #[serde(default)]
    fields: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCollectionIds {
    #[serde(default)]
    collection_ids: Vec<String>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct WireQueryResult {
    #[serde(default)]
    document: Option<WireDocument>,
}

#[derive(Deserialize)]
struct WireBatchGet {
    #[serde(default)]
    found: Option<WireDocument>,
    #[serde(default)]
    missing: Option<String>,
}

#[derive(Deserialize)]
struct WireBatchWrite {
    #[serde(default)]
    status: Vec<ApiStatus>,
}

#[async_trait]
impl FirestoreDataApi for FirestoreDataRest {
    async fn list_documents(
        &self,
        project: &ProjectId,
        database: &str,
        parent: Option<&DocPath>,
        collection: &str,
        show_missing: bool,
        page_token: Option<&str>,
    ) -> Result<Page<DocPath>, PortError> {
        let root = documents_root(project, database)?;
        let mut segments = match parent {
            Some(parent) => document_segments(parent)?,
            None => Vec::new(),
        };
        segments.push(collection_id(collection)?);
        let mut url = self.url(
            project,
            database,
            &format!("/documents{}", encoded_path(&segments)?),
        )?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("pageSize", &LIST_PAGE.to_string());
            if show_missing {
                query.append_pair("showMissing", "true");
            }
            if let Some(token) = page_token.filter(|token| !token.is_empty()) {
                query.append_pair("pageToken", token);
            }
        }
        let page: WireDocuments = self.client.get(url).await?;
        let items = page
            .documents
            .iter()
            .map(|document| doc_path(&root, &document.name))
            .collect::<Result<_, _>>()?;
        Ok(Page {
            items,
            next_page_token: page.next_page_token.filter(|token| !token.is_empty()),
        })
    }

    async fn list_collection_ids(
        &self,
        project: &ProjectId,
        database: &str,
        document: Option<&DocPath>,
    ) -> Result<Vec<String>, PortError> {
        let tail = match document {
            Some(document) => format!(
                "/documents{}:listCollectionIds",
                encoded_path(&document_segments(document)?)?
            ),
            None => "/documents:listCollectionIds".to_owned(),
        };
        let url = self.url(project, database, &tail)?;
        let mut ids = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..MAX_ID_PAGES {
            let mut body = json!({"pageSize": LIST_PAGE});
            if let Some(token) = &token {
                body["pageToken"] = json!(token);
            }
            let page: WireCollectionIds = self.client.post_read(url.clone(), &body).await?;
            ids.extend(page.collection_ids);
            match page.next_page_token.filter(|next| !next.is_empty()) {
                Some(next) if token.as_ref() != Some(&next) => token = Some(next),
                _ => return Ok(ids),
            }
        }
        Err(unsupported(format!(
            "Firestore listed more than {MAX_ID_PAGES} pages of collection IDs"
        )))
    }

    async fn collection_group_names(
        &self,
        project: &ProjectId,
        database: &str,
        group: &str,
        page_token: Option<&str>,
    ) -> Result<Page<DocPath>, PortError> {
        let root = documents_root(project, database)?;
        let mut query = json!({
            "from": [{"collectionId": collection_id(group)?, "allDescendants": true}],
            "select": {"fields": [{"fieldPath": "__name__"}]},
            "limit": QUERY_PAGE,
        });
        if let Some(token) = page_token.filter(|token| !token.is_empty()) {
            let after = full_name(&root, &DocPath(token.to_owned()))?;
            query["startAt"] = json!({"values": [{"referenceValue": after}], "before": false});
        }
        let url = self.url(project, database, "/documents:runQuery")?;
        let results: Vec<WireQueryResult> = self
            .client
            .post_read(url, &json!({"structuredQuery": query}))
            .await?;
        let items: Vec<DocPath> = results
            .iter()
            .filter_map(|result| result.document.as_ref())
            .map(|document| doc_path(&root, &document.name))
            .collect::<Result<_, _>>()?;
        let next_page_token = (items.len() >= QUERY_PAGE)
            .then(|| items.last().map(|last| last.0.clone()))
            .flatten();
        Ok(Page {
            items,
            next_page_token,
        })
    }

    async fn document_digests(
        &self,
        project: &ProjectId,
        database: &str,
        paths: &[DocPath],
    ) -> Result<Vec<(DocPath, Option<String>)>, PortError> {
        let root = documents_root(project, database)?;
        let url = self.url(project, database, "/documents:batchGet")?;
        let mut digests = Vec::with_capacity(paths.len());
        for chunk in paths.chunks(BATCH_GET) {
            let names = chunk
                .iter()
                .map(|path| full_name(&root, path))
                .collect::<Result<Vec<_>, _>>()?;
            let results: Vec<WireBatchGet> = self
                .client
                .post_read(url.clone(), &json!({"documents": names}))
                .await?;
            let mut answered = std::collections::BTreeMap::new();
            for result in results {
                match (result.found, result.missing) {
                    (Some(document), _) => {
                        let digest = fields_digest(document.fields.as_ref().unwrap_or(&json!({})));
                        answered.insert(document.name, Some(digest));
                    }
                    (None, Some(name)) => {
                        answered.insert(name, None);
                    }
                    (None, None) => {}
                }
            }
            for (path, name) in chunk.iter().zip(&names) {
                let digest = answered.remove(name).ok_or_else(|| {
                    unsupported(format!(
                        "Firestore's batchGet did not answer for {}",
                        path.0
                    ))
                })?;
                digests.push((path.clone(), digest));
            }
        }
        Ok(digests)
    }

    async fn export(
        &self,
        project: &ProjectId,
        database: &str,
        collection_ids: Option<&[String]>,
        gs_prefix: &str,
    ) -> Result<(), PortError> {
        let mut body = json!({"outputUriPrefix": checked_prefix(gs_prefix)?});
        if let Some(ids) = collection_ids {
            body["collectionIds"] = json!(checked_ids(ids)?);
        }
        let url = self.url(project, database, ":exportDocuments")?;
        let operation: Operation = self.client.post(url, &body).await?;
        self.operation(operation).await
    }

    async fn import(
        &self,
        project: &ProjectId,
        database: &str,
        collection_ids: Option<&[String]>,
        gs_prefix: &str,
    ) -> Result<(), PortError> {
        let mut body = json!({"inputUriPrefix": checked_prefix(gs_prefix)?});
        if let Some(ids) = collection_ids {
            body["collectionIds"] = json!(checked_ids(ids)?);
        }
        let url = self.url(project, database, ":importDocuments")?;
        let operation: Operation = self.client.post(url, &body).await?;
        self.operation(operation).await
    }

    async fn bulk_delete(
        &self,
        project: &ProjectId,
        database: &str,
        collection_ids: &[String],
    ) -> Result<(), PortError> {
        let body = json!({"collectionIds": checked_ids(collection_ids)?});
        let url = self.url(project, database, ":bulkDeleteDocuments")?;
        let operation: Operation = self.client.post(url, &body).await?;
        self.operation(operation).await
    }

    async fn delete_documents(
        &self,
        project: &ProjectId,
        database: &str,
        paths: &[DocPath],
    ) -> Result<(), PortError> {
        let root = documents_root(project, database)?;
        let url = self.url(project, database, "/documents:batchWrite")?;
        for chunk in paths.chunks(BATCH_WRITE) {
            let writes = chunk
                .iter()
                .map(|path| Ok(json!({"delete": full_name(&root, path)?})))
                .collect::<Result<Vec<_>, PortError>>()?;
            let answer: WireBatchWrite = self
                .client
                .post(url.clone(), &json!({"writes": writes}))
                .await?;
            // One status per write; fewer would leave a failed delete unseen.
            if answer.status.len() != chunk.len() {
                return Err(unsupported(format!(
                    "Firestore's batchWrite answered {} statuses for {} deletes",
                    answer.status.len(),
                    chunk.len()
                )));
            }
            if let Some((path, status)) = chunk
                .iter()
                .zip(&answer.status)
                .find(|(_, status)| status.code != 0)
            {
                return Err(errors::from_rpc_status(status, &path.0));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_paths_have_an_even_number_of_segments() {
        assert!(document_segments(&DocPath("users/a".into())).is_ok());
        assert!(document_segments(&DocPath("users/a/orders/b".into())).is_ok());
        for path in ["", "users", "users/a/orders", "users//b/c", "/users/a"] {
            assert!(document_segments(&DocPath(path.into())).is_err(), "{path}");
        }
    }

    #[test]
    fn collection_ids_are_one_unreserved_segment() {
        assert_eq!(collection_id("posts"), Ok("posts"));
        for id in ["", "a/b", "__name__", "__x__", ".", ".."] {
            assert!(collection_id(id).is_err(), "{id}");
        }
        assert!(checked_ids(&[]).is_err());
        assert!(checked_ids(&["posts".into(), String::new()]).is_err());
    }

    #[test]
    fn names_outside_the_database_are_refused() {
        let root = "projects/p-1/databases/(default)/documents";
        assert_eq!(
            doc_path(root, "projects/p-1/databases/(default)/documents/users/a"),
            Ok(DocPath("users/a".into()))
        );
        for name in [
            "projects/p-2/databases/(default)/documents/users/a",
            "projects/p-1/databases/(default)/documentsx/users/a",
            "projects/p-1/databases/(default)/documents/users",
        ] {
            assert!(doc_path(root, name).is_err(), "{name}");
        }
    }

    #[test]
    fn segments_are_percent_encoded() {
        assert_eq!(
            encoded_path(&["users", "a b?#%"]).expect("encoded"),
            "/users/a%20b%3F%23%25"
        );
        assert!(encoded_path(&["users", ".."]).is_err());
    }

    #[test]
    fn the_digest_ignores_key_order_and_the_project_of_references() {
        let a = json!({
            "title": {"stringValue": "hi"},
            "n": {"integerValue": "1"},
            "author": {"referenceValue": "projects/old/databases/(default)/documents/users/u1"},
            "tags": {"arrayValue": {"values": [{"stringValue": "x"}, {"doubleValue": 1.5}]}},
        });
        let b = json!({
            "tags": {"arrayValue": {"values": [{"stringValue": "x"}, {"doubleValue": 1.5}]}},
            "author": {"referenceValue": "projects/new/databases/(default)/documents/users/u1"},
            "n": {"integerValue": "1"},
            "title": {"stringValue": "hi"},
        });
        assert_eq!(fields_digest(&a), fields_digest(&b));
        let mut changed = b.clone();
        changed["n"] = json!({"integerValue": "2"});
        assert_ne!(fields_digest(&a), fields_digest(&changed));
        let mut moved = b;
        moved["author"] =
            json!({"referenceValue": "projects/new/databases/(default)/documents/users/u2"});
        assert_ne!(fields_digest(&a), fields_digest(&moved));
        let mut out = String::new();
        canonical(
            &json!({"b": [1, "x"], "a": {"d": null, "c": true}}),
            false,
            &mut out,
        );
        assert_eq!(out, r#"{"a":{"c":true,"d":null},"b":[1,"x"]}"#);
    }

    #[test]
    fn prefixes_must_name_a_bucket() {
        assert!(checked_prefix("gs://zcd-grad-1/firestore/2026").is_ok());
        for prefix in ["gs://", "gs:///x", "s3://b/x", "/tmp/x"] {
            assert!(checked_prefix(prefix).is_err(), "{prefix}");
        }
    }
}
