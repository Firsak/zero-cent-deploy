//! Firestore documents (not the database resource, which is [`FirestoreApi`](super::FirestoreApi)):
//! finding an app's documents, comparing copies, export and import, and deleting by path.
//!
//! In a shared `(default)` database only the app's documents may be touched, so deletion goes
//! by document path. `bulk_delete` works on collection groups, which would also hit another
//! app's subcollections of the same name: callers use it only in a database of the app's own.

use async_trait::async_trait;

use super::{PortError, ProjectId};

/// Path of a document relative to the database's `documents` root, e.g. `users/a/orders/b`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DocPath(pub String);

/// One page of a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Token of the next page, `None` on the last one.
    pub next_page_token: Option<String>,
}

/// Firestore API v1, documents of one database.
#[async_trait]
pub trait FirestoreDataApi: Send + Sync {
    /// Documents of `collection` under `parent` (`None`: a top-level collection). With
    /// `show_missing`, documents that exist only as parents of subcollections are listed too.
    async fn list_documents(
        &self,
        project: &ProjectId,
        database: &str,
        parent: Option<&DocPath>,
        collection: &str,
        show_missing: bool,
        page_token: Option<&str>,
    ) -> Result<Page<DocPath>, PortError>;
    /// IDs of the subcollections of `document` (`None`: the top-level collections).
    async fn list_collection_ids(
        &self,
        project: &ProjectId,
        database: &str,
        document: Option<&DocPath>,
    ) -> Result<Vec<String>, PortError>;
    /// Paths of every document of the collection group `group` (`runQuery` with
    /// `allDescendants`, selecting only `__name__`).
    async fn collection_group_names(
        &self,
        project: &ProjectId,
        database: &str,
        group: &str,
        page_token: Option<&str>,
    ) -> Result<Page<DocPath>, PortError>;
    /// sha256 of the canonical fields of each document, `None` for a missing one, in the
    /// order of `paths`.
    async fn document_digests(
        &self,
        project: &ProjectId,
        database: &str,
        paths: &[DocPath],
    ) -> Result<Vec<(DocPath, Option<String>)>, PortError>;
    /// Exports the collection groups `collection_ids` (`None`: everything) to `gs_prefix` and
    /// waits for the operation.
    async fn export(
        &self,
        project: &ProjectId,
        database: &str,
        collection_ids: Option<&[String]>,
        gs_prefix: &str,
    ) -> Result<(), PortError>;
    /// Imports an export from `gs_prefix` and waits for the operation.
    async fn import(
        &self,
        project: &ProjectId,
        database: &str,
        collection_ids: Option<&[String]>,
        gs_prefix: &str,
    ) -> Result<(), PortError>;
    /// Deletes every document of the collection groups `collection_ids`
    /// (`bulkDeleteDocuments`). Only for a database that holds nothing but the app's data.
    async fn bulk_delete(
        &self,
        project: &ProjectId,
        database: &str,
        collection_ids: &[String],
    ) -> Result<(), PortError>;
    /// Deletes these documents (`batchWrite`, at most 500 per request).
    async fn delete_documents(
        &self,
        project: &ProjectId,
        database: &str,
        paths: &[DocPath],
    ) -> Result<(), PortError>;
}
