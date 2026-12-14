//! In-memory [`FirestoreDataApi`]: document trees of every project and database, with missing
//! parents, orphans and managed export/import by collection group.
//!
//! Rules the fake keeps, as Firestore does (verified live on two projects):
//! * a document may exist under a parent that does not ("missing" parent); `listDocuments` with
//!   `showMissing` lists such parents, and `listCollectionIds` sees the collections above them;
//! * export, import and `bulkDeleteDocuments` select documents by **collection group**: every
//!   collection with that ID at any depth, so exporting `comments` also takes another app's
//!   `other/o1/comments/x1`; subcollections of an exported document are not taken with it;
//! * an imported document whose parent the walk from the root cannot reach (the parent is
//!   neither imported with it nor in the target database) is an **orphan**: a walk from the root (`listCollectionIds`, `listDocuments` with `showMissing`)
//!   does not find it, while a collection-group query (`runQuery` with `allDescendants`) and a
//!   read of its exact path do;
//! * an empty list of collection IDs in export, import or bulk delete means every collection.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::plan::sha256_hex;
use zcd_core::ports::{DocPath, FirestoreDataApi, Page, PortError, ProjectId};

use crate::record::{Recorder, lock, recording_api};

/// Documents per page of every listing unless [`FakeFirestoreData::with_page_size`] says
/// otherwise.
const DEFAULT_PAGE_SIZE: usize = 300;
/// Most writes of one `batchWrite`.
const BATCH_WRITE_LIMIT: usize = 500;

/// A call to [`FakeFirestoreData`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirestoreDataCall {
    ListDocuments {
        project: ProjectId,
        database: String,
        parent: Option<DocPath>,
        collection: String,
        show_missing: bool,
        page_token: Option<String>,
    },
    ListCollectionIds {
        project: ProjectId,
        database: String,
        document: Option<DocPath>,
    },
    CollectionGroupNames {
        project: ProjectId,
        database: String,
        group: String,
        page_token: Option<String>,
    },
    DocumentDigests {
        project: ProjectId,
        database: String,
        paths: Vec<DocPath>,
    },
    Export {
        project: ProjectId,
        database: String,
        collection_ids: Option<Vec<String>>,
        gs_prefix: String,
    },
    Import {
        project: ProjectId,
        database: String,
        collection_ids: Option<Vec<String>>,
        gs_prefix: String,
    },
    BulkDelete {
        project: ProjectId,
        database: String,
        collection_ids: Vec<String>,
    },
    DeleteDocuments {
        project: ProjectId,
        database: String,
        paths: Vec<DocPath>,
    },
}

#[derive(Debug, Clone)]
struct Doc {
    /// Canonical fields; their sha256 is the document digest.
    fields: String,
    /// Reachable from the root walk (false only for orphans an import created).
    anchored: bool,
}

type Database = BTreeMap<String, Doc>;

struct State {
    databases: BTreeMap<(ProjectId, String), Database>,
    /// Finished exports by `gs://` prefix: path → fields.
    exports: BTreeMap<String, BTreeMap<String, String>>,
    page_size: usize,
}

impl Default for State {
    fn default() -> Self {
        Self {
            databases: BTreeMap::new(),
            exports: BTreeMap::new(),
            page_size: DEFAULT_PAGE_SIZE,
        }
    }
}

/// In-memory Firestore documents.
#[derive(Default)]
pub struct FakeFirestoreData {
    state: Mutex<State>,
    recorder: Recorder<FirestoreDataCall>,
}

recording_api!(FakeFirestoreData, FirestoreDataCall);

/// The segments of a document path, if it is one (an even, non-zero number of non-empty
/// segments).
fn segments(path: &str) -> Option<Vec<&str>> {
    let parts: Vec<&str> = path.split('/').collect();
    let valid =
        !parts.is_empty() && parts.len().is_multiple_of(2) && parts.iter().all(|p| !p.is_empty());
    valid.then_some(parts)
}

/// The collection ID a document sits in.
fn collection_id(path: &str) -> &str {
    let mut parts = path.rsplit('/');
    parts.next();
    parts.next().unwrap_or_default()
}

/// The parent document of a document, `None` at the top level.
fn parent(path: &str) -> Option<&str> {
    let parts = path.rsplitn(3, '/').collect::<Vec<_>>();
    (parts.len() == 3).then(|| parts[2])
}

fn depth(path: &str) -> usize {
    path.split('/').count()
}

/// Whether a list of collection IDs selects a document (an empty list selects every one).
fn selects(ids: Option<&[String]>, path: &str) -> bool {
    match ids {
        None | Some([]) => true,
        Some(ids) => ids.iter().any(|id| id == collection_id(path)),
    }
}

fn paginate(
    items: Vec<String>,
    page_size: usize,
    token: Option<&str>,
) -> Result<Page<DocPath>, PortError> {
    let start = match token {
        None => 0,
        Some(token) => token
            .parse::<usize>()
            .map_err(|_| PortError::InvalidArgument {
                message: format!("invalid page token {token}"),
            })?,
    };
    let end = (start + page_size).min(items.len());
    Ok(Page {
        items: items
            .get(start..end)
            .unwrap_or_default()
            .iter()
            .cloned()
            .map(DocPath)
            .collect(),
        next_page_token: (end < items.len()).then(|| end.to_string()),
    })
}

fn database_not_found(project: &ProjectId, database: &str) -> PortError {
    PortError::NotFound {
        resource: format!("projects/{project}/databases/{database}"),
    }
}

impl FakeFirestoreData {
    /// No databases.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pages of every listing hold at most `size` documents (builder style).
    pub fn with_page_size(self, size: usize) -> Self {
        lock(&self.state).page_size = size.max(1);
        self
    }

    /// Creates an empty database (builder style).
    pub fn with_database(self, project: &ProjectId, database: &str) -> Self {
        lock(&self.state)
            .databases
            .entry((project.clone(), database.to_owned()))
            .or_default();
        self
    }

    /// Writes a document as an app does (creating the database if needed). Its missing
    /// ancestors stay missing but are found by the walk from the root. Panics on a path that is
    /// not a document path: that is a broken test.
    pub fn put_document(&self, project: &ProjectId, database: &str, path: &str, fields: &str) {
        assert!(segments(path).is_some(), "{path} is not a document path");
        lock(&self.state)
            .databases
            .entry((project.clone(), database.to_owned()))
            .or_default()
            .insert(
                path.to_owned(),
                Doc {
                    fields: fields.to_owned(),
                    anchored: true,
                },
            );
    }

    /// Paths of every document of a database, sorted (no call recorded).
    pub fn documents(&self, project: &ProjectId, database: &str) -> Vec<String> {
        lock(&self.state)
            .databases
            .get(&(project.clone(), database.to_owned()))
            .map(|docs| docs.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Whether a document is an orphan the walk from the root cannot find (no call recorded).
    pub fn is_orphan(&self, project: &ProjectId, database: &str, path: &str) -> bool {
        lock(&self.state)
            .databases
            .get(&(project.clone(), database.to_owned()))
            .and_then(|docs| docs.get(path))
            .is_some_and(|doc| !doc.anchored)
    }

    /// Paths an export under `gs_prefix` holds, sorted (no call recorded).
    pub fn exported_paths(&self, gs_prefix: &str) -> Vec<String> {
        lock(&self.state)
            .exports
            .get(gs_prefix)
            .map(|docs| docs.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn database<'a>(
        state: &'a State,
        project: &ProjectId,
        database: &str,
    ) -> Result<&'a Database, PortError> {
        state
            .databases
            .get(&(project.clone(), database.to_owned()))
            .ok_or_else(|| database_not_found(project, database))
    }

    fn database_mut<'a>(
        state: &'a mut State,
        project: &ProjectId,
        database: &str,
    ) -> Result<&'a mut Database, PortError> {
        state
            .databases
            .get_mut(&(project.clone(), database.to_owned()))
            .ok_or_else(|| database_not_found(project, database))
    }
}

#[async_trait]
impl FirestoreDataApi for FakeFirestoreData {
    async fn list_documents(
        &self,
        project: &ProjectId,
        database: &str,
        parent_doc: Option<&DocPath>,
        collection: &str,
        show_missing: bool,
        page_token: Option<&str>,
    ) -> Result<Page<DocPath>, PortError> {
        self.recorder.enter(FirestoreDataCall::ListDocuments {
            project: project.clone(),
            database: database.to_owned(),
            parent: parent_doc.cloned(),
            collection: collection.to_owned(),
            show_missing,
            page_token: page_token.map(str::to_owned),
        })?;
        let state = lock(&self.state);
        let docs = Self::database(&state, project, database)?;
        let prefix = match parent_doc {
            Some(parent_doc) => format!("{}/{collection}/", parent_doc.0),
            None => format!("{collection}/"),
        };
        let mut found = BTreeSet::new();
        for (path, doc) in docs.range(prefix.clone()..) {
            let Some(rest) = path.strip_prefix(&prefix) else {
                break;
            };
            match rest.split_once('/') {
                None => {
                    found.insert(path.clone());
                }
                Some((id, _)) if show_missing && doc.anchored => {
                    found.insert(format!("{prefix}{id}"));
                }
                Some(_) => {}
            }
        }
        paginate(found.into_iter().collect(), state.page_size, page_token)
    }

    async fn list_collection_ids(
        &self,
        project: &ProjectId,
        database: &str,
        document: Option<&DocPath>,
    ) -> Result<Vec<String>, PortError> {
        self.recorder.enter(FirestoreDataCall::ListCollectionIds {
            project: project.clone(),
            database: database.to_owned(),
            document: document.cloned(),
        })?;
        let state = lock(&self.state);
        let docs = Self::database(&state, project, database)?;
        let prefix = document.map_or_else(String::new, |doc| format!("{}/", doc.0));
        let mut ids = BTreeSet::new();
        for (path, doc) in docs.range(prefix.clone()..) {
            let Some(rest) = path.strip_prefix(&prefix) else {
                break;
            };
            let Some((collection, below)) = rest.split_once('/') else {
                continue;
            };
            // A document right in the collection counts; one deeper only if the walk can
            // reach it (an orphan's ancestors are invisible).
            if !below.contains('/') || doc.anchored {
                ids.insert(collection.to_owned());
            }
        }
        Ok(ids.into_iter().collect())
    }

    async fn collection_group_names(
        &self,
        project: &ProjectId,
        database: &str,
        group: &str,
        page_token: Option<&str>,
    ) -> Result<Page<DocPath>, PortError> {
        self.recorder
            .enter(FirestoreDataCall::CollectionGroupNames {
                project: project.clone(),
                database: database.to_owned(),
                group: group.to_owned(),
                page_token: page_token.map(str::to_owned),
            })?;
        let state = lock(&self.state);
        let docs = Self::database(&state, project, database)?;
        let names = docs
            .keys()
            .filter(|path| collection_id(path) == group)
            .cloned()
            .collect();
        paginate(names, state.page_size, page_token)
    }

    async fn document_digests(
        &self,
        project: &ProjectId,
        database: &str,
        paths: &[DocPath],
    ) -> Result<Vec<(DocPath, Option<String>)>, PortError> {
        self.recorder.enter(FirestoreDataCall::DocumentDigests {
            project: project.clone(),
            database: database.to_owned(),
            paths: paths.to_vec(),
        })?;
        let state = lock(&self.state);
        let docs = Self::database(&state, project, database)?;
        Ok(paths
            .iter()
            .map(|path| {
                let digest = docs
                    .get(&path.0)
                    .map(|doc| sha256_hex(doc.fields.as_bytes()));
                (path.clone(), digest)
            })
            .collect())
    }

    async fn export(
        &self,
        project: &ProjectId,
        database: &str,
        collection_ids: Option<&[String]>,
        gs_prefix: &str,
    ) -> Result<(), PortError> {
        self.recorder.enter(FirestoreDataCall::Export {
            project: project.clone(),
            database: database.to_owned(),
            collection_ids: collection_ids.map(<[String]>::to_vec),
            gs_prefix: gs_prefix.to_owned(),
        })?;
        let mut state = lock(&self.state);
        let docs = Self::database(&state, project, database)?;
        let exported = docs
            .iter()
            .filter(|(path, _)| selects(collection_ids, path))
            .map(|(path, doc)| (path.clone(), doc.fields.clone()))
            .collect();
        state.exports.insert(gs_prefix.to_owned(), exported);
        Ok(())
    }

    async fn import(
        &self,
        project: &ProjectId,
        database: &str,
        collection_ids: Option<&[String]>,
        gs_prefix: &str,
    ) -> Result<(), PortError> {
        self.recorder.enter(FirestoreDataCall::Import {
            project: project.clone(),
            database: database.to_owned(),
            collection_ids: collection_ids.map(<[String]>::to_vec),
            gs_prefix: gs_prefix.to_owned(),
        })?;
        let mut state = lock(&self.state);
        let mut incoming: Vec<(String, String)> = state
            .exports
            .get(gs_prefix)
            .ok_or_else(|| PortError::NotFound {
                resource: gs_prefix.to_owned(),
            })?
            .iter()
            .filter(|(path, _)| selects(collection_ids, path))
            .map(|(path, fields)| (path.clone(), fields.clone()))
            .collect();
        incoming.sort_by_key(|(path, _)| depth(path));
        let docs = Self::database_mut(&mut state, project, database)?;
        // Parents first: a document is reachable if it is at the top level or the walk reaches
        // its parent: the parent is a reachable document, or a missing parent above another
        // reachable document.
        for (path, fields) in incoming {
            let reachable = match parent(&path) {
                None => true,
                Some(parent_path) => {
                    let below = format!("{parent_path}/");
                    docs.get(parent_path).is_some_and(|doc| doc.anchored)
                        || docs
                            .range(below.clone()..)
                            .take_while(|(other, _)| other.starts_with(&below))
                            .any(|(_, doc)| doc.anchored)
                }
            };
            let anchored = reachable || docs.get(&path).is_some_and(|doc| doc.anchored);
            docs.insert(path, Doc { fields, anchored });
        }
        Ok(())
    }

    async fn bulk_delete(
        &self,
        project: &ProjectId,
        database: &str,
        collection_ids: &[String],
    ) -> Result<(), PortError> {
        self.recorder.enter(FirestoreDataCall::BulkDelete {
            project: project.clone(),
            database: database.to_owned(),
            collection_ids: collection_ids.to_vec(),
        })?;
        let mut state = lock(&self.state);
        let docs = Self::database_mut(&mut state, project, database)?;
        docs.retain(|path, _| !selects(Some(collection_ids), path));
        Ok(())
    }

    async fn delete_documents(
        &self,
        project: &ProjectId,
        database: &str,
        paths: &[DocPath],
    ) -> Result<(), PortError> {
        self.recorder.enter(FirestoreDataCall::DeleteDocuments {
            project: project.clone(),
            database: database.to_owned(),
            paths: paths.to_vec(),
        })?;
        if paths.len() > BATCH_WRITE_LIMIT {
            return Err(PortError::InvalidArgument {
                message: format!(
                    "a batch write takes at most {BATCH_WRITE_LIMIT} writes, got {}",
                    paths.len()
                ),
            });
        }
        if let Some(bad) = paths.iter().find(|path| segments(&path.0).is_none()) {
            return Err(PortError::InvalidArgument {
                message: format!("{} is not a document path", bad.0),
            });
        }
        let mut state = lock(&self.state);
        let docs = Self::database_mut(&mut state, project, database)?;
        for path in paths {
            docs.remove(&path.0);
        }
        Ok(())
    }
}
