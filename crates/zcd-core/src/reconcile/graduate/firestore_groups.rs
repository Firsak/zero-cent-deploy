//! Which Firestore documents belong to the app, by collection group.
//!
//! Managed export, import and `bulkDeleteDocuments` select documents by **collection group**:
//! every collection with that ID at any depth. Verified live: exporting `comments` also took
//! another app's `other/o1/comments/x1`, and in the new database that document was an orphan
//! (its parent `other/o1` was not copied), which a walk from the root (`listCollectionIds`) does
//! not see. So:
//! * the walk from the root only finds the **group IDs** of the app ([`find_groups`]): from each
//!   collection of `graduate.firestore_collections` down through `listDocuments` with
//!   `showMissing` (a subcollection under a deleted document is found too) and
//!   `listCollectionIds`;
//! * the **documents** of a group come from a collection-group query ([`group_documents`]),
//!   which sees every path, orphans included. In a shared database a document is the app's when
//!   its path starts with one of the app's collections ([`is_app_document`]);
//! * before an export from a shared database, any document of another app in one of the groups
//!   refuses the move ([`check_no_foreign`]);
//! * after an import, the same queries on both sides compare count and names per group (no
//!   other app's document in the copy) and a seeded sample of documents by content
//!   ([`verify_copy`]);
//! * deleting the app's data from a shared database goes by the paths of its documents from the
//!   group queries, its orphans included ([`delete_app_data`]); `bulk_delete` only runs on a
//!   database that holds nothing but the app's data;
//! * a move back imports only into empty groups ([`check_empty`]).

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use crate::ports::{DocPath, FirestoreDataApi, PortError, ProjectId};

/// Documents compared by content after a copy.
pub const SAMPLE_SIZE: usize = 100;
/// Most deletes of one `batchWrite`.
pub const DELETE_BATCH: usize = 500;

/// One Firestore database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Database<'a> {
    pub project: &'a ProjectId,
    /// Database ID, e.g. `(default)`.
    pub name: &'a str,
}

/// Who else may have data in a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DatabaseScope {
    /// The shared `(default)` of a zero-cost project: other apps may use the same group IDs.
    /// Only documents under the app's collections are the app's; `bulk_delete` is never used.
    Shared,
    /// The database of an isolated project or of the paid project: everything in it is the
    /// app's.
    OwnedByApp,
}

/// Why a check refused or a copy does not match.
#[derive(Debug, thiserror::Error)]
pub enum GroupsError {
    #[error(
        "collection group `{group}` is used by another app too (`{path}`): an export by \
         collection group would take that app's data along. Rename the collection in the app, \
         or run the app in an isolated project"
    )]
    Foreign { group: String, path: String },
    #[error(
        "collection group `{group}` in project {project} is not empty (`{path}`): data is \
         imported only into empty collection groups"
    )]
    NotEmpty {
        group: String,
        project: String,
        path: String,
    },
    #[error(
        "the copy holds a document that is not the app's in collection group `{group}`: `{path}`"
    )]
    ForeignInCopy { group: String, path: String },
    #[error(
        "collection group `{group}` differs after the copy: {missing} documents missing, \
         {extra} extra (first: `{example}`)"
    )]
    Mismatch {
        group: String,
        missing: usize,
        extra: usize,
        example: String,
    },
    #[error("document `{path}` differs after the copy")]
    ContentMismatch { path: String },
    #[error(transparent)]
    Port(#[from] PortError),
}

/// Whether a document path lies under one of the app's top-level collections.
pub fn is_app_document(path: &DocPath, collections: &[String]) -> bool {
    let top = path.0.split('/').next().unwrap_or_default();
    collections.iter().any(|collection| collection == top)
}

/// The collection-group IDs of the app: its collections and the IDs of every subcollection
/// below them, sorted. Walks with `showMissing`, so subcollections under deleted documents
/// count; orphans the walk cannot reach do not add IDs (their group's queries still see them).
pub async fn find_groups(
    api: &dyn FirestoreDataApi,
    db: Database<'_>,
    collections: &[String],
) -> Result<Vec<String>, PortError> {
    let mut groups: BTreeSet<String> = collections.iter().cloned().collect();
    let mut pending: Vec<(Option<DocPath>, String)> = collections
        .iter()
        .map(|collection| (None, collection.clone()))
        .collect();
    while let Some((parent, collection)) = pending.pop() {
        let mut token: Option<String> = None;
        loop {
            let page = api
                .list_documents(
                    db.project,
                    db.name,
                    parent.as_ref(),
                    &collection,
                    true,
                    token.as_deref(),
                )
                .await?;
            for document in page.items {
                for id in api
                    .list_collection_ids(db.project, db.name, Some(&document))
                    .await?
                {
                    groups.insert(id.clone());
                    pending.push((Some(document.clone()), id));
                }
            }
            match page.next_page_token {
                Some(next) => token = Some(next),
                None => break,
            }
        }
    }
    Ok(groups.into_iter().collect())
}

/// Every document of each group, by collection-group query.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupDocuments {
    /// Group ID → its document paths, sorted.
    pub groups: BTreeMap<String, Vec<DocPath>>,
}

impl GroupDocuments {
    /// The first document (by group, then path) that is not the app's.
    pub fn first_foreign(&self, collections: &[String]) -> Option<(&str, &DocPath)> {
        self.groups.iter().find_map(|(group, paths)| {
            paths
                .iter()
                .find(|path| !is_app_document(path, collections))
                .map(|path| (group.as_str(), path))
        })
    }

    /// The app's documents of one group (every document when the database is the app's own).
    pub fn app_documents_of(
        &self,
        group: &str,
        collections: &[String],
        scope: DatabaseScope,
    ) -> BTreeSet<DocPath> {
        self.groups
            .get(group)
            .into_iter()
            .flatten()
            .filter(|path| scope == DatabaseScope::OwnedByApp || is_app_document(path, collections))
            .cloned()
            .collect()
    }

    /// The app's documents of every group, orphans included, sorted and without repeats.
    pub fn app_documents(&self, collections: &[String], scope: DatabaseScope) -> Vec<DocPath> {
        self.groups
            .keys()
            .flat_map(|group| self.app_documents_of(group, collections, scope))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

/// Runs the collection-group query of every group, all pages.
pub async fn group_documents(
    api: &dyn FirestoreDataApi,
    db: Database<'_>,
    groups: &[String],
) -> Result<GroupDocuments, PortError> {
    let mut found = GroupDocuments::default();
    for group in groups {
        let mut paths = BTreeSet::new();
        let mut token: Option<String> = None;
        loop {
            let page = api
                .collection_group_names(db.project, db.name, group, token.as_deref())
                .await?;
            paths.extend(page.items);
            match page.next_page_token {
                Some(next) => token = Some(next),
                None => break,
            }
        }
        found
            .groups
            .insert(group.clone(), paths.into_iter().collect());
    }
    Ok(found)
}

/// Before an export by group from a shared database: refuses when any group holds a document
/// of another app. Returns the documents for the plan's counts.
pub async fn check_no_foreign(
    api: &dyn FirestoreDataApi,
    db: Database<'_>,
    groups: &[String],
    collections: &[String],
) -> Result<GroupDocuments, GroupsError> {
    let documents = group_documents(api, db, groups).await?;
    if let Some((group, path)) = documents.first_foreign(collections) {
        return Err(GroupsError::Foreign {
            group: group.to_owned(),
            path: path.0.clone(),
        });
    }
    Ok(documents)
}

/// Before a move back into a shared database: every group must be empty there.
pub async fn check_empty(
    api: &dyn FirestoreDataApi,
    db: Database<'_>,
    groups: &[String],
) -> Result<(), GroupsError> {
    for group in groups {
        let page = api
            .collection_group_names(db.project, db.name, group, None)
            .await?;
        if let Some(path) = page.items.first() {
            return Err(GroupsError::NotEmpty {
                group: group.clone(),
                project: db.project.to_string(),
                path: path.0.clone(),
            });
        }
    }
    Ok(())
}

/// The source side of a copy: the database and who else uses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source<'a> {
    pub db: Database<'a>,
    pub scope: DatabaseScope,
}

/// A copy that matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCopy {
    /// Group ID → documents of the app in it, the same on both sides.
    pub documents: BTreeMap<String, usize>,
    /// Documents compared by content.
    pub sampled: usize,
}

/// After an import: per group, the app's documents in the source and every document in the
/// target must have the same names (so the copy holds no other app's document), and a sample
/// of [`SAMPLE_SIZE`] documents chosen with `seed` must have the same content on both sides.
pub async fn verify_copy(
    api: &dyn FirestoreDataApi,
    source: Source<'_>,
    target: Database<'_>,
    groups: &[String],
    collections: &[String],
    seed: &str,
) -> Result<VerifiedCopy, GroupsError> {
    let before = group_documents(api, source.db, groups).await?;
    let after = group_documents(api, target, groups).await?;
    let mut documents = BTreeMap::new();
    for group in groups {
        let expected = before.app_documents_of(group, collections, source.scope);
        let copied: BTreeSet<DocPath> = after
            .groups
            .get(group)
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        let missing: Vec<&DocPath> = expected.difference(&copied).collect();
        let extra: Vec<&DocPath> = copied.difference(&expected).collect();
        if source.scope == DatabaseScope::Shared
            && let Some(path) = extra
                .iter()
                .find(|path| !is_app_document(path, collections))
        {
            return Err(GroupsError::ForeignInCopy {
                group: group.clone(),
                path: path.0.clone(),
            });
        }
        if let Some(example) = missing.first().or(extra.first()) {
            return Err(GroupsError::Mismatch {
                group: group.clone(),
                missing: missing.len(),
                extra: extra.len(),
                example: example.0.clone(),
            });
        }
        documents.insert(group.clone(), expected.len());
    }
    let sample = sample(&before.app_documents(collections, source.scope), seed);
    let old = api
        .document_digests(source.db.project, source.db.name, &sample)
        .await?;
    let new = api
        .document_digests(target.project, target.name, &sample)
        .await?;
    for (path, digest) in &old {
        let copied = new.iter().find(|(other, _)| other == path).map(|(_, d)| d);
        if digest.is_none() || copied != Some(digest) {
            return Err(GroupsError::ContentMismatch {
                path: path.0.clone(),
            });
        }
    }
    Ok(VerifiedCopy {
        documents,
        sampled: sample.len(),
    })
}

/// Up to [`SAMPLE_SIZE`] distinct paths, chosen by a generator seeded from `seed` (the same
/// seed picks the same documents), in the order of `paths`.
pub fn sample(paths: &[DocPath], seed: &str) -> Vec<DocPath> {
    if paths.len() <= SAMPLE_SIZE {
        return paths.to_vec();
    }
    let hash = Sha256::digest(seed.as_bytes());
    let mut state = u64::from_le_bytes(hash[..8].try_into().expect("sha256 has 32 bytes"));
    let mut indices: Vec<usize> = (0..paths.len()).collect();
    // Partial Fisher-Yates: the first SAMPLE_SIZE slots end up a uniform choice.
    for slot in 0..SAMPLE_SIZE {
        let remaining = (paths.len() - slot) as u64;
        let pick = slot + (splitmix64(&mut state) % remaining) as usize;
        indices.swap(slot, pick);
    }
    let mut chosen = indices[..SAMPLE_SIZE].to_vec();
    chosen.sort_unstable();
    chosen
        .into_iter()
        .map(|index| paths[index].clone())
        .collect()
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// What [`delete_app_data`] removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deleted {
    /// These many documents, by path (a shared database).
    Documents(usize),
    /// These collection groups, whole (a database of the app's own).
    Groups(Vec<String>),
}

/// Deletes the app's data. In a shared database: the paths of the app's documents from the
/// group queries (orphans included), [`DELETE_BATCH`] per request; other apps' documents of
/// the same groups stay. In a database of the app's own: `bulk_delete` of the groups.
pub async fn delete_app_data(
    api: &dyn FirestoreDataApi,
    db: Database<'_>,
    groups: &[String],
    collections: &[String],
    scope: DatabaseScope,
) -> Result<Deleted, PortError> {
    match scope {
        DatabaseScope::OwnedByApp => {
            // An empty list means every collection to the API: send nothing instead.
            if !groups.is_empty() {
                api.bulk_delete(db.project, db.name, groups).await?;
            }
            Ok(Deleted::Groups(groups.to_vec()))
        }
        DatabaseScope::Shared => {
            let paths = group_documents(api, db, groups)
                .await?
                .app_documents(collections, scope);
            for batch in paths.chunks(DELETE_BATCH) {
                api.delete_documents(db.project, db.name, batch).await?;
            }
            Ok(Deleted::Documents(paths.len()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(n: usize) -> Vec<DocPath> {
        (0..n).map(|i| DocPath(format!("posts/p{i:04}"))).collect()
    }

    #[test]
    fn app_documents_start_with_an_app_collection() {
        let collections = vec!["posts".to_owned(), "users".to_owned()];
        assert!(is_app_document(
            &DocPath("posts/p1/comments/c1".into()),
            &collections
        ));
        assert!(is_app_document(&DocPath("users/u1".into()), &collections));
        assert!(!is_app_document(
            &DocPath("other/o1/comments/x1".into()),
            &collections
        ));
        assert!(!is_app_document(&DocPath("postsx/p1".into()), &collections));
    }

    #[test]
    fn a_sample_is_stable_per_seed_and_distinct() {
        let all = paths(1000);
        let first = sample(&all, "sha256:abc");
        assert_eq!(first.len(), SAMPLE_SIZE);
        assert_eq!(first, sample(&all, "sha256:abc"));
        assert_ne!(first, sample(&all, "sha256:abd"));
        let unique: BTreeSet<_> = first.iter().collect();
        assert_eq!(unique.len(), SAMPLE_SIZE);
        assert!(first.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn a_small_set_is_sampled_whole() {
        let all = paths(SAMPLE_SIZE);
        assert_eq!(sample(&all, "seed"), all);
        assert!(sample(&[], "seed").is_empty());
    }

    #[test]
    fn every_index_can_be_sampled() {
        // Exhaustive over seeds 0..400 on 150 paths: every path is picked by some seed.
        let all = paths(150);
        let mut hit = BTreeSet::new();
        for seed in 0..400 {
            hit.extend(sample(&all, &seed.to_string()));
        }
        assert_eq!(hit.len(), all.len());
    }
}
