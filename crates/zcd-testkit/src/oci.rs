//! In-memory registry API ([`OciRegistryApi`]) and `docker buildx imagetools create`
//! ([`ImageCopyFallback`]) over the same repositories.
//!
//! Rules the fake keeps, as a registry does:
//! * a manifest's digest is the sha256 of its exact bytes; uploading under a digest that does
//!   not match is refused;
//! * a manifest is accepted only when everything it references is already in the target: the
//!   config and layer blobs of an image, the child manifests of an index (so a copy puts the
//!   children first);
//! * a cross-repository mount of a blob the source does not hold, or one the registry declines
//!   ([`FakeOci::refuse_mount`]), starts an upload instead ([`MountOutcome::NeedsCopy`]).
//!
//! `imagetools create` copies the source and its blobs and, for a single image manifest, tags
//! a new one-entry index that wraps it: the tag gets another digest, while the source digest is
//! present in the target too (both seen live).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use serde_json::{Value, json};
use zcd_core::plan::sha256_hex;
use zcd_core::ports::{
    ImageCopyFallback, MountOutcome, OciRegistryApi, OciRepo, PortError, RawManifest, Reference,
};

use crate::record::{Recorder, lock, recording_api};

/// Media type of an OCI image manifest.
pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
/// Media type of an OCI image index.
pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const OCI_LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

/// A call to [`FakeOci`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OciCall {
    HeadManifest {
        repo: OciRepo,
        reference: Reference,
    },
    GetManifest {
        repo: OciRepo,
        reference: Reference,
    },
    PutManifest {
        repo: OciRepo,
        reference: Reference,
        digest: String,
    },
    HeadBlob {
        repo: OciRepo,
        digest: String,
    },
    MountBlob {
        from: OciRepo,
        to: OciRepo,
        digest: String,
    },
    CopyBlob {
        from: OciRepo,
        to: OciRepo,
        digest: String,
    },
    ImagetoolsCreate {
        source_at_digest: String,
        target_tag: String,
    },
}

#[derive(Default, Clone)]
struct Repo {
    blobs: BTreeSet<String>,
    manifests: BTreeMap<String, RawManifest>,
    tags: BTreeMap<String, String>,
}

#[derive(Default)]
struct State {
    repos: BTreeMap<OciRepo, Repo>,
    mount_refused: bool,
    api_refused: bool,
}

/// In-memory registries of every host.
#[derive(Default)]
pub struct FakeOci {
    state: Mutex<State>,
    recorder: Recorder<OciCall>,
}

recording_api!(FakeOci, OciCall);

/// `sha256:<hex>` of `bytes`.
pub fn oci_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

fn manifest_unknown(repo: &OciRepo, reference: &Reference) -> PortError {
    let at = match reference {
        Reference::Tag(tag) => format!(":{tag}"),
        Reference::Digest(digest) => format!("@{digest}"),
    };
    PortError::NotFound {
        resource: format!("{}/{}{at}", repo.host, repo.path),
    }
}

/// Digests a manifest references: child manifests of an index, or config and layer blobs.
struct References {
    children: Vec<String>,
    blobs: Vec<String>,
}

fn references(manifest: &RawManifest) -> Result<References, PortError> {
    let value: Value =
        serde_json::from_slice(&manifest.bytes).map_err(|err| PortError::InvalidArgument {
            message: format!("manifest is not JSON: {err}"),
        })?;
    let digests = |items: Option<&Value>| -> Vec<String> {
        items
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.get("digest").and_then(Value::as_str))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    if value.get("manifests").is_some() {
        return Ok(References {
            children: digests(value.get("manifests")),
            blobs: Vec::new(),
        });
    }
    let mut blobs = digests(value.get("layers"));
    if let Some(config) = value
        .get("config")
        .and_then(|config| config.get("digest"))
        .and_then(Value::as_str)
    {
        blobs.insert(0, config.to_owned());
    }
    Ok(References {
        children: Vec::new(),
        blobs,
    })
}

/// Splits `<host>/<path>` at the first `/`.
fn split_repo(image: &str) -> Option<OciRepo> {
    let (host, path) = image.split_once('/')?;
    (!host.is_empty() && !path.is_empty()).then(|| OciRepo {
        host: host.to_owned(),
        path: path.to_owned(),
    })
}

impl FakeOci {
    /// No repositories.
    pub fn new() -> Self {
        Self::default()
    }

    /// From now on, every cross-repository mount answers [`MountOutcome::NeedsCopy`].
    pub fn refuse_mount(&self) {
        lock(&self.state).mount_refused = true;
    }

    /// From now on, every registry API call is refused with `PermissionDenied`, so zcd has to
    /// fall back to `imagetools create` (which keeps working).
    pub fn refuse_api(&self) {
        lock(&self.state).api_refused = true;
    }

    /// Pushes a single-platform image whose layers hold `layers` (a config blob is derived from
    /// them) and tags it; returns the manifest digest.
    pub fn put_image(&self, repo: &OciRepo, tag: &str, layers: &[&str]) -> String {
        let mut state = lock(&self.state);
        let stored = state.repos.entry(repo.clone()).or_default();
        let digest = Self::store_image(stored, layers);
        stored.tags.insert(tag.to_owned(), digest.clone());
        digest
    }

    /// Pushes an index with one image per `(architecture, layers)` and tags it; returns the
    /// index digest and the child digests in order.
    pub fn put_index(
        &self,
        repo: &OciRepo,
        tag: &str,
        platforms: &[(&str, &[&str])],
    ) -> (String, Vec<String>) {
        let mut state = lock(&self.state);
        let stored = state.repos.entry(repo.clone()).or_default();
        let mut entries = Vec::new();
        let mut children = Vec::new();
        for (architecture, layers) in platforms {
            let child = Self::store_image(stored, layers);
            let size = stored.manifests[&child].bytes.len();
            entries.push(json!({
                "mediaType": OCI_MANIFEST,
                "digest": child,
                "size": size,
                "platform": {"architecture": architecture, "os": "linux"},
            }));
            children.push(child);
        }
        let index = RawManifest {
            bytes: serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "mediaType": OCI_INDEX,
                "manifests": entries,
            }))
            .expect("index serializes"),
            media_type: OCI_INDEX.to_owned(),
        };
        let digest = oci_digest(&index.bytes);
        stored.manifests.insert(digest.clone(), index);
        stored.tags.insert(tag.to_owned(), digest.clone());
        (digest, children)
    }

    fn store_image(stored: &mut Repo, layers: &[&str]) -> String {
        let layer_digests: Vec<String> = layers
            .iter()
            .map(|layer| oci_digest(layer.as_bytes()))
            .collect();
        let config = oci_digest(format!("config of {layer_digests:?}").as_bytes());
        stored.blobs.insert(config.clone());
        stored.blobs.extend(layer_digests.iter().cloned());
        let manifest = RawManifest {
            bytes: serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "mediaType": OCI_MANIFEST,
                "config": {"mediaType": OCI_CONFIG, "digest": config, "size": 100},
                "layers": layer_digests
                    .iter()
                    .zip(layers)
                    .map(|(digest, layer)| json!({
                        "mediaType": OCI_LAYER,
                        "digest": digest,
                        "size": layer.len(),
                    }))
                    .collect::<Vec<_>>(),
            }))
            .expect("manifest serializes"),
            media_type: OCI_MANIFEST.to_owned(),
        };
        let digest = oci_digest(&manifest.bytes);
        stored.manifests.insert(digest.clone(), manifest);
        digest
    }

    /// The digest a tag points at (no call recorded).
    pub fn tag_digest(&self, repo: &OciRepo, tag: &str) -> Option<String> {
        lock(&self.state)
            .repos
            .get(repo)
            .and_then(|stored| stored.tags.get(tag).cloned())
    }

    /// Whether the repository holds the manifest `digest` (no call recorded).
    pub fn has_manifest(&self, repo: &OciRepo, digest: &str) -> bool {
        lock(&self.state)
            .repos
            .get(repo)
            .is_some_and(|stored| stored.manifests.contains_key(digest))
    }

    /// Whether the repository holds the blob `digest` (no call recorded).
    pub fn has_blob(&self, repo: &OciRepo, digest: &str) -> bool {
        lock(&self.state)
            .repos
            .get(repo)
            .is_some_and(|stored| stored.blobs.contains(digest))
    }

    fn check_api(state: &State) -> Result<(), PortError> {
        if state.api_refused {
            return Err(PortError::PermissionDenied {
                message: "the registry refused the request".to_owned(),
            });
        }
        Ok(())
    }

    fn resolve(stored: &Repo, reference: &Reference) -> Option<String> {
        match reference {
            Reference::Tag(tag) => stored.tags.get(tag).cloned(),
            Reference::Digest(digest) => stored
                .manifests
                .contains_key(digest)
                .then(|| digest.clone()),
        }
    }

    /// Stores `manifest` in `stored` under `reference` after the registry's checks.
    fn put(
        stored: &mut Repo,
        reference: &Reference,
        manifest: &RawManifest,
    ) -> Result<String, PortError> {
        let digest = oci_digest(&manifest.bytes);
        if let Reference::Digest(wanted) = reference
            && wanted != &digest
        {
            return Err(PortError::InvalidArgument {
                message: format!("manifest digest {digest} does not match {wanted}"),
            });
        }
        let refs = references(manifest)?;
        if let Some(missing) = refs
            .children
            .iter()
            .find(|child| !stored.manifests.contains_key(*child))
        {
            return Err(PortError::InvalidArgument {
                message: format!("manifest unknown: child {missing} is not in the repository"),
            });
        }
        if let Some(missing) = refs.blobs.iter().find(|blob| !stored.blobs.contains(*blob)) {
            return Err(PortError::InvalidArgument {
                message: format!("manifest blob unknown: {missing}"),
            });
        }
        stored.manifests.insert(digest.clone(), manifest.clone());
        if let Reference::Tag(tag) = reference {
            stored.tags.insert(tag.clone(), digest.clone());
        }
        Ok(digest)
    }

    /// Copies the manifest `digest` of `from` with its children and blobs into `to`, children
    /// first; the same bytes give the same digest.
    fn copy_tree(from: &Repo, to: &mut Repo, digest: &str) -> Result<(), PortError> {
        let manifest = from
            .manifests
            .get(digest)
            .ok_or_else(|| PortError::NotFound {
                resource: digest.to_owned(),
            })?;
        let refs = references(manifest)?;
        for child in &refs.children {
            Self::copy_tree(from, to, child)?;
        }
        to.blobs.extend(refs.blobs);
        Self::put(to, &Reference::Digest(digest.to_owned()), manifest).map(drop)
    }
}

#[async_trait]
impl OciRegistryApi for FakeOci {
    async fn head_manifest(
        &self,
        repo: &OciRepo,
        reference: &Reference,
    ) -> Result<Option<String>, PortError> {
        self.recorder.enter(OciCall::HeadManifest {
            repo: repo.clone(),
            reference: reference.clone(),
        })?;
        let state = lock(&self.state);
        Self::check_api(&state)?;
        Ok(state
            .repos
            .get(repo)
            .and_then(|stored| Self::resolve(stored, reference)))
    }

    async fn get_manifest(
        &self,
        repo: &OciRepo,
        reference: &Reference,
    ) -> Result<RawManifest, PortError> {
        self.recorder.enter(OciCall::GetManifest {
            repo: repo.clone(),
            reference: reference.clone(),
        })?;
        let state = lock(&self.state);
        Self::check_api(&state)?;
        state
            .repos
            .get(repo)
            .and_then(|stored| {
                Self::resolve(stored, reference).map(|digest| stored.manifests[&digest].clone())
            })
            .ok_or_else(|| manifest_unknown(repo, reference))
    }

    async fn put_manifest(
        &self,
        repo: &OciRepo,
        reference: &Reference,
        manifest: &RawManifest,
    ) -> Result<String, PortError> {
        self.recorder.enter(OciCall::PutManifest {
            repo: repo.clone(),
            reference: reference.clone(),
            digest: oci_digest(&manifest.bytes),
        })?;
        let mut state = lock(&self.state);
        Self::check_api(&state)?;
        let stored = state.repos.entry(repo.clone()).or_default();
        // Check on a copy so a refused upload leaves the repository as it was.
        let mut updated = stored.clone();
        let digest = Self::put(&mut updated, reference, manifest)?;
        *stored = updated;
        Ok(digest)
    }

    async fn head_blob(&self, repo: &OciRepo, digest: &str) -> Result<bool, PortError> {
        self.recorder.enter(OciCall::HeadBlob {
            repo: repo.clone(),
            digest: digest.to_owned(),
        })?;
        let state = lock(&self.state);
        Self::check_api(&state)?;
        Ok(state
            .repos
            .get(repo)
            .is_some_and(|stored| stored.blobs.contains(digest)))
    }

    async fn mount_blob(
        &self,
        from: &OciRepo,
        to: &OciRepo,
        digest: &str,
    ) -> Result<MountOutcome, PortError> {
        self.recorder.enter(OciCall::MountBlob {
            from: from.clone(),
            to: to.clone(),
            digest: digest.to_owned(),
        })?;
        let mut state = lock(&self.state);
        Self::check_api(&state)?;
        let held = state
            .repos
            .get(from)
            .is_some_and(|stored| stored.blobs.contains(digest));
        if state.mount_refused || !held {
            return Ok(MountOutcome::NeedsCopy);
        }
        state
            .repos
            .entry(to.clone())
            .or_default()
            .blobs
            .insert(digest.to_owned());
        Ok(MountOutcome::Mounted)
    }

    async fn copy_blob(&self, from: &OciRepo, to: &OciRepo, digest: &str) -> Result<(), PortError> {
        self.recorder.enter(OciCall::CopyBlob {
            from: from.clone(),
            to: to.clone(),
            digest: digest.to_owned(),
        })?;
        let mut state = lock(&self.state);
        Self::check_api(&state)?;
        let held = state
            .repos
            .get(from)
            .is_some_and(|stored| stored.blobs.contains(digest));
        if !held {
            return Err(PortError::NotFound {
                resource: format!("{}/{}@{digest}", from.host, from.path),
            });
        }
        state
            .repos
            .entry(to.clone())
            .or_default()
            .blobs
            .insert(digest.to_owned());
        Ok(())
    }
}

#[async_trait]
impl ImageCopyFallback for FakeOci {
    async fn imagetools_create(
        &self,
        source_at_digest: &str,
        target_tag: &str,
    ) -> Result<(), PortError> {
        self.recorder.enter(OciCall::ImagetoolsCreate {
            source_at_digest: source_at_digest.to_owned(),
            target_tag: target_tag.to_owned(),
        })?;
        let invalid = |what: &str| PortError::InvalidArgument {
            message: format!("invalid image reference {what}"),
        };
        let (source, digest) = source_at_digest
            .split_once('@')
            .and_then(|(image, digest)| Some((split_repo(image)?, digest.to_owned())))
            .ok_or_else(|| invalid(source_at_digest))?;
        let (target, tag) = target_tag
            .rsplit_once(':')
            .filter(|(_, tag)| !tag.contains('/'))
            .and_then(|(image, tag)| Some((split_repo(image)?, tag.to_owned())))
            .ok_or_else(|| invalid(target_tag))?;
        let mut state = lock(&self.state);
        let from = state.repos.get(&source).cloned().unwrap_or_default();
        let manifest = from
            .manifests
            .get(&digest)
            .cloned()
            .ok_or_else(|| manifest_unknown(&source, &Reference::Digest(digest.clone())))?;
        let mut to = state.repos.get(&target).cloned().unwrap_or_default();
        Self::copy_tree(&from, &mut to, &digest)?;
        if references(&manifest)?.children.is_empty() {
            // A single image: imagetools tags a new index that wraps it.
            let wrapper = RawManifest {
                bytes: serde_json::to_vec(&json!({
                    "schemaVersion": 2,
                    "mediaType": OCI_INDEX,
                    "manifests": [{
                        "mediaType": manifest.media_type,
                        "digest": digest,
                        "size": manifest.bytes.len(),
                        "platform": {"architecture": "amd64", "os": "linux"},
                    }],
                }))
                .expect("index serializes"),
                media_type: OCI_INDEX.to_owned(),
            };
            Self::put(&mut to, &Reference::Tag(tag), &wrapper)?;
        } else {
            to.tags.insert(tag, digest);
        }
        state.repos.insert(target, to);
        Ok(())
    }
}
