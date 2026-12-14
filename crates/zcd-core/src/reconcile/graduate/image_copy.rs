//! Copying an image into another project's Artifact Registry so that it keeps its digest.
//!
//! A move deploys the paid project's service by the **source digest**
//! (`<target>@<digest in the source>`), never by tag, so the copy must hold the very same
//! manifest bytes. zcd copies over the registry API: for an index the child manifests first,
//! for every image manifest its config and layer blobs (a cross-repository mount where the
//! registry allows it, otherwise download and upload), then the raw manifest bytes with their
//! media type. Every manifest read is checked against its digest and every upload against the
//! digest the registry computed; at the end `HEAD <target>@<digest>` must find it.
//!
//! When the registry API refuses, zcd falls back to `docker buildx imagetools create`
//! ([`ImageCopyFallback`]) and says so in a warning: it wraps a single manifest in a new index,
//! so the tag gets another digest, but the source digest is present in the target too (verified
//! live), so the deploy by source digest still works.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::pin::Pin;

use serde_json::Value;

use crate::plan::sha256_hex;
use crate::ports::{
    ImageCopyFallback, MountOutcome, OciRegistryApi, OciRepo, PortError, RawManifest, Reference,
    RepositoryName,
};

/// Index nesting deeper than this is refused (registries produce one level).
const MAX_DEPTH: usize = 4;

/// The warning a plan or apply prints when the fallback copied the image.
pub const FALLBACK_WARNING: &str = "the registry API refused the byte-for-byte copy, so the \
     image was copied with `docker buildx imagetools create`: the tag in the new project has \
     another digest, and the service is deployed by the source digest, which the copy holds";

/// The repository of one package in Artifact Registry: host `<location>-docker.pkg.dev`, path
/// `<project>/<repository>/<package>`.
pub fn oci_repo(repository: &RepositoryName, package: &str) -> OciRepo {
    OciRepo {
        host: format!("{}-docker.pkg.dev", repository.location),
        path: format!("{}/{}/{package}", repository.project, repository.repository),
    }
}

/// The image by digest, as a revision names it: `<host>/<path>@sha256:...`.
pub fn pinned(repo: &OciRepo, digest: &str) -> String {
    format!("{}/{}@{digest}", repo.host, repo.path)
}

/// Whether `digest` is `sha256:` followed by 64 lowercase hex digits.
pub fn is_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// How the image reached the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyPath {
    /// The target held the source digest already: nothing was sent.
    AlreadyThere,
    /// Byte for byte over the registry API.
    Registry,
    /// `docker buildx imagetools create` after the registry API refused.
    Imagetools,
}

/// A finished copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopiedImage {
    /// `<target>@<source digest>`: what the paid project's service deploys.
    pub image: String,
    pub path: CopyPath,
    /// Manifests uploaded (children of an index included).
    pub manifests_put: usize,
    /// Blobs mounted from the source repository.
    pub blobs_mounted: usize,
    /// Blobs downloaded and uploaded.
    pub blobs_copied: usize,
    /// For the plan or apply output ([`FALLBACK_WARNING`] after the fallback).
    pub warnings: Vec<String>,
}

/// Why a copy failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImageCopyError {
    #[error("`{0}` is not an image digest (sha256: and 64 hex digits)")]
    BadDigest(String),
    /// The source served bytes of another digest, or the target computed another digest for
    /// the uploaded bytes: the copy would not be the image that was asked for.
    #[error("digest mismatch for {image}: expected {expected}, got {actual}")]
    DigestMismatch {
        image: String,
        expected: String,
        actual: String,
    },
    /// After the copy the target does not hold the source digest.
    #[error("after the copy {image} is not in the target registry")]
    Missing { image: String },
    #[error("manifest {image} cannot be copied: {reason}")]
    BadManifest { image: String, reason: String },
    #[error(transparent)]
    Port(#[from] PortError),
}

impl fmt::Display for CopyPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlreadyThere => "already there",
            Self::Registry => "registry API",
            Self::Imagetools => "imagetools",
        })
    }
}

/// Whether the copy is still to be done: `false` once the target holds `digest` (the deploy
/// pins the digest, so the tag does not matter). A refused read counts as "to do": the apply
/// then takes the fallback, which is idempotent.
pub async fn copy_needed(
    oci: &dyn OciRegistryApi,
    target: &OciRepo,
    digest: &str,
) -> Result<bool, PortError> {
    match oci
        .head_manifest(target, &Reference::Digest(digest.to_owned()))
        .await
    {
        Ok(found) => Ok(found.as_deref() != Some(digest)),
        Err(err) if falls_back(&err) => Ok(true),
        Err(err) => Err(err),
    }
}

/// Copies the image `source@digest` to `target` and tags it `tag` there. Idempotent: when the
/// target holds `digest` already nothing is sent; blobs and child manifests the target holds
/// are not sent again.
pub async fn copy_image(
    oci: &dyn OciRegistryApi,
    fallback: &dyn ImageCopyFallback,
    source: &OciRepo,
    digest: &str,
    target: &OciRepo,
    tag: &str,
) -> Result<CopiedImage, ImageCopyError> {
    if !is_digest(digest) {
        return Err(ImageCopyError::BadDigest(digest.to_owned()));
    }
    let mut copy = Copier {
        oci,
        source,
        target,
        seen: BTreeSet::new(),
        result: CopiedImage {
            image: pinned(target, digest),
            path: CopyPath::Registry,
            manifests_put: 0,
            blobs_mounted: 0,
            blobs_copied: 0,
            warnings: Vec::new(),
        },
    };
    match copy.run(digest, tag).await {
        Ok(()) => Ok(copy.result),
        Err(ImageCopyError::Port(err)) if falls_back(&err) => {
            run_fallback(oci, fallback, source, digest, target, tag).await
        }
        Err(err) => Err(err),
    }
}

/// Registry answers that mean "this path is closed", not "this image is wrong".
fn falls_back(err: &PortError) -> bool {
    matches!(
        err,
        PortError::PermissionDenied { .. } | PortError::Unsupported { .. }
    )
}

async fn run_fallback(
    oci: &dyn OciRegistryApi,
    fallback: &dyn ImageCopyFallback,
    source: &OciRepo,
    digest: &str,
    target: &OciRepo,
    tag: &str,
) -> Result<CopiedImage, ImageCopyError> {
    let target_tag = format!("{}/{}:{tag}", target.host, target.path);
    fallback
        .imagetools_create(&pinned(source, digest), &target_tag)
        .await?;
    let image = pinned(target, digest);
    // Check the source digest where the registry lets us read; a refused read is the reason
    // for the fallback in the first place.
    match oci
        .head_manifest(target, &Reference::Digest(digest.to_owned()))
        .await
    {
        Ok(Some(found)) if found == digest => {}
        Ok(_) => return Err(ImageCopyError::Missing { image }),
        Err(err) if falls_back(&err) => {}
        Err(err) => return Err(err.into()),
    }
    Ok(CopiedImage {
        image,
        path: CopyPath::Imagetools,
        manifests_put: 0,
        blobs_mounted: 0,
        blobs_copied: 0,
        warnings: vec![FALLBACK_WARNING.to_owned()],
    })
}

/// What a manifest references.
struct Refs {
    /// Child manifests of an index.
    children: Vec<String>,
    /// Config and layer blobs of an image manifest.
    blobs: Vec<String>,
}

fn refs(image: &str, manifest: &RawManifest) -> Result<Refs, ImageCopyError> {
    let bad = |reason: String| ImageCopyError::BadManifest {
        image: image.to_owned(),
        reason,
    };
    let value: Value =
        serde_json::from_slice(&manifest.bytes).map_err(|err| bad(format!("not JSON: {err}")))?;
    let digests = |key: &str| -> Result<Vec<String>, ImageCopyError> {
        let Some(items) = value.get(key) else {
            return Ok(Vec::new());
        };
        let items = items
            .as_array()
            .ok_or_else(|| bad(format!("`{key}` is not a list")))?;
        items
            .iter()
            .map(|item| {
                item.get("digest")
                    .and_then(Value::as_str)
                    .filter(|digest| is_digest(digest))
                    .map(str::to_owned)
                    .ok_or_else(|| bad(format!("an entry of `{key}` has no sha256 digest")))
            })
            .collect()
    };
    let children = digests("manifests")?;
    let mut blobs = Vec::new();
    if let Some(config) = value.get("config") {
        let config = config
            .get("digest")
            .and_then(Value::as_str)
            .filter(|digest| is_digest(digest))
            .ok_or_else(|| bad("the config has no sha256 digest".to_owned()))?;
        blobs.push(config.to_owned());
    }
    blobs.extend(digests("layers")?);
    if children.is_empty() == blobs.is_empty() {
        return Err(bad(
            "neither an index with manifests nor an image with a config".to_owned(),
        ));
    }
    Ok(Refs { children, blobs })
}

type CopyFuture<'f> = Pin<Box<dyn Future<Output = Result<(), ImageCopyError>> + Send + 'f>>;

struct Copier<'a> {
    oci: &'a dyn OciRegistryApi,
    source: &'a OciRepo,
    target: &'a OciRepo,
    /// Blobs already in the target or sent there during this copy.
    seen: BTreeSet<String>,
    result: CopiedImage,
}

impl Copier<'_> {
    async fn run(&mut self, digest: &str, tag: &str) -> Result<(), ImageCopyError> {
        if self
            .oci
            .head_manifest(self.target, &Reference::Digest(digest.to_owned()))
            .await?
            .as_deref()
            == Some(digest)
        {
            self.result.path = CopyPath::AlreadyThere;
            return Ok(());
        }
        self.manifest(digest.to_owned(), Some(tag.to_owned()), 0)
            .await?;
        let found = self
            .oci
            .head_manifest(self.target, &Reference::Digest(digest.to_owned()))
            .await?;
        if found.as_deref() != Some(digest) {
            return Err(ImageCopyError::Missing {
                image: pinned(self.target, digest),
            });
        }
        Ok(())
    }

    /// Copies the manifest `digest` (children and blobs first) and puts it under `tag`, or
    /// under its digest for a child.
    fn manifest(&mut self, digest: String, tag: Option<String>, depth: usize) -> CopyFuture<'_> {
        Box::pin(async move {
            let image = pinned(self.source, &digest);
            if depth > MAX_DEPTH {
                return Err(ImageCopyError::BadManifest {
                    image,
                    reason: format!("indexes nest deeper than {MAX_DEPTH} levels"),
                });
            }
            let at_digest = Reference::Digest(digest.clone());
            // A child the target holds already is complete (the registry accepted it only
            // with everything it references).
            if tag.is_none()
                && self
                    .oci
                    .head_manifest(self.target, &at_digest)
                    .await?
                    .as_deref()
                    == Some(digest.as_str())
            {
                return Ok(());
            }
            let manifest = self.oci.get_manifest(self.source, &at_digest).await?;
            let served = format!("sha256:{}", sha256_hex(&manifest.bytes));
            if served != digest {
                return Err(ImageCopyError::DigestMismatch {
                    image,
                    expected: digest,
                    actual: served,
                });
            }
            let refs = refs(&image, &manifest)?;
            for child in refs.children {
                self.manifest(child, None, depth + 1).await?;
            }
            for blob in refs.blobs {
                self.blob(&blob).await?;
            }
            let reference = tag.map_or(at_digest, Reference::Tag);
            let stored = self
                .oci
                .put_manifest(self.target, &reference, &manifest)
                .await?;
            if stored != digest {
                return Err(ImageCopyError::DigestMismatch {
                    image: pinned(self.target, &digest),
                    expected: digest,
                    actual: stored,
                });
            }
            self.result.manifests_put += 1;
            Ok(())
        })
    }

    async fn blob(&mut self, digest: &str) -> Result<(), ImageCopyError> {
        if !self.seen.insert(digest.to_owned()) || self.oci.head_blob(self.target, digest).await? {
            return Ok(());
        }
        match self
            .oci
            .mount_blob(self.source, self.target, digest)
            .await?
        {
            MountOutcome::Mounted => self.result.blobs_mounted += 1,
            MountOutcome::NeedsCopy => {
                self.oci.copy_blob(self.source, self.target, digest).await?;
                self.result.blobs_copied += 1;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_are_sha256_and_lowercase_hex() {
        let hex = "ab".repeat(32);
        assert!(is_digest(&format!("sha256:{hex}")));
        assert!(!is_digest(&format!("sha256:{}", hex.to_uppercase())));
        assert!(!is_digest(&format!("sha512:{hex}")));
        assert!(!is_digest(&format!("sha256:{}", &hex[1..])));
        assert!(!is_digest("latest"));
    }

    #[test]
    fn manifests_without_config_or_children_are_refused() {
        let manifest = RawManifest {
            bytes: br#"{"schemaVersion":2}"#.to_vec(),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
        };
        assert!(matches!(
            refs("x", &manifest),
            Err(ImageCopyError::BadManifest { .. })
        ));
        let not_json = RawManifest {
            bytes: b"nope".to_vec(),
            media_type: manifest.media_type.clone(),
        };
        assert!(matches!(
            refs("x", &not_json),
            Err(ImageCopyError::BadManifest { .. })
        ));
    }
}
