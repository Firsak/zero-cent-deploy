//! Byte-for-byte image copy between Artifact Registry repositories over the registry API.
//!
//! zcd copies blobs (a cross-repository mount where the registry allows it, else download and
//! upload) and then puts the raw manifest bytes with their media type, children of an index
//! first. The digest in the target is then the digest in the source, and a deploy pins that
//! digest. Blob bytes stay inside the adapter; zcd-core only sees digests.
//!
//! [`ImageCopyFallback`] is the fallback when the registry API refuses: `docker buildx
//! imagetools create` gives the tag another digest (it wraps a single manifest in a list), but
//! the source digest is present in the target too, so the deploy still pins it.

use async_trait::async_trait;

use super::PortError;

/// One package of a Docker registry: `europe-west1-docker.pkg.dev` +
/// `<project>/<repository>/<package>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OciRepo {
    pub host: String,
    pub path: String,
}

/// A manifest reference.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reference {
    Tag(String),
    /// `sha256:` + 64 hex.
    Digest(String),
}

/// A manifest exactly as the registry served it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawManifest {
    pub bytes: Vec<u8>,
    /// `Content-Type` of the manifest, sent back unchanged on upload.
    pub media_type: String,
}

/// Result of a cross-repository blob mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountOutcome {
    Mounted,
    /// The registry started an upload instead: the blob has to be copied.
    NeedsCopy,
}

/// The registry API (OCI distribution) of Artifact Registry.
#[async_trait]
pub trait OciRegistryApi: Send + Sync {
    /// Digest of the manifest at `reference`, `None` if there is none.
    async fn head_manifest(
        &self,
        repo: &OciRepo,
        reference: &Reference,
    ) -> Result<Option<String>, PortError>;
    /// The raw manifest at `reference`; [`PortError::NotFound`] if there is none.
    async fn get_manifest(
        &self,
        repo: &OciRepo,
        reference: &Reference,
    ) -> Result<RawManifest, PortError>;
    /// Uploads `manifest` unchanged under `reference` and returns the digest the registry
    /// computed.
    async fn put_manifest(
        &self,
        repo: &OciRepo,
        reference: &Reference,
        manifest: &RawManifest,
    ) -> Result<String, PortError>;
    /// Whether the blob exists in `repo`.
    async fn head_blob(&self, repo: &OciRepo, digest: &str) -> Result<bool, PortError>;
    /// Mounts a blob of `from` into `to` without moving its bytes.
    async fn mount_blob(
        &self,
        from: &OciRepo,
        to: &OciRepo,
        digest: &str,
    ) -> Result<MountOutcome, PortError>;
    /// Copies a blob from `from` to `to` (download and upload, streamed by the adapter) and
    /// checks its digest.
    async fn copy_blob(&self, from: &OciRepo, to: &OciRepo, digest: &str) -> Result<(), PortError>;
}

/// Image copy with `docker buildx imagetools create` (the CLI runs docker).
#[async_trait]
pub trait ImageCopyFallback: Send + Sync {
    /// Copies `source_at_digest` (`<host>/<path>@sha256:...`) to `target_tag`
    /// (`<host>/<path>:<tag>`).
    async fn imagetools_create(
        &self,
        source_at_digest: &str,
        target_tag: &str,
    ) -> Result<(), PortError>;
}
