//! [`OciRegistryApi`] over the registry API (OCI distribution, Docker Registry v2) that
//! Artifact Registry serves on `<location>-docker.pkg.dev`.
//!
//! Calls, all below `https://<host>/v2/<project>/<repository>/<package>/`:
//! * `HEAD manifests/<ref>`: the digest from `Docker-Content-Digest` (404 is `None`); without
//!   that header the manifest is read and hashed;
//! * `GET manifests/<ref>` with `Accept` naming the four manifest types zcd copies (OCI index
//!   and manifest, Docker manifest list and manifest v2). The bytes come back exactly as
//!   served with the `Content-Type`; a manifest read by digest must hash to it;
//! * `PUT manifests/<ref>` with those bytes and that type unchanged. The digest is the sha256
//!   of the bytes; a different `Docker-Content-Digest` in the answer is an error;
//! * `HEAD blobs/<digest>`: present on 2xx (or a redirect to the storage), absent on 404;
//! * `POST blobs/uploads/?mount=<digest>&from=<source path>`: 201 is a mount, 202 means the
//!   registry started an upload instead. Only within one host: across hosts zcd copies without
//!   asking;
//! * copy: `GET blobs/<digest>` of the source (a redirect is followed up to 3 times, with the
//!   token only on the registry's own origin), streamed in chunks of [`CHUNK_BYTES`] into an
//!   upload of the target: `POST blobs/uploads/`, `PATCH <location>` with `Content-Range` for
//!   each full chunk, `PUT <location>&digest=<digest>` with the rest. The sha256 of the
//!   downloaded bytes is checked before the final `PUT`, so a corrupt download is never
//!   committed. Every upload `Location` must stay on the registry's origin (the token goes
//!   there).
//!
//! The bearer token of the Google login is sent as is (Artifact Registry takes an OAuth access
//! token as a registry bearer token), with `x-goog-user-project` like every request of this
//! client. Uploads are retried like POSTs (only when the request did not take effect): a
//! repeated chunk would fail the upload anyway.
//!
//! Assumed (registry API reference and the OCI distribution spec, not exercised live yet): that
//! Artifact Registry accepts the access token directly without a token exchange, answers a
//! cross-project mount on the same host with 201 or 202, and serves blobs either directly or
//! through a redirect.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue, LOCATION};
use reqwest::{Method, StatusCode, Url};
use sha2::{Digest, Sha256};
use zcd_core::ports::{
    MountOutcome, OciRegistryApi, OciRepo, PortError, RawManifest, Reference, is_image_digest,
};

use crate::http::{GcpClient, RawRequest, api_url, path_segment};

/// Media type of an OCI image index.
pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
/// Media type of an OCI image manifest.
pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
/// Media type of a Docker manifest list.
pub const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
/// Media type of a Docker image manifest (schema 2).
pub const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
/// The manifest types zcd reads and writes.
pub const MANIFEST_TYPES: [&str; 4] = [OCI_INDEX, OCI_MANIFEST, DOCKER_LIST, DOCKER_MANIFEST];
/// Header with the digest the registry computed.
pub const DIGEST_HEADER: &str = "docker-content-digest";
/// Bytes per `PATCH` of a blob upload; a smaller blob goes in one `PUT`.
pub const CHUNK_BYTES: usize = 16 * 1024 * 1024;
/// Registries refuse manifests above 4 MiB.
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
/// Redirects followed for one blob download.
const MAX_REDIRECTS: usize = 3;
/// Upper bound for one blob download or one upload request (instead of the client's 60 s).
const BLOB_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Host suffix of every Artifact Registry Docker endpoint.
const HOST_SUFFIX: &str = "-docker.pkg.dev";

/// Registry API adapter.
pub struct OciRest {
    client: Arc<GcpClient>,
    /// Tests: every host is served from this root (a local mock server) instead of
    /// `https://<host>/`.
    root: Option<Url>,
}

impl OciRest {
    /// Adapter over `client` that talks to `https://<host>/`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client, root: None }
    }

    /// Adapter that sends the requests of every host to `root` (contract tests).
    pub fn with_root(client: Arc<GcpClient>, root: &str) -> Result<Self, PortError> {
        let normalized = if root.ends_with('/') {
            root.to_owned()
        } else {
            format!("{root}/")
        };
        let root = Url::parse(&normalized).map_err(|err| PortError::InvalidArgument {
            message: format!("`{root}` is not a registry root URL: {err}"),
        })?;
        Ok(Self {
            client,
            root: Some(root),
        })
    }

    /// The root URL of the registry of `repo`.
    fn registry_root(&self, repo: &OciRepo) -> Result<Url, PortError> {
        let host = registry_host(&repo.host)?;
        match &self.root {
            Some(root) => Ok(root.clone()),
            None => {
                Url::parse(&format!("https://{host}/")).map_err(|err| PortError::InvalidArgument {
                    message: format!("`{host}` is not a registry host: {err}"),
                })
            }
        }
    }

    /// `<root>v2/<path>/<tail>`.
    fn url(&self, repo: &OciRepo, tail: &str) -> Result<Url, PortError> {
        let path = repository_path(&repo.path)?;
        api_url(&self.registry_root(repo)?, &format!("v2/{path}/{tail}"))
    }

    fn manifest_url(&self, repo: &OciRepo, reference: &Reference) -> Result<Url, PortError> {
        self.url(repo, &format!("manifests/{}", reference_text(reference)?))
    }

    async fn send(
        &self,
        method: Method,
        url: Url,
        headers: HeaderMap,
        body: Option<(Vec<u8>, HeaderValue)>,
        retry_as: Method,
    ) -> Result<reqwest::Response, PortError> {
        let timeout = matches!(method, Method::PATCH | Method::PUT).then_some(BLOB_TIMEOUT);
        self.client
            .send_raw(RawRequest {
                method,
                url,
                headers,
                body,
                authenticated: true,
                retry_as,
                timeout,
            })
            .await
    }

    /// Starts an upload in `to` and returns its location.
    async fn start_upload(&self, to: &OciRepo, digest: &str) -> Result<Url, PortError> {
        let url = self.url(to, "blobs/uploads/")?;
        let response = self
            .send(
                Method::POST,
                url.clone(),
                HeaderMap::new(),
                Some(octets(Vec::new())),
                Method::POST,
            )
            .await?;
        if response.status() != StatusCode::ACCEPTED {
            return Err(unexpected(
                response.status(),
                &format!("starting the upload of {digest}"),
            ));
        }
        upload_location(&url, response.headers(), &self.registry_root(to)?)
    }

    /// The source blob as a response with an unread body, after redirects.
    async fn download(&self, from: &OciRepo, digest: &str) -> Result<reqwest::Response, PortError> {
        let origin = self.registry_root(from)?;
        let mut url = self.url(from, &format!("blobs/{digest}"))?;
        for _ in 0..=MAX_REDIRECTS {
            // The token goes only to the registry; a redirect elsewhere is a pre-signed URL.
            let authenticated = url.origin() == origin.origin();
            let response = self
                .client
                .send_raw(RawRequest {
                    method: Method::GET,
                    url: url.clone(),
                    headers: HeaderMap::new(),
                    body: None,
                    authenticated,
                    retry_as: Method::GET,
                    timeout: Some(BLOB_TIMEOUT),
                })
                .await?;
            if response.status().is_success() {
                return Ok(response);
            }
            let next = location(&url, response.headers())?;
            if next.scheme() != "https" && next.scheme() != origin.scheme() {
                return Err(PortError::Unsupported {
                    message: format!(
                        "the registry redirected the download of {digest} to a {} URL",
                        next.scheme()
                    ),
                });
            }
            url = next;
        }
        Err(PortError::Unsupported {
            message: format!(
                "the download of {digest} was redirected more than {MAX_REDIRECTS} times"
            ),
        })
    }
}

/// A registry host: `<location>-docker.pkg.dev` (the token is sent there).
fn registry_host(host: &str) -> Result<&str, PortError> {
    let valid = host.strip_suffix(HOST_SUFFIX).is_some_and(|location| {
        !location.is_empty()
            && location
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    if valid {
        Ok(host)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{host}` is not an Artifact Registry Docker host (*{HOST_SUFFIX})"),
        })
    }
}

/// `<project>/<repository>/<package...>`: at least three segments of `[a-z0-9._-]`.
fn repository_path(path: &str) -> Result<&str, PortError> {
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() < 3 {
        return Err(PortError::InvalidArgument {
            message: format!("`{path}` is not <project>/<repository>/<package>"),
        });
    }
    for segment in segments {
        path_segment("registry path segment", segment)?;
    }
    Ok(path)
}

/// A tag (`[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`) or a digest, as a path segment.
fn reference_text(reference: &Reference) -> Result<&str, PortError> {
    match reference {
        Reference::Tag(tag) => {
            let valid = (1..=128).contains(&tag.len())
                && tag
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
            if valid {
                Ok(tag)
            } else {
                Err(PortError::InvalidArgument {
                    message: format!("`{tag}` is not an image tag"),
                })
            }
        }
        Reference::Digest(digest) => image_digest(digest),
    }
}

fn image_digest(digest: &str) -> Result<&str, PortError> {
    if is_image_digest(digest) {
        Ok(digest)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{digest}` is not a sha256 image digest"),
        })
    }
}

/// `sha256:<hex>` of `bytes`.
pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(bytes)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn accept_manifests() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        ACCEPT,
        HeaderValue::from_static(
            "application/vnd.oci.image.index.v1+json, \
             application/vnd.oci.image.manifest.v1+json, \
             application/vnd.docker.distribution.manifest.list.v2+json, \
             application/vnd.docker.distribution.manifest.v2+json",
        ),
    );
    headers
}

fn octets(bytes: Vec<u8>) -> (Vec<u8>, HeaderValue) {
    (bytes, HeaderValue::from_static("application/octet-stream"))
}

/// The registry's digest header, if there is one; it must be a sha256 digest.
fn digest_header(headers: &HeaderMap) -> Result<Option<String>, PortError> {
    let Some(value) = headers.get(DIGEST_HEADER) else {
        return Ok(None);
    };
    let text = value.to_str().unwrap_or("").trim();
    if is_image_digest(text) {
        Ok(Some(text.to_owned()))
    } else {
        Err(PortError::Unsupported {
            message: format!("the registry answered an unusable {DIGEST_HEADER} `{text}`"),
        })
    }
}

/// A `Location` resolved against the request URL.
fn location(request: &Url, headers: &HeaderMap) -> Result<Url, PortError> {
    let value = headers
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| PortError::Unsupported {
            message: format!(
                "the registry answered {} without a Location",
                request.path()
            ),
        })?;
    request.join(value).map_err(|err| PortError::Unsupported {
        message: format!("the registry answered an unusable Location `{value}`: {err}"),
    })
}

/// An upload `Location`: it must stay on the registry's origin, since the token goes there.
fn upload_location(request: &Url, headers: &HeaderMap, root: &Url) -> Result<Url, PortError> {
    let next = location(request, headers)?;
    if next.origin() == root.origin() && next.username().is_empty() && next.password().is_none() {
        Ok(next)
    } else {
        Err(PortError::Unsupported {
            message: format!(
                "the registry pointed an upload at another host ({}); zcd sends its token only \
                 to the registry",
                next.host_str().unwrap_or("none")
            ),
        })
    }
}

fn unexpected(status: StatusCode, what: &str) -> PortError {
    PortError::Unsupported {
        message: format!("the registry answered {status} to {what}"),
    }
}

/// The media type of a manifest: the `Content-Type` without parameters, else the manifest's
/// own `mediaType`; only the four copied types are accepted.
fn media_type(headers: &HeaderMap, bytes: &[u8], what: &str) -> Result<String, PortError> {
    let header = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.split(';').next().unwrap_or("").trim().to_owned())
        .filter(|value| !value.is_empty());
    let media_type = header.or_else(|| {
        serde_json::from_slice::<serde_json::Value>(bytes)
            .ok()
            .and_then(|value| value.get("mediaType")?.as_str().map(str::to_owned))
    });
    match media_type {
        Some(media_type) if MANIFEST_TYPES.contains(&media_type.as_str()) => Ok(media_type),
        Some(other) => Err(PortError::Unsupported {
            message: format!("{what} is a `{other}`; zcd copies only OCI and Docker v2 manifests"),
        }),
        None => Err(PortError::Unsupported {
            message: format!("{what} came without a media type"),
        }),
    }
}

/// The body of a manifest answer, at most [`MAX_MANIFEST_BYTES`].
async fn manifest_bytes(mut response: reqwest::Response, what: &str) -> Result<Vec<u8>, PortError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| PortError::Unavailable {
            message: format!("reading {what} failed: {err}"),
        })?
    {
        bytes.extend_from_slice(&chunk);
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(PortError::Unsupported {
                message: format!("{what} is larger than 4 MiB"),
            });
        }
    }
    Ok(bytes)
}

fn display(repo: &OciRepo, reference: &Reference) -> String {
    match reference {
        Reference::Tag(tag) => format!("{}/{}:{tag}", repo.host, repo.path),
        Reference::Digest(digest) => format!("{}/{}@{digest}", repo.host, repo.path),
    }
}

#[async_trait]
impl OciRegistryApi for OciRest {
    async fn head_manifest(
        &self,
        repo: &OciRepo,
        reference: &Reference,
    ) -> Result<Option<String>, PortError> {
        let url = self.manifest_url(repo, reference)?;
        let response = match self
            .send(Method::HEAD, url, accept_manifests(), None, Method::HEAD)
            .await
        {
            Ok(response) => response,
            Err(PortError::NotFound { .. }) => return Ok(None),
            Err(err) => return Err(err),
        };
        if !response.status().is_success() {
            return Err(unexpected(
                response.status(),
                &format!("HEAD {}", display(repo, reference)),
            ));
        }
        if let Some(digest) = digest_header(response.headers())? {
            if let Reference::Digest(asked) = reference
                && *asked != digest
            {
                return Err(PortError::Unsupported {
                    message: format!(
                        "the registry answered {digest} for {}",
                        display(repo, reference)
                    ),
                });
            }
            return Ok(Some(digest));
        }
        match self.get_manifest(repo, reference).await {
            Ok(manifest) => Ok(Some(sha256_digest(&manifest.bytes))),
            Err(PortError::NotFound { .. }) => Ok(None),
            Err(err) => Err(err),
        }
    }

    async fn get_manifest(
        &self,
        repo: &OciRepo,
        reference: &Reference,
    ) -> Result<RawManifest, PortError> {
        let what = format!("the manifest {}", display(repo, reference));
        let url = self.manifest_url(repo, reference)?;
        let response = self
            .send(Method::GET, url, accept_manifests(), None, Method::GET)
            .await?;
        if !response.status().is_success() {
            return Err(unexpected(response.status(), &format!("GET {what}")));
        }
        let headers = response.headers().clone();
        let bytes = manifest_bytes(response, &what).await?;
        let media_type = media_type(&headers, &bytes, &what)?;
        let computed = sha256_digest(&bytes);
        let expected = match reference {
            Reference::Digest(digest) => Some(digest.clone()),
            Reference::Tag(_) => digest_header(&headers)?,
        };
        if let Some(expected) = expected
            && expected != computed
        {
            return Err(PortError::Unsupported {
                message: format!("{what} hashes to {computed}, not {expected}"),
            });
        }
        Ok(RawManifest { bytes, media_type })
    }

    async fn put_manifest(
        &self,
        repo: &OciRepo,
        reference: &Reference,
        manifest: &RawManifest,
    ) -> Result<String, PortError> {
        let what = format!("the manifest {}", display(repo, reference));
        if !MANIFEST_TYPES.contains(&manifest.media_type.as_str()) {
            return Err(PortError::InvalidArgument {
                message: format!(
                    "{what}: `{}` is not an OCI or Docker v2 manifest type",
                    manifest.media_type
                ),
            });
        }
        if manifest.bytes.len() > MAX_MANIFEST_BYTES {
            return Err(PortError::InvalidArgument {
                message: format!("{what} is larger than 4 MiB"),
            });
        }
        let computed = sha256_digest(&manifest.bytes);
        if let Reference::Digest(digest) = reference
            && *digest != computed
        {
            return Err(PortError::InvalidArgument {
                message: format!("{what}: the bytes hash to {computed}"),
            });
        }
        let content_type = HeaderValue::from_str(&manifest.media_type).map_err(|_| {
            PortError::InvalidArgument {
                message: format!("`{}` is not a valid content type", manifest.media_type),
            }
        })?;
        let url = self.manifest_url(repo, reference)?;
        let response = self
            .send(
                Method::PUT,
                url,
                HeaderMap::new(),
                Some((manifest.bytes.clone(), content_type)),
                Method::PUT,
            )
            .await?;
        if !response.status().is_success() {
            return Err(unexpected(response.status(), &format!("PUT {what}")));
        }
        if let Some(stored) = digest_header(response.headers())?
            && stored != computed
        {
            return Err(PortError::Unsupported {
                message: format!(
                    "the registry stored {what} as {stored}, but its bytes hash to {computed}"
                ),
            });
        }
        Ok(computed)
    }

    async fn head_blob(&self, repo: &OciRepo, digest: &str) -> Result<bool, PortError> {
        let url = self.url(repo, &format!("blobs/{}", image_digest(digest)?))?;
        match self
            .send(Method::HEAD, url, HeaderMap::new(), None, Method::HEAD)
            .await
        {
            // 2xx, or a redirect that points at the stored bytes.
            Ok(_) => Ok(true),
            Err(PortError::NotFound { .. }) => Ok(false),
            Err(err) => Err(err),
        }
    }

    async fn mount_blob(
        &self,
        from: &OciRepo,
        to: &OciRepo,
        digest: &str,
    ) -> Result<MountOutcome, PortError> {
        let digest = image_digest(digest)?;
        // A mount works only within one registry.
        if registry_host(&from.host)? != registry_host(&to.host)? {
            return Ok(MountOutcome::NeedsCopy);
        }
        let mut url = self.url(to, "blobs/uploads/")?;
        url.query_pairs_mut()
            .append_pair("mount", digest)
            .append_pair("from", repository_path(&from.path)?);
        let response = self
            .send(
                Method::POST,
                url,
                HeaderMap::new(),
                Some(octets(Vec::new())),
                Method::POST,
            )
            .await?;
        match response.status() {
            StatusCode::CREATED => Ok(MountOutcome::Mounted),
            StatusCode::ACCEPTED => Ok(MountOutcome::NeedsCopy),
            other => Err(unexpected(other, &format!("the mount of {digest}"))),
        }
    }

    async fn copy_blob(&self, from: &OciRepo, to: &OciRepo, digest: &str) -> Result<(), PortError> {
        let digest = image_digest(digest)?;
        let root = self.registry_root(to)?;
        let mut source = self.download(from, digest).await?;
        let mut upload = self.start_upload(to, digest).await?;
        let mut hasher = Sha256::new();
        let mut buffer: Vec<u8> = Vec::new();
        let mut offset: u64 = 0;
        while let Some(chunk) = source.chunk().await.map_err(|err| PortError::Unavailable {
            message: format!("downloading {digest} failed: {err}"),
        })? {
            hasher.update(&chunk);
            buffer.extend_from_slice(&chunk);
            // Exactly CHUNK_BYTES per PATCH: memory stays bounded however the download arrives.
            while buffer.len() >= CHUNK_BYTES {
                let bytes: Vec<u8> = buffer.drain(..CHUNK_BYTES).collect();
                let length = bytes.len() as u64;
                let range = format!("{offset}-{}", offset + length - 1);
                let mut headers = HeaderMap::new();
                headers.insert(
                    "content-range",
                    HeaderValue::from_str(&range).map_err(|_| PortError::InvalidArgument {
                        message: format!("`{range}` is not a valid range"),
                    })?,
                );
                let response = self
                    .send(
                        Method::PATCH,
                        upload.clone(),
                        headers,
                        Some(octets(bytes)),
                        Method::POST,
                    )
                    .await?;
                if response.status() != StatusCode::ACCEPTED {
                    return Err(unexpected(
                        response.status(),
                        &format!("a chunk of the upload of {digest}"),
                    ));
                }
                upload = upload_location(&upload, response.headers(), &root)?;
                offset += length;
            }
        }
        let downloaded = format!("sha256:{}", hex(&hasher.finalize()));
        if downloaded != digest {
            return Err(PortError::Unsupported {
                message: format!(
                    "the blob downloaded as {digest} hashes to {downloaded}; nothing was committed"
                ),
            });
        }
        let mut finish = upload;
        finish.query_pairs_mut().append_pair("digest", digest);
        let response = self
            .send(
                Method::PUT,
                finish,
                HeaderMap::new(),
                Some(octets(buffer)),
                Method::POST,
            )
            .await?;
        if response.status() != StatusCode::CREATED {
            return Err(unexpected(
                response.status(),
                &format!("the end of the upload of {digest}"),
            ));
        }
        if let Some(stored) = digest_header(response.headers())?
            && stored != digest
        {
            return Err(PortError::Unsupported {
                message: format!("the registry stored the blob {digest} as {stored}"),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_artifact_registry_hosts_get_the_token() {
        assert!(registry_host("europe-west1-docker.pkg.dev").is_ok());
        assert!(registry_host("us-docker.pkg.dev").is_ok());
        for host in [
            "docker.pkg.dev",
            "-docker.pkg.dev",
            "evil.example/x-docker.pkg.dev",
            "europe-west1-docker.pkg.dev.evil.example",
            "EUROPE-docker.pkg.dev",
            "gcr.io",
            "europe-west1-docker.pkg.dev:8443",
        ] {
            assert!(registry_host(host).is_err(), "{host}");
        }
    }

    #[test]
    fn repository_paths_and_references_stay_inside_the_package() {
        assert!(repository_path("p/zcd-apps/app").is_ok());
        assert!(repository_path("p/zcd-apps/nested/app").is_ok());
        for path in [
            "p/zcd-apps",
            "p//app",
            "p/../app",
            "p/zcd-apps/App",
            "p/r/a?b",
        ] {
            assert!(repository_path(path).is_err(), "{path}");
        }
        assert!(reference_text(&Reference::Tag("v1.2_rc-3".into())).is_ok());
        let long = "t".repeat(129);
        for tag in ["", ".x", "-x", "a/b", "a:b", long.as_str()] {
            assert!(
                reference_text(&Reference::Tag(tag.to_owned())).is_err(),
                "{tag}"
            );
        }
        let digest = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            reference_text(&Reference::Digest(digest.clone())),
            Ok(digest.as_str())
        );
        assert!(reference_text(&Reference::Digest("sha256:abc".into())).is_err());
        let sha512 = format!("sha512:{}", "a".repeat(64));
        assert!(reference_text(&Reference::Digest(sha512)).is_err());
    }

    #[test]
    fn digests_are_sha256_of_the_bytes() {
        assert_eq!(
            sha256_digest(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn upload_locations_must_stay_on_the_registry() {
        let root = Url::parse("https://europe-west1-docker.pkg.dev/").expect("url");
        let request =
            Url::parse("https://europe-west1-docker.pkg.dev/v2/p/r/a/blobs/uploads/").expect("url");
        let with = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(LOCATION, HeaderValue::from_str(value).expect("header"));
            headers
        };
        let relative = upload_location(
            &request,
            &with("/v2/p/r/a/blobs/uploads/u1?_state=x"),
            &root,
        )
        .expect("relative");
        assert_eq!(
            relative.as_str(),
            "https://europe-west1-docker.pkg.dev/v2/p/r/a/blobs/uploads/u1?_state=x"
        );
        for value in [
            "https://evil.example/v2/x",
            "//evil.example/v2/x",
            "http://europe-west1-docker.pkg.dev/v2/x",
            "https://user:pw@europe-west1-docker.pkg.dev/v2/x",
        ] {
            assert!(
                upload_location(&request, &with(value), &root).is_err(),
                "{value}"
            );
        }
        assert!(upload_location(&request, &HeaderMap::new(), &root).is_err());
    }

    #[test]
    fn media_types_come_from_the_header_or_the_manifest() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/vnd.oci.image.index.v1+json; charset=utf-8"),
        );
        assert_eq!(media_type(&headers, b"{}", "m"), Ok(OCI_INDEX.to_owned()));
        let body = format!(r#"{{"mediaType": "{DOCKER_MANIFEST}"}}"#);
        assert_eq!(
            media_type(&HeaderMap::new(), body.as_bytes(), "m"),
            Ok(DOCKER_MANIFEST.to_owned())
        );
        assert!(media_type(&HeaderMap::new(), b"{}", "m").is_err());
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/vnd.docker.distribution.manifest.v1+prettyjws"),
        );
        assert!(media_type(&headers, b"{}", "m").is_err());
    }
}
