//! Image pruning right after a deploy (keep 2): Artifact Registry free storage is 0.5 GB per
//! billing account, and the repository cleanup policy runs only about once a day.
//!
//! Kept: the image the new revision runs and the one the previously serving revision ran (the
//! rollback target). When the previous image cannot be resolved (another registry, a tag that
//! moved), the newest other version is kept instead. Every other version of the app's package
//! is deleted; other packages are never touched. Failures are reported, not fatal: the deploy has
//! already switched traffic.

use std::collections::BTreeSet;

use crate::ports::{ArApi, DockerImage, PortError, RepositoryName};
use crate::reconcile::init::CLEANUP_KEEP;

/// What [`prune_images`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneReport {
    /// Digests kept, the new image first.
    pub kept: Vec<String>,
    /// Digests deleted.
    pub deleted: Vec<String>,
    /// Deletions that failed, as `digest: error`.
    pub failed: Vec<String>,
}

/// The digest an image reference pins (`...@sha256:...`), or the digest the AR image with its
/// tag (`...:<tag>`) has in `images`.
pub fn resolve_digest(image: &str, package: &str, images: &[DockerImage]) -> Option<String> {
    if let Some((_, digest)) = image.rsplit_once('@') {
        return digest.starts_with("sha256:").then(|| digest.to_owned());
    }
    let name = image.rsplit('/').next().unwrap_or(image);
    let (_, tag) = name.rsplit_once(':')?;
    images
        .iter()
        .find(|known| known.package == package && known.tags.iter().any(|t| t == tag))
        .map(|known| known.digest.clone())
}

/// Keeps at most [`CLEANUP_KEEP`] versions of `package`: `new_digest`, then `previous` (images
/// of the revisions that served before), then the newest others; deletes the rest.
pub async fn prune_images(
    ar: &dyn ArApi,
    repository: &RepositoryName,
    package: &str,
    new_digest: &str,
    previous: &[String],
) -> Result<PruneReport, PortError> {
    let images: Vec<DockerImage> = ar
        .list_images(repository)
        .await?
        .into_iter()
        .filter(|image| image.package == package)
        .collect();
    let limit = usize::try_from(CLEANUP_KEEP).unwrap_or(usize::MAX);
    let mut kept: Vec<String> = vec![new_digest.to_owned()];
    let resolved = previous
        .iter()
        .filter_map(|image| resolve_digest(image, package, &images));
    let mut newest_first = images.clone();
    newest_first.sort_by_key(|image| std::cmp::Reverse(image.uploaded_at));
    for digest in resolved.chain(newest_first.into_iter().map(|image| image.digest)) {
        if kept.len() >= limit {
            break;
        }
        // Only versions that are really in the repository count towards the limit.
        if !kept.contains(&digest) && images.iter().any(|image| image.digest == digest) {
            kept.push(digest);
        }
    }
    let mut report = PruneReport {
        kept,
        ..PruneReport::default()
    };
    let doomed: BTreeSet<String> = images
        .into_iter()
        .map(|image| image.digest)
        .filter(|digest| !report.kept.contains(digest))
        .collect();
    for digest in doomed {
        match ar.delete_image(repository, package, &digest).await {
            // Already gone (another deploy or the cleanup policy): nothing left to do.
            Ok(()) | Err(PortError::NotFound { .. }) => report.deleted.push(digest),
            Err(err) => report.failed.push(format!("{digest}: {err}")),
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    fn image(package: &str, digest: &str, tags: &[&str], age: u64) -> DockerImage {
        DockerImage {
            package: package.into(),
            digest: digest.into(),
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            size_bytes: 1,
            uploaded_at: UNIX_EPOCH + Duration::from_secs(age),
        }
    }

    #[test]
    fn digests_come_from_the_reference_or_the_tag() {
        let images = [
            image("blog", "sha256:aa", &["r1"], 1),
            image("api", "sha256:bb", &["r1"], 1),
        ];
        let host = "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps";
        assert_eq!(
            resolve_digest(&format!("{host}/blog@sha256:cc"), "blog", &images).as_deref(),
            Some("sha256:cc")
        );
        assert_eq!(
            resolve_digest(&format!("{host}/blog:r1"), "blog", &images).as_deref(),
            Some("sha256:aa")
        );
        assert_eq!(
            resolve_digest(&format!("{host}/blog:r2"), "blog", &images),
            None
        );
        assert_eq!(resolve_digest("localhost:5000/blog", "blog", &images), None);
    }
}
