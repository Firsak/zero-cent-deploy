//! Public container registries (read only): the digest a public image tag points at.
//!
//! `zcd postgres init` copies the official Postgres image into the project's Artifact Registry
//! (the database VM has no internet access, only Private Google Access). The tag is resolved to
//! its digest when the plan is made, and the plan pins that digest: the copy builds
//! `FROM <image>@<digest>`, never from the moving tag.

use std::fmt;

use async_trait::async_trait;

use super::PortError;

/// An image on a public registry: `docker.io/library/postgres:17-alpine`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicImage {
    /// Registry host as written in image references (`docker.io`).
    pub registry: String,
    /// Repository path (`library/postgres`).
    pub repository: String,
    pub tag: String,
}

impl fmt::Display for PublicImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}:{}", self.registry, self.repository, self.tag)
    }
}

/// Reads tags of public images anonymously.
#[async_trait]
pub trait ImageRegistry: Send + Sync {
    /// The digest (`sha256:` + 64 hex) of the manifest (an image index for a multi-platform
    /// image) that `image`'s tag points at now. [`PortError::NotFound`] for a missing tag.
    async fn tag_digest(&self, image: &PublicImage) -> Result<String, PortError>;
}

/// `true` for `sha256:` followed by 64 lowercase hex digits.
pub fn is_image_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn images_print_like_docker_references_and_digests_are_checked() {
        let image = PublicImage {
            registry: "docker.io".into(),
            repository: "library/postgres".into(),
            tag: "17-alpine".into(),
        };
        assert_eq!(image.to_string(), "docker.io/library/postgres:17-alpine");
        assert!(is_image_digest(&format!("sha256:{}", "a1".repeat(32))));
        assert!(!is_image_digest(&format!("sha256:{}", "AB".repeat(32))));
        assert!(!is_image_digest("sha256:abc"));
        assert!(!is_image_digest(&"a1".repeat(32)));
    }
}
