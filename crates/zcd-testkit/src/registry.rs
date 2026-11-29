//! In-memory [`ImageRegistry`]: tag → digest of public images, seeded by the test; a tag that
//! was not seeded is [`PortError::NotFound`].

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use zcd_core::ports::{ImageRegistry, PortError, PublicImage};

use crate::record::{Recorder, lock, recording_api};

/// A call to [`FakeRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryCall {
    TagDigest(PublicImage),
}

/// In-memory public registry.
#[derive(Default)]
pub struct FakeRegistry {
    tags: Mutex<BTreeMap<PublicImage, String>>,
    recorder: Recorder<RegistryCall>,
}

recording_api!(FakeRegistry, RegistryCall);

impl FakeRegistry {
    /// Empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds or moves a tag (builder style).
    pub fn with_tag(self, image: PublicImage, digest: &str) -> Self {
        self.set_tag(image, digest);
        self
    }

    /// Seeds or moves a tag (a new upstream release).
    pub fn set_tag(&self, image: PublicImage, digest: &str) {
        lock(&self.tags).insert(image, digest.to_owned());
    }
}

#[async_trait]
impl ImageRegistry for FakeRegistry {
    async fn tag_digest(&self, image: &PublicImage) -> Result<String, PortError> {
        self.recorder
            .enter(RegistryCall::TagDigest(image.clone()))?;
        lock(&self.tags)
            .get(image)
            .cloned()
            .ok_or_else(|| PortError::NotFound {
                resource: image.to_string(),
            })
    }
}
