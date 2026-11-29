//! In-memory [`ImageBuilder`] / [`AppImageBuilder`]: records builds and, when linked to a
//! [`FakeAr`], "pushes" the image there so [`zcd_core::ports::ArApi::tag_digest`] finds it (the
//! second `zcd init` sees the tag and builds nothing; deploy prune sees every pushed
//! version). Plus [`FakeLocalSmoke`] for the local container measurements.

use std::collections::BTreeMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::ports::{
    AppBuild, AppImageBuilder, BuildContext, DockerImage, DockerImageRef, ImageBuilder, LocalSmoke,
    LocalSmokeResult, LocalSmokeSpec, PortError,
};

use crate::ar::FakeAr;
use crate::record::{Recorder, lock, recording_api};

/// Size of an app image the fake pushes unless told otherwise (48 MiB).
const DEFAULT_APP_IMAGE_BYTES: u64 = 48 * 1024 * 1024;

/// A call to [`FakeImageBuilder`] (file paths only, not their content).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageBuilderCall {
    BuildAndPush {
        files: Vec<String>,
        platform: String,
        image: DockerImageRef,
    },
    /// [`AppImageBuilder::build_app`].
    BuildApp(AppBuild),
}

/// In-memory image builder. The digest is a deterministic function of the context (kill-switch
/// builds) or of the build spec (app builds), so the same input gives the same digest (not a
/// real sha256 of an image).
#[derive(Default)]
pub struct FakeImageBuilder {
    registry: Option<Arc<FakeAr>>,
    app_image_bytes: Mutex<Option<u64>>,
    recorder: Recorder<ImageBuilderCall>,
}

recording_api!(FakeImageBuilder, ImageBuilderCall);

impl FakeImageBuilder {
    /// Builder that pushes nowhere.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder that pushes into `registry` (the repository must exist there).
    pub fn pushing_to(registry: Arc<FakeAr>) -> Self {
        Self {
            registry: Some(registry),
            app_image_bytes: Mutex::new(None),
            recorder: Recorder::default(),
        }
    }

    /// Size of the app images pushed from now on (default 48 MiB).
    pub fn set_app_image_bytes(&self, bytes: u64) {
        *lock(&self.app_image_bytes) = Some(bytes);
    }
}

/// `sha256:` + 64 hex digits derived from an app build spec (the flag `no_cache` does not
/// change the image).
fn app_digest(build: &AppBuild) -> String {
    let mut digest = String::from("sha256:");
    for salt in 0u8..4 {
        let mut hasher = DefaultHasher::new();
        salt.hash(&mut hasher);
        build.context_dir.hash(&mut hasher);
        build.dockerfile.hash(&mut hasher);
        build.build_args.hash(&mut hasher);
        build.image.hash(&mut hasher);
        digest.push_str(&format!("{:016x}", hasher.finish()));
    }
    digest
}

/// `sha256:` + 64 hex digits derived from the context.
fn fake_digest(context: &BuildContext) -> String {
    let mut digest = String::from("sha256:");
    for salt in 0u8..4 {
        let mut hasher = DefaultHasher::new();
        salt.hash(&mut hasher);
        context.platform().hash(&mut hasher);
        for file in context.files() {
            file.path.hash(&mut hasher);
            file.bytes.hash(&mut hasher);
        }
        digest.push_str(&format!("{:016x}", hasher.finish()));
    }
    digest
}

#[async_trait]
impl ImageBuilder for FakeImageBuilder {
    async fn build_and_push(
        &self,
        context: &BuildContext,
        image: &DockerImageRef,
    ) -> Result<String, PortError> {
        self.recorder.enter(ImageBuilderCall::BuildAndPush {
            files: context.files().iter().map(|f| f.path.clone()).collect(),
            platform: context.platform().to_owned(),
            image: image.clone(),
        })?;
        let digest = fake_digest(context);
        if let Some(registry) = &self.registry {
            registry.push_tagged(
                &image.repository,
                DockerImage {
                    package: image.package.clone(),
                    digest: digest.clone(),
                    tags: vec![image.tag.clone()],
                    size_bytes: context.files().iter().map(|f| f.bytes.len() as u64).sum(),
                    uploaded_at: UNIX_EPOCH,
                },
            )?;
        }
        Ok(digest)
    }
}

#[async_trait]
impl AppImageBuilder for FakeImageBuilder {
    async fn build_app(&self, build: &AppBuild) -> Result<String, PortError> {
        self.recorder
            .enter(ImageBuilderCall::BuildApp(build.clone()))?;
        let digest = app_digest(build);
        if let Some(registry) = &self.registry {
            let size_bytes = lock(&self.app_image_bytes).unwrap_or(DEFAULT_APP_IMAGE_BYTES);
            registry.push_tagged(
                &build.image.repository,
                DockerImage {
                    package: build.image.package.clone(),
                    digest: digest.clone(),
                    tags: vec![build.image.tag.clone()],
                    size_bytes,
                    uploaded_at: UNIX_EPOCH,
                },
            )?;
        }
        Ok(digest)
    }
}

/// A call to [`FakeLocalSmoke`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalSmokeCall {
    Smoke(LocalSmokeSpec),
}

/// In-memory local smoke run: a result per image set by the test, otherwise 800 ms to the first
/// 200 and 40 MiB peak memory.
#[derive(Default)]
pub struct FakeLocalSmoke {
    results: Mutex<BTreeMap<String, Result<LocalSmokeResult, PortError>>>,
    recorder: Recorder<LocalSmokeCall>,
}

recording_api!(FakeLocalSmoke, LocalSmokeCall);

impl FakeLocalSmoke {
    /// Fake with the default measurements.
    pub fn new() -> Self {
        Self::default()
    }

    /// What every later smoke run of `image` reports, e.g. a [`PortError::FailedPrecondition`]
    /// for a broken image that never answers 200.
    pub fn set_result(&self, image: &str, result: Result<LocalSmokeResult, PortError>) {
        lock(&self.results).insert(image.to_owned(), result);
    }
}

#[async_trait]
impl LocalSmoke for FakeLocalSmoke {
    async fn smoke(&self, spec: &LocalSmokeSpec) -> Result<LocalSmokeResult, PortError> {
        self.recorder.enter(LocalSmokeCall::Smoke(spec.clone()))?;
        lock(&self.results)
            .get(&spec.image)
            .cloned()
            .unwrap_or(Ok(LocalSmokeResult {
                cold_start: Duration::from_millis(800),
                peak_memory_bytes: 40 * 1024 * 1024,
            }))
    }
}
