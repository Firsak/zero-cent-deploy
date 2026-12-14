//! Copying an image between projects by digest: a single image and an index of two platforms
//! over the registry API (children first, blobs mounted or copied), idempotence, digest checks
//! on both sides, and the `imagetools create` fallback when the registry API refuses.

use async_trait::async_trait;
use zcd_core::ports::{
    MountOutcome, OciRegistryApi, OciRepo, PortError, ProjectId, RawManifest, Reference,
    RepositoryName,
};
use zcd_core::reconcile::graduate::image_copy::{
    CopyPath, FALLBACK_WARNING, ImageCopyError, copy_image, copy_needed, oci_repo, pinned,
};
use zcd_testkit::{FakeOci, OciCall, block_on};

fn source() -> OciRepo {
    OciRepo {
        host: "europe-west1-docker.pkg.dev".into(),
        path: "zcd-blog-4f2a1c/zcd-apps/blog".into(),
    }
}

fn target() -> OciRepo {
    OciRepo {
        host: "europe-west1-docker.pkg.dev".into(),
        path: "zcd-blog-9e01aa/zcd-apps/blog".into(),
    }
}

fn puts(oci: &FakeOci) -> Vec<Reference> {
    oci.calls()
        .into_iter()
        .filter_map(|call| match call {
            OciCall::PutManifest { reference, .. } => Some(reference),
            _ => None,
        })
        .collect()
}

#[test]
fn the_repository_of_a_package_is_its_registry_host_and_path() {
    let repository = RepositoryName {
        project: ProjectId::parse("zcd-blog-9e01aa").expect("project"),
        location: "europe-west1".into(),
        repository: "zcd-apps".into(),
    };
    assert_eq!(oci_repo(&repository, "blog"), target());
    assert_eq!(
        pinned(&target(), "sha256:00"),
        "europe-west1-docker.pkg.dev/zcd-blog-9e01aa/zcd-apps/blog@sha256:00"
    );
}

#[test]
fn a_single_image_keeps_its_digest_and_the_second_copy_sends_nothing() {
    let oci = FakeOci::new();
    let digest = oci.put_image(&source(), "r7", &["base layer", "app layer"]);
    assert!(block_on(copy_needed(&oci, &target(), &digest)).expect("head"));

    let copied =
        block_on(copy_image(&oci, &oci, &source(), &digest, &target(), "r7")).expect("copy");
    assert_eq!(copied.path, CopyPath::Registry);
    assert_eq!(copied.image, pinned(&target(), &digest));
    assert_eq!(copied.manifests_put, 1);
    assert_eq!(copied.blobs_mounted, 3, "config and two layers");
    assert_eq!(copied.blobs_copied, 0);
    assert!(copied.warnings.is_empty());
    assert!(oci.has_manifest(&target(), &digest));
    assert_eq!(oci.tag_digest(&target(), "r7"), Some(digest.clone()));
    assert_eq!(puts(&oci), vec![Reference::Tag("r7".into())]);
    // The last call checks the source digest in the target.
    assert_eq!(
        oci.calls().last(),
        Some(&OciCall::HeadManifest {
            repo: target(),
            reference: Reference::Digest(digest.clone()),
        })
    );

    assert!(!block_on(copy_needed(&oci, &target(), &digest)).expect("head"));
    oci.clear_calls();
    let again =
        block_on(copy_image(&oci, &oci, &source(), &digest, &target(), "r7")).expect("copy again");
    assert_eq!(again.path, CopyPath::AlreadyThere);
    assert_eq!(again.image, copied.image);
    assert_eq!(oci.calls().len(), 1, "one HEAD and nothing else");
}

#[test]
fn an_index_of_two_platforms_puts_its_children_first() {
    let oci = FakeOci::new();
    let (index, children) = oci.put_index(
        &source(),
        "r8",
        &[
            ("amd64", &["amd64 layer"][..]),
            ("arm64", &["arm64 layer"][..]),
        ],
    );
    let copied =
        block_on(copy_image(&oci, &oci, &source(), &index, &target(), "r8")).expect("copy");
    assert_eq!(copied.path, CopyPath::Registry);
    assert_eq!(copied.manifests_put, 3);
    assert_eq!(copied.blobs_mounted, 4);
    assert!(oci.has_manifest(&target(), &index));
    for child in &children {
        assert!(oci.has_manifest(&target(), child));
    }
    assert_eq!(oci.tag_digest(&target(), "r8"), Some(index.clone()));
    assert_eq!(
        puts(&oci),
        vec![
            Reference::Digest(children[0].clone()),
            Reference::Digest(children[1].clone()),
            Reference::Tag("r8".into()),
        ]
    );
}

#[test]
fn a_child_already_in_the_target_is_not_sent_again() {
    let oci = FakeOci::new();
    let (index, children) = oci.put_index(
        &source(),
        "r8",
        &[
            ("amd64", &["amd64 layer"][..]),
            ("arm64", &["arm64 layer"][..]),
        ],
    );
    // An earlier copy of the amd64 image alone.
    block_on(copy_image(
        &oci,
        &oci,
        &source(),
        &children[0],
        &target(),
        "amd64",
    ))
    .expect("child copy");
    oci.clear_calls();
    let copied =
        block_on(copy_image(&oci, &oci, &source(), &index, &target(), "r8")).expect("copy");
    assert_eq!(copied.manifests_put, 2, "the arm64 child and the index");
    assert_eq!(copied.blobs_mounted, 2, "the arm64 config and layer");
    assert!(!oci.calls().iter().any(|call| matches!(
        call,
        OciCall::GetManifest { reference: Reference::Digest(d), .. } if d == &children[0]
    )));
}

#[test]
fn a_refused_mount_copies_the_blobs() {
    let oci = FakeOci::new();
    let digest = oci.put_image(&source(), "r7", &["base layer", "app layer"]);
    oci.refuse_mount();
    let copied =
        block_on(copy_image(&oci, &oci, &source(), &digest, &target(), "r7")).expect("copy");
    assert_eq!(copied.path, CopyPath::Registry);
    assert_eq!(copied.blobs_mounted, 0);
    assert_eq!(copied.blobs_copied, 3);
    let copies = oci
        .calls()
        .into_iter()
        .filter(|call| matches!(call, OciCall::CopyBlob { .. }))
        .count();
    assert_eq!(copies, 3);
    assert!(oci.has_manifest(&target(), &digest));
}

#[test]
fn a_refused_registry_api_falls_back_to_imagetools_with_a_warning() {
    let oci = FakeOci::new();
    let digest = oci.put_image(&source(), "r7", &["base layer", "app layer"]);
    oci.refuse_api();
    assert!(
        block_on(copy_needed(&oci, &target(), &digest)).expect("a refused read is to do"),
        "the plan lists the copy"
    );
    let copied = block_on(copy_image(&oci, &oci, &source(), &digest, &target(), "r7"))
        .expect("fallback copy");
    assert_eq!(copied.path, CopyPath::Imagetools);
    assert_eq!(copied.warnings, vec![FALLBACK_WARNING.to_owned()]);
    // The deploy pins the source digest, which the target holds; the tag has another one.
    assert_eq!(copied.image, pinned(&target(), &digest));
    assert!(oci.has_manifest(&target(), &digest));
    assert_ne!(oci.tag_digest(&target(), "r7"), Some(digest.clone()));
    assert!(oci.calls().contains(&OciCall::ImagetoolsCreate {
        source_at_digest: pinned(&source(), &digest),
        target_tag: format!("{}/{}:r7", target().host, target().path),
    }));
}

#[test]
fn other_registry_errors_do_not_fall_back() {
    let oci = FakeOci::new();
    let digest = oci.put_image(&source(), "r7", &["layer"]);
    oci.fail_next(
        |call| matches!(call, OciCall::MountBlob { .. }),
        PortError::Unavailable {
            message: "503".into(),
        },
    );
    let err = block_on(copy_image(&oci, &oci, &source(), &digest, &target(), "r7"))
        .expect_err("unavailable");
    assert!(matches!(
        err,
        ImageCopyError::Port(PortError::Unavailable { .. })
    ));
    assert!(
        !oci.calls()
            .iter()
            .any(|call| matches!(call, OciCall::ImagetoolsCreate { .. }))
    );
}

#[test]
fn a_bad_digest_sends_nothing() {
    let oci = FakeOci::new();
    let err = block_on(copy_image(&oci, &oci, &source(), "latest", &target(), "r7"))
        .expect_err("not a digest");
    assert!(matches!(err, ImageCopyError::BadDigest(_)));
    assert!(oci.calls().is_empty());
}

#[test]
fn a_missing_source_image_is_an_error() {
    let oci = FakeOci::new();
    let digest = format!("sha256:{}", "ab".repeat(32));
    let err = block_on(copy_image(&oci, &oci, &source(), &digest, &target(), "r7"))
        .expect_err("no such image");
    assert!(matches!(
        err,
        ImageCopyError::Port(PortError::NotFound { .. })
    ));
}

/// What [`Tampering`] changes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tamper {
    /// The source serves other bytes than its digest.
    SourceBytes,
    /// The target reports another digest for the uploaded bytes.
    StoredDigest,
    /// The target never finds the copied digest.
    HeadMisses,
}

/// A registry that misbehaves in one way, over a [`FakeOci`].
struct Tampering<'a> {
    inner: &'a FakeOci,
    tamper: Tamper,
}

#[async_trait]
impl OciRegistryApi for Tampering<'_> {
    async fn head_manifest(
        &self,
        repo: &OciRepo,
        reference: &Reference,
    ) -> Result<Option<String>, PortError> {
        if self.tamper == Tamper::HeadMisses {
            return Ok(None);
        }
        self.inner.head_manifest(repo, reference).await
    }

    async fn get_manifest(
        &self,
        repo: &OciRepo,
        reference: &Reference,
    ) -> Result<RawManifest, PortError> {
        let mut manifest = self.inner.get_manifest(repo, reference).await?;
        if self.tamper == Tamper::SourceBytes {
            manifest.bytes.push(b'\n');
        }
        Ok(manifest)
    }

    async fn put_manifest(
        &self,
        repo: &OciRepo,
        reference: &Reference,
        manifest: &RawManifest,
    ) -> Result<String, PortError> {
        let digest = self.inner.put_manifest(repo, reference, manifest).await?;
        if self.tamper == Tamper::StoredDigest {
            return Ok(format!("sha256:{}", "cd".repeat(32)));
        }
        Ok(digest)
    }

    async fn head_blob(&self, repo: &OciRepo, digest: &str) -> Result<bool, PortError> {
        self.inner.head_blob(repo, digest).await
    }

    async fn mount_blob(
        &self,
        from: &OciRepo,
        to: &OciRepo,
        digest: &str,
    ) -> Result<MountOutcome, PortError> {
        self.inner.mount_blob(from, to, digest).await
    }

    async fn copy_blob(&self, from: &OciRepo, to: &OciRepo, digest: &str) -> Result<(), PortError> {
        self.inner.copy_blob(from, to, digest).await
    }
}

#[test]
fn source_bytes_of_another_digest_are_refused_before_any_upload() {
    let oci = FakeOci::new();
    let digest = oci.put_image(&source(), "r7", &["layer"]);
    let registry = Tampering {
        inner: &oci,
        tamper: Tamper::SourceBytes,
    };
    let err = block_on(copy_image(
        &registry,
        &oci,
        &source(),
        &digest,
        &target(),
        "r7",
    ))
    .expect_err("digest differs");
    let ImageCopyError::DigestMismatch { expected, .. } = err else {
        panic!("expected a digest mismatch, got {err:?}");
    };
    assert_eq!(expected, digest);
    assert!(puts(&oci).is_empty());
    assert!(
        !oci.calls()
            .iter()
            .any(|call| matches!(call, OciCall::ImagetoolsCreate { .. }))
    );
}

#[test]
fn a_target_digest_that_differs_is_an_error() {
    let oci = FakeOci::new();
    let digest = oci.put_image(&source(), "r7", &["layer"]);
    let registry = Tampering {
        inner: &oci,
        tamper: Tamper::StoredDigest,
    };
    let err = block_on(copy_image(
        &registry,
        &oci,
        &source(),
        &digest,
        &target(),
        "r7",
    ))
    .expect_err("digest differs");
    assert!(matches!(err, ImageCopyError::DigestMismatch { .. }));
}

#[test]
fn a_copy_the_target_does_not_find_is_an_error() {
    let oci = FakeOci::new();
    let digest = oci.put_image(&source(), "r7", &["layer"]);
    let registry = Tampering {
        inner: &oci,
        tamper: Tamper::HeadMisses,
    };
    let err = block_on(copy_image(
        &registry,
        &oci,
        &source(),
        &digest,
        &target(),
        "r7",
    ))
    .expect_err("missing");
    assert!(matches!(err, ImageCopyError::Missing { .. }));
}
