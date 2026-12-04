//! `RunRest` revision reads (deploy candidate) and the `cpuIdle` field of the
//! template summary (`audit`). Synthetic fixtures hand-built from the Cloud Run Admin v2
//! REST reference (`Revision`, `conditions[]`): assumed shapes, no live revision recorded yet.

mod common;

use std::time::{Duration, UNIX_EPOCH};

use wiremock::Mock;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use zcd_core::ports::{PortError, RevisionName, RevisionReadiness, RunApi, ServiceName};

use common::*;

const BLOG: &str = "/v2/projects/zcd-home-4f2a1c/locations/europe-west1/services/blog";

fn blog() -> ServiceName {
    ServiceName {
        project: home(),
        region: "europe-west1".into(),
        service: "blog".into(),
    }
}

fn revision(name: &str) -> RevisionName {
    RevisionName {
        service: blog(),
        revision: name.into(),
    }
}

#[tokio::test]
async fn a_ready_candidate_reports_its_metric_labels() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{BLOG}/revisions/blog-00002-cand")))
        .respond_with(replay_synthetic("run_revision_get_ready.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let found = run(&h)
        .get_revision(&revision("blog-00002-cand"))
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(found.name, revision("blog-00002-cand"));
    assert_eq!(found.readiness, RevisionReadiness::Ready);
    for label in ["zcd-image-mb", "zcd-build-s", "zcd-cold-ms", "zcd-peak-mib"] {
        assert!(found.labels.contains_key(label), "{label}");
    }
    assert_eq!(found.labels["zcd-cold-ms"], "812");
    // The env a serving revision reads at instance start (app secrets pinned by number).
    assert_eq!(found.env.len(), 4);
    assert_eq!(
        found.env[0].value,
        zcd_core::ports::EnvValue::Literal("prod".into())
    );
    assert_eq!(
        found.env[1].value,
        zcd_core::ports::EnvValue::Secret {
            secret: zcd_core::ports::SecretName {
                project: zcd_core::ports::ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                secret: "zcd-blog-API_KEY".into(),
            },
            version: "3".into(),
        }
    );
    // The shape Cloud Run returns for a database URL zcd attached (seen live): the project ID
    // form with the `latest` alias.
    assert_eq!(
        found.env[2].value,
        zcd_core::ports::EnvValue::Secret {
            secret: zcd_core::ports::SecretName {
                project: zcd_core::ports::ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                secret: "zcd-blog-database-url".into(),
            },
            version: "latest".into(),
        }
    );
    // The project number form (`gcloud` may write it) is kept as such, not refused.
    assert_eq!(
        found.env[3].value,
        zcd_core::ports::EnvValue::SecretByProjectNumber {
            project_number: "123456789012".into(),
            secret: "zcd-blog-OTHER_KEY".into(),
            version: "2".into(),
        }
    );
    assert!(
        found
            .image
            .as_deref()
            .is_some_and(|image| image.ends_with(&format!("@sha256:{}", "c".repeat(64))))
    );
    assert_eq!(
        found.created_at,
        Some(UNIX_EPOCH + Duration::new(1_794_387_605, 123_456_000))
    );
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn a_broken_candidate_is_failed_with_the_condition_message_and_missing_is_none() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{BLOG}/revisions/blog-00003-bad")))
        .respond_with(replay_synthetic("run_revision_get_failed.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{BLOG}/revisions/blog-00009-gone")))
        .respond_with(replay_synthetic("error_404.json"))
        .mount(&h.server)
        .await;
    let api = run(&h);
    let failed = api
        .get_revision(&revision("blog-00003-bad"))
        .await
        .expect("read")
        .expect("exists");
    assert!(
        matches!(&failed.readiness, RevisionReadiness::Failed { message } if message.contains("failed to start")),
        "{:?}",
        failed.readiness
    );
    assert_eq!(
        api.get_revision(&revision("blog-00009-gone")).await,
        Ok(None)
    );
    // A name that would leave the path is refused before any request.
    assert!(matches!(
        api.get_revision(&revision("../x")).await,
        Err(PortError::InvalidArgument { .. })
    ));
}

#[tokio::test]
async fn revisions_are_listed_across_pages_newest_first() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{BLOG}/revisions")))
        .and(query_param_is_missing("pageToken"))
        .respond_with(replay_synthetic("run_revisions_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{BLOG}/revisions")))
        .and(query_param("pageToken", "rev-page-2"))
        .respond_with(replay_synthetic("run_revisions_list_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let listed = run(&h).list_revisions(&blog()).await.expect("listed");
    let names: Vec<&str> = listed
        .iter()
        .map(|revision| revision.name.revision.as_str())
        .collect();
    assert_eq!(
        names,
        ["blog-00004-new", "blog-00002-cand", "blog-00001-old"]
    );
    // A revision still reconciling is neither ready nor failed.
    assert_eq!(listed[0].readiness, RevisionReadiness::Pending);
    h.server.verify().await;
}

#[tokio::test]
async fn a_revision_of_another_service_fails_closed() {
    let h = Harness::start().await;
    let mut body = synthetic_body("run_revision_get_ready.json");
    body["name"] = "projects/zcd-home-4f2a1c/locations/europe-west1/services/other/revisions/\
                    blog-00002-cand"
        .into();
    Mock::given(method("GET"))
        .and(path(format!("{BLOG}/revisions/blog-00002-cand")))
        .respond_with(json(200, body))
        .mount(&h.server)
        .await;
    assert!(matches!(
        run(&h).get_revision(&revision("blog-00002-cand")).await,
        Err(PortError::Unsupported { .. })
    ));
}

#[tokio::test]
async fn template_summary_reports_cpu_idle() {
    let h = Harness::start().await;
    let mut always_on = recorded_body("run_services_get.json");
    always_on["template"]["containers"][0]["resources"]["cpuIdle"] = false.into();
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(json(200, always_on))
        .mount(&h.server)
        .await;
    let summary = run(&h)
        .template_summary(&service_name())
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(summary.cpu_idle, Some(false));
}

/// Discovery document, `ResourceRequirements.cpuIdle`: "if ResourceRequirements is set, the
/// caller must explicitly set this field to true to preserve the default behavior". Set
/// resources without it are CPU always allocated; no resources at all is the default.
#[tokio::test]
async fn template_summary_reads_resources_without_cpu_idle_as_cpu_always_allocated() {
    let recorded = recorded_body("run_services_get.json");
    let mut without_idle = recorded.clone();
    without_idle["template"]["containers"][0]["resources"]
        .as_object_mut()
        .expect("resources")
        .remove("cpuIdle");
    let mut without_resources = recorded.clone();
    without_resources["template"]["containers"][0]
        .as_object_mut()
        .expect("container")
        .remove("resources");
    for (body, want) in [
        (recorded, Some(true)),
        (without_idle, Some(false)),
        (without_resources, None),
    ] {
        let h = Harness::start().await;
        Mock::given(method("GET"))
            .and(path(SERVICE_PATH))
            .respond_with(json(200, body))
            .mount(&h.server)
            .await;
        let summary = run(&h)
            .template_summary(&service_name())
            .await
            .expect("read")
            .expect("exists");
        assert_eq!(summary.cpu_idle, want);
    }
}
