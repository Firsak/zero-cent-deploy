//! `RunRest` revision reads (deploy candidate) and the `cpuIdle` field of the
//! template summary (`audit`). Synthetic fixtures hand-built from the Cloud Run Admin v2
//! REST reference (`Revision`, `conditions[]`): assumed shapes, no live revision recorded yet.
//! The containers of a revision are told apart by name (app, maintenance filter, unknown).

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

/// A revision behind the maintenance filter, the filter listed first (the ingress container
/// need not be first, verified live): the app is found by name, the filter is a sidecar.
#[tokio::test]
async fn a_revision_behind_the_filter_reads_the_app_by_name() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{BLOG}/revisions/blog-00005-mnt")))
        .respond_with(replay_synthetic("run_revision_get_maintenance.json"))
        .mount(&h.server)
        .await;
    let found = run(&h)
        .get_revision(&revision("blog-00005-mnt"))
        .await
        .expect("read")
        .expect("exists");
    assert!(
        found
            .image
            .as_deref()
            .is_some_and(|image| image.contains("/zcd-apps/blog@sha256:"))
    );
    let names: Vec<&str> = found.env.iter().map(|var| var.name.as_str()).collect();
    assert_eq!(names, ["ZCD_MAINTENANCE", "API_KEY", "PORT"]);
    assert_eq!(found.sidecars, [zcd_core::ports::FILTER_CONTAINER]);
    assert!(found.unexpected_containers.is_empty());
}

/// Old revisions name no container: the only one is the app. A second unknown container is
/// reported (by position when unnamed); among several, the one named `app` is the app.
#[tokio::test]
async fn revision_containers_are_told_apart_by_name() {
    let old = synthetic_body("run_revision_get_ready.json");
    let mut extra = old.clone();
    extra["containers"]
        .as_array_mut()
        .expect("containers")
        .push(serde_json::json!({"image": "busybox"}));
    let mut named = synthetic_body("run_revision_get_maintenance.json");
    named["containers"]
        .as_array_mut()
        .expect("containers")
        .insert(0, serde_json::json!({"name": "proxy", "image": "nginx"}));
    for (body, app_image, unexpected) in [
        (old, "/zcd-apps/blog@sha256:", Vec::<&str>::new()),
        (extra, "/zcd-apps/blog@sha256:", vec!["#1"]),
        (named, "/zcd-apps/blog@sha256:", vec!["proxy"]),
    ] {
        let h = Harness::start().await;
        Mock::given(method("GET"))
            .and(path(format!("{BLOG}/revisions/blog-00002-cand")))
            .respond_with(json(200, {
                let mut body = body;
                body["name"] = "projects/zcd-home-4f2a1c/locations/europe-west1/services/blog/\
                                revisions/blog-00002-cand"
                    .into();
                body
            }))
            .mount(&h.server)
            .await;
        let found = run(&h)
            .get_revision(&revision("blog-00002-cand"))
            .await
            .expect("read")
            .expect("exists");
        assert!(
            found
                .image
                .as_deref()
                .is_some_and(|image| image.contains(app_image)),
            "{:?}",
            found.image
        );
        assert_eq!(found.unexpected_containers, unexpected);
    }
}
