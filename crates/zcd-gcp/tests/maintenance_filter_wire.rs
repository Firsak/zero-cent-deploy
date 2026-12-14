//! The revisions the maintenance filter's builders describe, as the Cloud Run adapter sends them:
//! with the filter both containers are request-billed and the filter takes the requests after the
//! app; without it the app is the single container again.

mod common;

use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::matchers::{method, path, query_param};
use zcd_core::ports::{
    EnvValue, EnvVar, FILTER_CONTAINER, Labels, RevisionTemplate, RunApi, ServiceName,
    ServiceScalingWrite,
};
use zcd_core::reconcile::graduate::filter::{
    filter_sidecar, page_volume, with_filter, without_filter,
};

use common::*;

const BLOG_PATH: &str = "/v2/projects/zcd-home-4f2a1c/locations/europe-west1/services/blog";

fn blog() -> ServiceName {
    ServiceName {
        project: home(),
        region: "europe-west1".into(),
        service: "blog".into(),
    }
}

fn app(port: u16) -> RevisionTemplate {
    RevisionTemplate {
        revision: Some("blog-00006-mnt".into()),
        image: format!(
            "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog@sha256:{}",
            "a".repeat(64)
        ),
        port,
        memory: "512Mi".into(),
        cpu: 1,
        min_instances: 0,
        max_instances: 3,
        concurrency: None,
        request_timeout: None,
        service_account: "zcd-run-blog@zcd-home-4f2a1c.iam.gserviceaccount.com".into(),
        env: vec![EnvVar {
            name: "APP_MODE".into(),
            value: EnvValue::Literal("prod".into()),
        }],
        labels: Labels::new(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    }
}

async fn patch_body(template: &RevisionTemplate) -> Value {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(BLOG_PATH))
        .respond_with(replay_synthetic("run_services_get_maintenance.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(BLOG_PATH))
        .and(query_param("updateMask", "template,scaling"))
        .respond_with(json(200, done_run_operation()))
        .expect(1)
        .mount(&h.server)
        .await;
    run(&h)
        .update_template(&blog(), template, &[], ServiceScalingWrite::Reset)
        .await
        .expect("deploy");
    h.server.verify().await;
    let requests = h.requests().await;
    requests
        .iter()
        .find(|r| r.method.as_str() == "PATCH")
        .expect("a PATCH")
        .body_json()
        .expect("JSON body")
}

#[tokio::test]
async fn filtered_revision_is_request_billed_in_both_containers() {
    let image = format!(
        "us-central1-docker.pkg.dev/zcd-home-4f2a1c/zcd-system/maintenance@sha256:{}",
        "d".repeat(64)
    );
    let allow = vec!["POST /api/search".to_owned()];
    let sidecar =
        filter_sidecar(&image, 3000, &allow, Some(page_volume(&home(), "2"))).expect("sidecar");
    let filtered = with_filter(&app(3000), sidecar).expect("with");
    let body = patch_body(&filtered).await;
    let containers = body["template"]["containers"]
        .as_array()
        .expect("containers");
    assert_eq!(containers.len(), 2);
    for container in containers {
        assert_eq!(container["resources"]["cpuIdle"], true, "{container}");
    }
    let (app, filter) = (&containers[0], &containers[1]);
    assert_eq!(app["name"], "app");
    assert!(app.get("ports").is_none(), "{app}");
    assert_eq!(app["startupProbe"]["tcpSocket"]["port"], 3000);
    let app_env = app["env"].as_array().expect("env");
    assert!(app_env.contains(&json!({"name": "ZCD_MAINTENANCE", "value": "1"})));
    assert!(app_env.contains(&json!({"name": "PORT", "value": "3000"})));
    assert_eq!(filter["name"], FILTER_CONTAINER);
    assert_eq!(filter["image"], image);
    assert_eq!(filter["ports"], json!([{"containerPort": 8080}]));
    assert_eq!(filter["dependsOn"], json!(["app"]));
    assert_eq!(
        filter["env"],
        json!([
            {"name": "ZCD_FILTER_PORT", "value": "8080"},
            {"name": "ZCD_APP_PORT", "value": "3000"},
            {"name": "ZCD_MAINTENANCE_ALLOW", "value": "POST /api/search"},
        ])
    );
    assert_eq!(
        filter["volumeMounts"][0]["mountPath"],
        json!("/zcd/page"),
        "{filter}"
    );
    assert_eq!(
        body["template"]["volumes"][0]["secret"],
        json!({
            "secret": "projects/zcd-home-4f2a1c/secrets/zcd-maint-page",
            "items": [{"path": "page.html", "version": "2"}],
        })
    );

    // Without the filter: one container that takes the requests, no PORT, no volume.
    let body = patch_body(&without_filter(&filtered)).await;
    let containers = body["template"]["containers"]
        .as_array()
        .expect("containers");
    assert_eq!(containers.len(), 1);
    let app = &containers[0];
    assert_eq!(app["ports"], json!([{"containerPort": 3000}]));
    assert_eq!(app["resources"]["cpuIdle"], true);
    assert_eq!(
        app["env"],
        json!([{"name": "APP_MODE", "value": "prod"}]),
        "{app}"
    );
    assert!(body["template"].get("volumes").is_none(), "{body}");
}
