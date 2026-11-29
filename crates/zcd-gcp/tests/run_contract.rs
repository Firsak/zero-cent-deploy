//! `RunRest` against recorded Cloud Run v2 responses: parsing, update masks, the
//! "template patches never carry ingress" rule and label read-modify-write.

mod common;

use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::matchers::{body_json, method, path, query_param, query_param_is_missing};
use zcd_core::ports::{
    EnvValue, EnvVar, Ingress, Labels, NewService, Principal, RevisionTemplate, RunApi,
    ServiceScaling, TrafficRevision, TrafficStatus, TrafficTarget,
};
use zcd_gcp::labels::{LabelPatch, merge_service_labels};

use common::*;

fn labels(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn template() -> RevisionTemplate {
    RevisionTemplate {
        revision: Some("zcd-s4-us-00004-new".into()),
        image: "us-central1-docker.pkg.dev/zcd-spike-1a2b3c/zcd-spike/probe:v2".into(),
        port: 8080,
        memory: "256Mi".into(),
        cpu: 1,
        min_instances: 0,
        max_instances: 2,
        concurrency: None,
        request_timeout: None,
        service_account: "zcd-run@zcd-spike-1a2b3c.iam.gserviceaccount.com".into(),
        env: vec![EnvVar {
            name: "ZCD_SPIKE".into(),
            value: EnvValue::Literal("1".into()),
        }],
        labels: labels(&[("zcd-image-mb", "48"), ("zcd-trigger", "push")]),
        vpc_egress: None,
    }
}

async fn mount_done_patch(h: &Harness, mask: &str) {
    Mock::given(method("PATCH"))
        .and(path(SERVICE_PATH))
        .and(query_param("updateMask", mask))
        .respond_with(json(200, done_run_operation()))
        .expect(1)
        .mount(&h.server)
        .await;
}

async fn patch_body(h: &Harness) -> Value {
    let requests = h.requests().await;
    let patch = requests
        .iter()
        .find(|r| r.method.as_str() == "PATCH")
        .expect("a PATCH was sent");
    patch.body_json().expect("JSON body")
}

#[tokio::test]
async fn recorded_service_is_parsed_into_the_domain_model() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(replay("run_services_get.json"))
        .mount(&h.server)
        .await;
    let service = run(&h)
        .get_service(&service_name())
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(service.name, service_name());
    assert_eq!(service.ingress, Ingress::All);
    assert_eq!(service.labels, labels(&[("zcd-purpose", "spike")]));
    assert_eq!(
        service.uri.as_deref(),
        Some("https://zcd-s4-us-a1b2c3d4e5-uc.a.run.app")
    );
    assert_eq!(
        service.latest_ready_revision.as_deref(),
        Some("zcd-s4-us-00003-4ps")
    );
    assert_eq!(
        service.image.as_deref(),
        Some("us-central1-docker.pkg.dev/zcd-spike-1a2b3c/zcd-spike/probe:v1")
    );
    assert_eq!(
        service.traffic,
        [TrafficStatus {
            target: TrafficTarget {
                revision: TrafficRevision::Latest,
                percent: 100,
                tag: None
            },
            uri: None
        }]
    );
}

#[tokio::test]
async fn internal_service_and_missing_service() {
    let h = Harness::start().await;
    let internal = zcd_core::ports::ServiceName {
        project: zcd_core::ports::ProjectId::parse("zcd-ks-test-5e6f70").expect("project"),
        region: "us-central1".into(),
        service: "zcd-s8-recv".into(),
    };
    Mock::given(method("GET"))
        .and(path(
            "/v2/projects/zcd-ks-test-5e6f70/locations/us-central1/services/zcd-s8-recv",
        ))
        .respond_with(replay("run_services_get_internal.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(replay("error_404_service.json"))
        .mount(&h.server)
        .await;
    let found = run(&h)
        .get_service(&internal)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(found.ingress, Ingress::Internal);
    assert_eq!(found.labels, labels(&[("zcd-purpose", "test")]));
    assert_eq!(run(&h).get_service(&service_name()).await, Ok(None));
}

#[tokio::test]
async fn list_uses_the_location_wildcard_and_follows_pages() {
    // One listing over `locations/-` returns the services of every region (checked against the
    // real API on 2026-11-08); the region of each service comes from its name.
    let h = Harness::start().await;
    let all_regions = "/v2/projects/zcd-spike-1a2b3c/locations/-/services";
    let mut first_page = recorded_body("run_services_list.json");
    first_page["nextPageToken"] = json!("page-2");
    let mut eu_service = recorded_body("run_services_get.json");
    eu_service["name"] =
        json!("projects/zcd-spike-1a2b3c/locations/europe-west1/services/zcd-s4-eu");
    Mock::given(method("GET"))
        .and(path(all_regions))
        .and(query_param_is_missing("pageToken"))
        .respond_with(json(200, first_page))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(all_regions))
        .and(query_param("pageToken", "page-2"))
        .respond_with(json(200, json!({"services": [eu_service]})))
        .expect(1)
        .mount(&h.server)
        .await;

    let services = run(&h).list_services(&project()).await.expect("list");
    let names: Vec<_> = services
        .iter()
        .map(|s| (s.name.region.as_str(), s.name.service.as_str()))
        .collect();
    assert_eq!(
        names,
        [("us-central1", "zcd-s4-us"), ("europe-west1", "zcd-s4-eu")]
    );
    // Exactly the two pages: no per-region requests.
    h.server.verify().await;
    let requests = h.requests().await;
    assert_eq!(requests.len(), 2);
    assert_auth_headers(&requests);
}

#[tokio::test]
async fn ingress_patch_sends_only_ingress_with_update_mask_ingress() {
    let h = Harness::start().await;
    mount_done_patch(&h, "ingress").await;
    run(&h)
        .set_ingress(&service_name(), Ingress::Internal)
        .await
        .expect("patched");
    assert_eq!(
        patch_body(&h).await,
        json!({"ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"})
    );
    h.server.verify().await;
}

#[tokio::test]
async fn template_patch_never_carries_ingress() {
    let h = Harness::start().await;
    mount_done_patch(&h, "template,scaling,traffic").await;
    let traffic = [
        TrafficTarget {
            revision: TrafficRevision::Named("zcd-s4-us-00003-4ps".into()),
            percent: 100,
            tag: None,
        },
        TrafficTarget {
            revision: TrafficRevision::Named("zcd-s4-us-00004-new".into()),
            percent: 0,
            tag: Some("zcd-cand".into()),
        },
    ];
    let service = run(&h)
        .update_template(&service_name(), &template(), &traffic)
        .await
        .expect("deploy");
    // The LRO response is the recorded service; ingress comes from the server, not from us.
    assert_eq!(service.ingress, Ingress::All);
    let body = patch_body(&h).await;
    assert!(
        !contains_key(&body, "ingress"),
        "ingress leaked into {body}"
    );
    let keys: Vec<_> = body.as_object().expect("object").keys().cloned().collect();
    assert_eq!(keys, ["scaling", "template", "traffic"]);
    // Every deploy sets the service-level scaling back: automatic, no instance kept.
    assert_eq!(
        body["scaling"],
        json!({"scalingMode": "AUTOMATIC", "minInstanceCount": 0})
    );
    assert_eq!(body["template"]["revision"], "zcd-s4-us-00004-new");
    assert_eq!(
        body["template"]["containers"][0]["resources"]["cpuIdle"],
        true
    );
    assert_eq!(
        body["traffic"][1],
        json!({"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION", "revision": "zcd-s4-us-00004-new", "percent": 0, "tag": "zcd-cand"})
    );
    h.server.verify().await;
}

#[tokio::test]
async fn direct_vpc_egress_is_sent_only_for_private_ranges_and_only_when_asked() {
    let h = Harness::start().await;
    mount_done_patch(&h, "template,scaling").await;
    let mut with_vpc = template();
    with_vpc.vpc_egress = Some(zcd_core::ports::VpcEgress {
        network: "zcd-net".into(),
        subnetwork: "zcd-net-us-central1".into(),
    });
    run(&h)
        .update_template(&service_name(), &with_vpc, &[])
        .await
        .expect("deploy");
    let body = patch_body(&h).await;
    assert_eq!(
        body["template"]["vpcAccess"],
        json!({
            "networkInterfaces": [{"network": "zcd-net", "subnetwork": "zcd-net-us-central1"}],
            "egress": "PRIVATE_RANGES_ONLY",
        })
    );
    assert!(!contains_key(&body["template"], "connector"), "{body}");

    let h = Harness::start().await;
    mount_done_patch(&h, "template,scaling").await;
    run(&h)
        .update_template(&service_name(), &template(), &[])
        .await
        .expect("deploy");
    let body = patch_body(&h).await;
    assert!(!contains_key(&body, "vpcAccess"), "{body}");
}

#[tokio::test]
async fn template_patch_without_traffic_keeps_the_current_split() {
    let h = Harness::start().await;
    mount_done_patch(&h, "template,scaling").await;
    run(&h)
        .update_template(&service_name(), &template(), &[])
        .await
        .expect("deploy");
    let body = patch_body(&h).await;
    assert!(!contains_key(&body, "ingress"));
    assert!(body.get("traffic").is_none());
    assert_eq!(
        body["scaling"],
        json!({"scalingMode": "AUTOMATIC", "minInstanceCount": 0})
    );
    h.server.verify().await;
}

/// Google gives every service a service-level maximum (`maxInstanceCount: 20`, verified live);
/// a deploy reads it first and sends it back instead of wiping it.
#[tokio::test]
async fn template_patch_keeps_the_service_level_maximum() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(json(200, recorded_body("run_services_get.json")))
        .expect(1)
        .mount(&h.server)
        .await;
    mount_done_patch(&h, "template,scaling").await;
    run(&h)
        .update_template(&service_name(), &template(), &[])
        .await
        .expect("deploy");
    let body = patch_body(&h).await;
    assert_eq!(
        body["scaling"],
        json!({"scalingMode": "AUTOMATIC", "minInstanceCount": 0, "maxInstanceCount": 20})
    );
    let methods: Vec<_> = h
        .requests()
        .await
        .iter()
        .map(|r| r.method.to_string())
        .collect();
    assert_eq!(methods, ["GET", "PATCH"]);
    h.server.verify().await;
}

#[tokio::test]
async fn service_level_scaling_is_parsed_and_set_with_update_mask_scaling() {
    let h = Harness::start().await;
    // Field names of `Service.scaling` from the Cloud Run v2 discovery document; proto3 JSON
    // leaves out zeros and the unspecified mode.
    let mut manual = recorded_body("run_services_get.json");
    manual["scaling"] = json!({"scalingMode": "MANUAL", "manualInstanceCount": 2});
    let mut warm = recorded_body("run_services_get.json");
    warm["scaling"] = json!({"minInstanceCount": 3, "maxInstanceCount": 5});
    let mut empty = recorded_body("run_services_get.json");
    empty["scaling"] = json!({});
    let mut unknown = recorded_body("run_services_get.json");
    unknown["scaling"] = json!({"scalingMode": "SOMETHING_NEW"});
    let cases = [
        (
            manual,
            ServiceScaling {
                manual: true,
                manual_instances: Some(2),
                ..ServiceScaling::default()
            },
        ),
        (
            warm,
            ServiceScaling {
                min_instances: 3,
                max_instances: Some(5),
                ..ServiceScaling::default()
            },
        ),
        (empty, ServiceScaling::default()),
        // A mode zcd does not know counts as manual (the audit flags it).
        (
            unknown,
            ServiceScaling {
                manual: true,
                ..ServiceScaling::default()
            },
        ),
        // The live service of the recording carries only a service-level maximum.
        (
            recorded_body("run_services_get.json"),
            ServiceScaling {
                max_instances: Some(20),
                ..ServiceScaling::default()
            },
        ),
    ];
    for (body, want) in cases {
        let h = Harness::start().await;
        Mock::given(method("GET"))
            .and(path(SERVICE_PATH))
            .respond_with(json(200, body))
            .mount(&h.server)
            .await;
        let service = run(&h)
            .get_service(&service_name())
            .await
            .expect("get")
            .expect("exists");
        assert_eq!(service.scaling, want);
    }
    assert_eq!(
        ServiceScaling {
            manual: true,
            manual_instances: Some(2),
            ..ServiceScaling::default()
        }
        .always_on(),
        2
    );

    mount_done_patch(&h, "scaling").await;
    run(&h)
        .set_scaling(
            &service_name(),
            &ServiceScaling {
                manual: false,
                min_instances: 2,
                max_instances: Some(4),
                manual_instances: None,
            },
        )
        .await
        .expect("patched");
    assert_eq!(
        patch_body(&h).await,
        json!({"scaling": {"scalingMode": "AUTOMATIC", "minInstanceCount": 2, "maxInstanceCount": 4}})
    );
    h.server.verify().await;
}

#[tokio::test]
async fn labels_are_merged_read_modify_write() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(SERVICE_PATH))
        .respond_with(replay("run_services_get.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(SERVICE_PATH))
        .and(query_param("updateMask", "labels"))
        .and(body_json(
            json!({"labels": {"zcd-purpose": "spike", "zcd-project": "probe"}}),
        ))
        .respond_with(json(200, done_run_operation()))
        .expect(1)
        .mount(&h.server)
        .await;
    let run = run(&h);
    // `updateMask=labels` replaces the whole map: the existing `zcd-purpose` must be sent
    // back, merged with the new key.
    let patch = LabelPatch::default().set("zcd-project", "probe");
    merge_service_labels(&run, &service_name(), &patch)
        .await
        .expect("merged");
    // Nothing to change → no PATCH at all.
    let noop = LabelPatch::default().set("zcd-purpose", "spike");
    merge_service_labels(&run, &service_name(), &noop)
        .await
        .expect("noop");
    h.server.verify().await;
}

#[tokio::test]
async fn create_service_posts_with_service_id_and_waits() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/v2/projects/zcd-spike-1a2b3c/locations/us-central1/services",
        ))
        .and(query_param("serviceId", "zcd-s4-us"))
        .respond_with(json(200, done_run_operation()))
        .expect(1)
        .mount(&h.server)
        .await;
    let spec = NewService {
        template: template(),
        ingress: Ingress::All,
        labels: labels(&[("zcd-project", "probe")]),
    };
    let created = run(&h)
        .create_service(&service_name(), &spec)
        .await
        .expect("created");
    assert_eq!(created.name, service_name());
    let requests = h.requests().await;
    let body: Value = requests[0].body_json().expect("JSON");
    assert_eq!(body["ingress"], "INGRESS_TRAFFIC_ALL");
    assert_eq!(body["labels"], json!({"zcd-project": "probe"}));
    assert_eq!(
        body["template"]["scaling"],
        json!({"minInstanceCount": 0, "maxInstanceCount": 2})
    );
    assert!(
        body["template"]
            .get("maxInstanceRequestConcurrency")
            .is_none()
    );
    assert!(body["template"].get("timeout").is_none());
    h.server.verify().await;
}

/// The kill switch service of `zcd init`: internal ingress, one instance serving
/// one request at a time for up to 600 s, its own service account, and `run.invoker` for the
/// push SA only.
#[tokio::test]
async fn kill_switch_service_is_internal_single_instance_and_single_request() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/v2/projects/zcd-spike-1a2b3c/locations/us-central1/services",
        ))
        .and(query_param("serviceId", "zcd-killswitch"))
        .respond_with(json(200, pending_run_operation()))
        .expect(1)
        .mount(&h.server)
        .await;
    let mut done = done_run_operation();
    done["response"]["ingress"] = json!("INGRESS_TRAFFIC_INTERNAL_ONLY");
    Mock::given(method("GET"))
        .and(path(operation_path()))
        .respond_with(json(200, done))
        .expect(1)
        .mount(&h.server)
        .await;
    let ks_template = RevisionTemplate {
        revision: None,
        image: "us-central1-docker.pkg.dev/zcd-spike-1a2b3c/zcd-system/killswitch:src-0123456789ab"
            .into(),
        port: 8080,
        memory: "256Mi".into(),
        cpu: 1,
        min_instances: 0,
        max_instances: 1,
        concurrency: Some(1),
        request_timeout: Some(std::time::Duration::from_secs(600)),
        service_account: "zcd-killswitch@zcd-spike-1a2b3c.iam.gserviceaccount.com".into(),
        env: vec![EnvVar {
            name: "ZCD_STATE_BUCKET".into(),
            value: EnvValue::Literal("zcd-state-100000000876".into()),
        }],
        labels: Labels::new(),
        vpc_egress: None,
    };
    let name = zcd_core::ports::ServiceName {
        project: project(),
        region: "us-central1".into(),
        service: "zcd-killswitch".into(),
    };
    let spec = NewService {
        template: ks_template,
        ingress: Ingress::Internal,
        labels: labels(&[("zcd-purpose", "killswitch"), ("zcd-ks-level", "0")]),
    };
    let created = run(&h).create_service(&name, &spec).await.expect("created");
    assert_eq!(created.ingress, Ingress::Internal);
    h.server.verify().await;
    let body: Value = h.requests().await[0].body_json().expect("JSON");
    assert_eq!(body["ingress"], "INGRESS_TRAFFIC_INTERNAL_ONLY");
    assert_eq!(
        body["labels"],
        json!({"zcd-purpose": "killswitch", "zcd-ks-level": "0"})
    );
    let template = &body["template"];
    assert_eq!(template["maxInstanceRequestConcurrency"], 1);
    assert_eq!(template["timeout"], "600s");
    assert_eq!(template["scaling"]["maxInstanceCount"], 1);
    assert_eq!(
        template["serviceAccount"],
        "zcd-killswitch@zcd-spike-1a2b3c.iam.gserviceaccount.com"
    );
    assert_eq!(
        template["containers"][0]["env"][0],
        json!({"name": "ZCD_STATE_BUCKET", "value": "zcd-state-100000000876"})
    );
    assert_eq!(template["containers"][0]["ports"][0]["containerPort"], 8080);
    assert_eq!(template["containers"][0]["resources"]["cpuIdle"], true);
    assert!(template.get("revision").is_none());
}

#[tokio::test]
async fn invalid_labels_are_refused_before_any_request() {
    let h = Harness::start().await;
    let mut bad = template();
    bad.labels.insert("zcd-cost-eur".into(), "1.05".into());
    let err = run(&h)
        .update_template(&service_name(), &bad, &[])
        .await
        .expect_err("dots are not allowed");
    assert!(matches!(
        err,
        zcd_core::ports::PortError::InvalidArgument { .. }
    ));
    assert!(h.requests().await.is_empty());
}

#[tokio::test]
async fn iam_bindings_are_edited_with_the_policy_etag() {
    let h = Harness::start().await;
    let get = format!("{SERVICE_PATH}:getIamPolicy");
    let set = format!("{SERVICE_PATH}:setIamPolicy");
    Mock::given(method("GET"))
        .and(path(get.as_str()))
        .respond_with(json(200, json!({
            "version": 1,
            "etag": "BwYAAAA=",
            "bindings": [{"role": "roles/run.invoker", "members": ["serviceAccount:zcd-ks-push@zcd-spike-1a2b3c.iam.gserviceaccount.com"]}]
        })))
        .mount(&h.server)
        .await;
    // First write loses a race (409 ABORTED), the retry wins.
    Mock::given(method("POST"))
        .and(path(set.as_str()))
        .respond_with(json(
            409,
            json!({"error": {"code": 409, "status": "ABORTED", "message": "etag mismatch"}}),
        ))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(set.as_str()))
        .respond_with(json(200, json!({})))
        .with_priority(2)
        .mount(&h.server)
        .await;

    let run = run(&h);
    let all_users = Principal("allUsers".into());
    run.add_iam_binding(&service_name(), "roles/run.invoker", &all_users)
        .await
        .expect("bound");
    let requests = h.requests().await;
    let methods: Vec<_> = requests
        .iter()
        .map(|r| r.method.as_str().to_owned())
        .collect();
    assert_eq!(methods, ["GET", "POST", "GET", "POST"]);
    let body: Value = requests[3].body_json().expect("JSON");
    assert_eq!(body["policy"]["etag"], "BwYAAAA=");
    assert_eq!(
        body["policy"]["bindings"][0]["members"],
        json!([
            "serviceAccount:zcd-ks-push@zcd-spike-1a2b3c.iam.gserviceaccount.com",
            "allUsers"
        ])
    );

    // Removing a member that is not bound writes nothing.
    h.server.reset().await;
    Mock::given(method("GET"))
        .and(path(get.as_str()))
        .respond_with(json(200, json!({"etag": "BwYAAAA="})))
        .expect(1)
        .mount(&h.server)
        .await;
    run.remove_iam_binding(&service_name(), "roles/run.developer", &all_users)
        .await
        .expect("nothing to remove");
    h.server.verify().await;
    assert_eq!(h.requests().await.len(), 1);
}

#[tokio::test]
async fn iam_policy_v3_conditions_round_trip() {
    let h = Harness::start().await;
    let get = format!("{SERVICE_PATH}:getIamPolicy");
    let set = format!("{SERVICE_PATH}:setIamPolicy");
    let condition = json!({
        "title": "until-2027",
        "expression": "request.time < timestamp('2027-01-01T00:00:00Z')"
    });
    Mock::given(method("GET"))
        .and(path(get.as_str()))
        .and(query_param("options.requestedPolicyVersion", "3"))
        .respond_with(json(
            200,
            json!({
                "version": 3,
                "etag": "BwYCCCC=",
                "bindings": [{
                    "role": "roles/run.invoker",
                    "members": ["user:dev@example.com"],
                    "condition": condition
                }]
            }),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(set.as_str()))
        .respond_with(json(200, json!({})))
        .expect(1)
        .mount(&h.server)
        .await;

    run(&h)
        .add_iam_binding(
            &service_name(),
            "roles/run.invoker",
            &Principal("allUsers".into()),
        )
        .await
        .expect("bound");
    h.server.verify().await;

    let requests = h.requests().await;
    let body: Value = requests[1].body_json().expect("JSON");
    assert_eq!(
        body["policy"],
        json!({
            "version": 3,
            "etag": "BwYCCCC=",
            "bindings": [
                {
                    "role": "roles/run.invoker",
                    "members": ["user:dev@example.com"],
                    "condition": condition
                },
                // The conditional binding is left alone; the member gets its own binding.
                {"role": "roles/run.invoker", "members": ["allUsers"]}
            ]
        })
    );
}

#[tokio::test]
async fn iam_members_reads_only_unconditional_bindings_of_the_role() {
    let h = Harness::start().await;
    let get = format!("{SERVICE_PATH}:getIamPolicy");
    Mock::given(method("GET"))
        .and(path(get.as_str()))
        .and(query_param("options.requestedPolicyVersion", "3"))
        .respond_with(json(200, json!({
            "version": 3,
            "etag": "BwYAAAA=",
            "bindings": [
                {"role": "roles/run.invoker", "members": ["serviceAccount:zcd-ks-push@zcd-spike-1a2b3c.iam.gserviceaccount.com"]},
                {"role": "roles/run.invoker", "members": ["allUsers"],
                 "condition": {"title": "t", "expression": "request.time < timestamp('2030-01-01T00:00:00Z')"}},
                {"role": "roles/run.developer", "members": ["user:dev@example.com"]}
            ]
        })))
        .expect(2)
        .mount(&h.server)
        .await;
    let run = run(&h);
    assert_eq!(
        run.iam_members(&service_name(), "roles/run.invoker")
            .await
            .expect("read"),
        [Principal(
            "serviceAccount:zcd-ks-push@zcd-spike-1a2b3c.iam.gserviceaccount.com".into()
        )]
    );
    assert_eq!(
        run.iam_members(&service_name(), "roles/run.admin")
            .await
            .expect("read"),
        Vec::<Principal>::new()
    );
    let requests = h.requests().await;
    assert!(
        requests.iter().all(|r| r.method.as_str() == "GET"),
        "read only"
    );
    assert_auth_headers(&requests);
}
