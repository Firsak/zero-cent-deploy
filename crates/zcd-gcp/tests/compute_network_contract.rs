//! `ComputeRest` for the database VM of `zcd postgres init` and `zcd down`: networks,
//! subnetworks, firewall rules, internal addresses, routers, one instance and one disk, the
//! instance's metadata with its fingerprint (`instances.setMetadata`, a stale fingerprint
//! answers 412), and the global, regional and zonal operations their mutations return.
//!
//! The answers are **synthetic**, hand-built from the REST reference
//! (cloud.google.com/compute/docs/reference/rest/v1); no zcd project has run a database VM to
//! record from yet. Field names and shapes follow that reference and are not verified live.

mod common;

use std::collections::BTreeMap;

use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::matchers::{body_json, method, path, query_param};
use zcd_core::ports::{
    Address, AttachedDisk, ComputeApi, DataDisk, Firewall, FirewallAllow, InstanceName,
    InstanceStatus, NetworkInterface, NewDiskSpec, NewFirewall, NewInstance, NewInternalAddress,
    NewSubnetwork, PortError, Router, Subnetwork,
};
use zcd_gcp::ComputeRest;

use common::*;

const ROOT: &str = "/compute/v1/projects/zcd-home-4f2a1c";
const VM: &str =
    "/compute/v1/projects/zcd-home-4f2a1c/zones/us-central1-a/instances/zcd-pg-todo-vm";

fn compute(h: &Harness) -> ComputeRest {
    ComputeRest::with_root(h.client.clone(), &h.server.uri()).expect("mock root")
}

fn vm() -> InstanceName {
    InstanceName {
        project: home(),
        zone: "us-central1-a".into(),
        instance: "zcd-pg-todo-vm".into(),
    }
}

fn link(path: &str) -> String {
    format!("https://www.googleapis.com/compute/v1/projects/zcd-home-4f2a1c/{path}")
}

/// A finished operation in `scope` (`zone`, `region` or neither).
fn done(scope: Option<(&str, &str)>) -> Value {
    let mut operation = json!({
        "kind": "compute#operation",
        "name": "operation-1794830400000-5f1a2b3c4d5e6",
        "status": "DONE",
        "progress": 100,
    });
    if let Some((key, value)) = scope {
        operation[key] = json!(link(value));
    }
    operation
}

fn running(scope: Option<(&str, &str)>) -> Value {
    let mut operation = done(scope);
    operation["status"] = json!("RUNNING");
    operation["progress"] = json!(0);
    operation
}

fn body_of(request: &wiremock::Request) -> Value {
    serde_json::from_slice(&request.body).expect("a JSON body")
}

#[tokio::test]
async fn networks_subnets_rules_addresses_and_routers_are_read_with_short_names() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{ROOT}/global/networks/zcd-net")))
        .respond_with(json(
            200,
            json!({
                "kind": "compute#network",
                "name": "zcd-net",
                "description": "zcd network",
                "autoCreateSubnetworks": false,
                "subnetworks": [link("regions/us-central1/subnetworks/zcd-net-us-central1")],
            }),
        ))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{ROOT}/global/networks/default")))
        .respond_with(json(
            200,
            json!({"kind": "compute#network", "name": "default", "autoCreateSubnetworks": true}),
        ))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{ROOT}/global/networks/missing")))
        .respond_with(replay_synthetic("error_404.json"))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "{ROOT}/regions/us-central1/subnetworks/zcd-net-us-central1"
        )))
        .respond_with(json(
            200,
            json!({
                "kind": "compute#subnetwork",
                "name": "zcd-net-us-central1",
                "description": "zcd subnet",
                "network": link("global/networks/zcd-net"),
                "ipCidrRange": "10.80.0.0/24",
                "region": link("regions/us-central1"),
                "privateIpGoogleAccess": true,
            }),
        ))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{ROOT}/global/firewalls")))
        .and(query_param("maxResults", "500"))
        .respond_with(json(
            200,
            json!({
                "kind": "compute#firewallList",
                "items": [
                    {
                        "name": "zcd-pg-todo-5432",
                        "description": "zcd: Postgres of todo",
                        "network": link("global/networks/zcd-net"),
                        "priority": 1000,
                        "direction": "INGRESS",
                        "sourceRanges": ["10.80.0.0/24"],
                        "targetTags": ["zcd-pg-todo-db"],
                        "allowed": [{"IPProtocol": "TCP", "ports": ["5432"]}],
                    },
                    {
                        "name": "default-deny-ssh",
                        "network": link("global/networks/default"),
                        "sourceRanges": ["0.0.0.0/0"],
                        "sourceServiceAccounts": ["a@zcd-home-4f2a1c.iam.gserviceaccount.com"],
                        "targetServiceAccounts": ["b@zcd-home-4f2a1c.iam.gserviceaccount.com"],
                        "destinationRanges": ["10.0.0.0/8"],
                        "denied": [{"IPProtocol": "tcp", "ports": ["22"]}],
                        "disabled": true,
                    }
                ],
            }),
        ))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "{ROOT}/regions/us-central1/addresses/zcd-pg-todo-ip"
        )))
        .respond_with(json(
            200,
            json!({
                "kind": "compute#address",
                "name": "zcd-pg-todo-ip",
                "description": "zcd: address of todo",
                "address": "10.80.0.2",
                "addressType": "INTERNAL",
                "purpose": "GCE_ENDPOINT",
                "status": "IN_USE",
                "subnetwork": link("regions/us-central1/subnetworks/zcd-net-us-central1"),
                "users": [link("zones/us-central1-a/instances/zcd-pg-todo-vm")],
            }),
        ))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{ROOT}/aggregated/routers")))
        .and(query_param("returnPartialSuccess", "true"))
        .respond_with(json(
            200,
            json!({
                "kind": "compute#routerAggregatedList",
                "items": {
                    "regions/us-central1": {
                        "routers": [{
                            "name": "nat-router",
                            "network": link("global/networks/zcd-net"),
                            "nats": [{"name": "nat-1"}],
                        }],
                    },
                    "regions/europe-west1": {
                        "warning": {"code": "NO_RESULTS_ON_PAGE", "message": "none"},
                    },
                },
            }),
        ))
        .mount(&h.server)
        .await;

    let api = compute(&h);
    let network = api
        .get_network(&home(), "zcd-net")
        .await
        .expect("read")
        .expect("found");
    assert!(!network.auto_subnets);
    assert_eq!(network.description, "zcd network");
    let auto = api.get_network(&home(), "default").await.expect("read");
    assert!(auto.is_some_and(|network| network.auto_subnets));
    assert_eq!(api.get_network(&home(), "missing").await, Ok(None));
    assert_eq!(
        api.get_subnetwork(&home(), "us-central1", "zcd-net-us-central1")
            .await,
        Ok(Some(Subnetwork {
            project: home(),
            region: "us-central1".into(),
            name: "zcd-net-us-central1".into(),
            description: "zcd subnet".into(),
            network: "zcd-net".into(),
            ip_cidr_range: "10.80.0.0/24".into(),
            private_google_access: true,
        }))
    );
    let rules = api.list_firewalls(&home()).await.expect("listed");
    assert_eq!(
        rules[0],
        Firewall {
            project: home(),
            name: "zcd-pg-todo-5432".into(),
            description: "zcd: Postgres of todo".into(),
            network: "zcd-net".into(),
            direction: "INGRESS".into(),
            priority: 1000,
            source_ranges: vec!["10.80.0.0/24".into()],
            source_tags: Vec::new(),
            source_service_accounts: Vec::new(),
            target_tags: vec!["zcd-pg-todo-db".into()],
            target_service_accounts: Vec::new(),
            destination_ranges: Vec::new(),
            allowed: vec![FirewallAllow {
                protocol: "tcp".into(),
                ports: vec!["5432".into()],
            }],
            denies: false,
            disabled: false,
        }
    );
    assert!(rules[0].allows_tcp(5432));
    assert!(!rules[0].any_source());
    assert_eq!(
        rules[1].source_service_accounts,
        ["a@zcd-home-4f2a1c.iam.gserviceaccount.com"]
    );
    assert_eq!(
        rules[1].target_service_accounts,
        ["b@zcd-home-4f2a1c.iam.gserviceaccount.com"]
    );
    assert_eq!(rules[1].destination_ranges, ["10.0.0.0/8"]);
    // Defaults the API leaves out: ingress, priority 1000.
    assert_eq!(rules[1].direction, "INGRESS");
    assert_eq!(rules[1].priority, 1000);
    assert!(rules[1].denies && rules[1].disabled);
    assert!(!rules[1].allows_tcp(22));
    assert_eq!(
        api.get_address(&home(), "us-central1", "zcd-pg-todo-ip")
            .await,
        Ok(Some(Address {
            project: home(),
            region: "us-central1".into(),
            name: "zcd-pg-todo-ip".into(),
            description: "zcd: address of todo".into(),
            address: Some("10.80.0.2".into()),
            address_type: "INTERNAL".into(),
            subnetwork: "zcd-net-us-central1".into(),
            users: vec!["zcd-pg-todo-vm".into()],
        }))
    );
    assert_eq!(
        api.list_routers(&home()).await,
        Ok(vec![Router {
            project: home(),
            region: "us-central1".into(),
            name: "nat-router".into(),
            network: "zcd-net".into(),
            nats: vec!["nat-1".into()],
        }])
    );
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn the_compute_api_off_means_nothing_is_there() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .respond_with(replay_synthetic("compute_error_403_service_disabled.json"))
        .mount(&h.server)
        .await;
    let api = compute(&h);
    assert_eq!(api.get_network(&home(), "zcd-net").await, Ok(None));
    assert_eq!(
        api.get_subnetwork(&home(), "us-central1", "zcd-net-us-central1")
            .await,
        Ok(None)
    );
    assert_eq!(api.list_firewalls(&home()).await, Ok(Vec::new()));
    assert_eq!(api.list_routers(&home()).await, Ok(Vec::new()));
    assert_eq!(api.get_instance(&vm()).await, Ok(None));
    assert_eq!(
        api.get_disk(&home(), "us-central1-a", "zcd-pg-todo-data")
            .await,
        Ok(None)
    );
}

#[tokio::test]
async fn an_instance_is_read_with_its_account_network_disks_and_metadata() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(VM))
        .respond_with(json(
            200,
            json!({
                "kind": "compute#instance",
                "name": "zcd-pg-todo-vm",
                "status": "RUNNING",
                "zone": link("zones/us-central1-a"),
                "machineType": link("zones/us-central1-a/machineTypes/e2-micro"),
                "labels": {"zcd-project": "todo", "zcd-purpose": "postgres-vm"},
                "tags": {"items": ["zcd-pg-todo-db"], "fingerprint": "abc="},
                "serviceAccounts": [{
                    "email": "zcd-db-0123456789abcdef012345@zcd-home-4f2a1c.iam.gserviceaccount.com",
                    "scopes": ["https://www.googleapis.com/auth/cloud-platform"],
                }],
                "networkInterfaces": [{
                    "name": "nic0",
                    "network": link("global/networks/zcd-net"),
                    "subnetwork": link("regions/us-central1/subnetworks/zcd-net-us-central1"),
                    "networkIP": "10.80.0.2",
                }],
                "disks": [
                    {
                        "deviceName": "persistent-disk-0",
                        "source": link("zones/us-central1-a/disks/zcd-pg-todo-vm"),
                        "boot": true,
                        "autoDelete": true,
                        "diskSizeGb": "10",
                    },
                    {
                        "deviceName": "zcd-pgdata",
                        "source": link("zones/us-central1-a/disks/zcd-pg-todo-data"),
                        "boot": false,
                        "autoDelete": false,
                        "diskSizeGb": "10",
                    }
                ],
                "deletionProtection": true,
                "metadata": {
                    "fingerprint": "def=",
                    "items": [
                        {"key": "google-logging-enabled", "value": "true"},
                        {"key": "zcd-postgres-image", "value": "image@sha256:ab"},
                    ],
                },
            }),
        ))
        .mount(&h.server)
        .await;
    let instance = compute(&h)
        .get_instance(&vm())
        .await
        .expect("read")
        .expect("found");
    assert_eq!(instance.status, InstanceStatus::Running);
    assert!(!instance.external_access, "no access config");
    assert_eq!(instance.machine_type, "e2-micro");
    assert_eq!(instance.labels["zcd-purpose"], "postgres-vm");
    assert_eq!(instance.tags, ["zcd-pg-todo-db"]);
    assert_eq!(
        instance.service_accounts,
        ["zcd-db-0123456789abcdef012345@zcd-home-4f2a1c.iam.gserviceaccount.com"]
    );
    assert_eq!(
        instance.network_interfaces,
        [NetworkInterface {
            network: "zcd-net".into(),
            subnetwork: "zcd-net-us-central1".into(),
            network_ip: Some("10.80.0.2".into()),
        }]
    );
    assert_eq!(
        instance.disks[1],
        AttachedDisk {
            device_name: "zcd-pgdata".into(),
            disk: "zcd-pg-todo-data".into(),
            size_gb: 10,
            boot: false,
            auto_delete: false,
        }
    );
    assert_eq!(instance.disk_gb(), 20);
    assert!(instance.deletion_protection);
    assert_eq!(instance.metadata["zcd-postgres-image"], "image@sha256:ab");
}

fn new_vm(data: DataDisk) -> NewInstance {
    NewInstance {
        name: vm(),
        description: "zcd: Postgres of todo".into(),
        machine_type: "e2-micro".into(),
        labels: [("zcd-project".to_owned(), "todo".to_owned())].into(),
        tags: vec!["zcd-pg-todo-db".into()],
        service_account: "zcd-db-x@zcd-home-4f2a1c.iam.gserviceaccount.com".into(),
        scopes: vec!["https://www.googleapis.com/auth/cloud-platform".into()],
        network: "zcd-net".into(),
        subnetwork: "zcd-net-us-central1".into(),
        network_ip: "10.80.0.2".into(),
        boot_image: "projects/cos-cloud/global/images/family/cos-stable".into(),
        boot_disk: NewDiskSpec {
            size_gb: 10,
            disk_type: "pd-standard".into(),
            labels: Default::default(),
        },
        data_disk: data,
        metadata: BTreeMap::from([("user-data".to_owned(), "#cloud-config\n".to_owned())]),
        deletion_protection: true,
        shielded: true,
    }
}

#[tokio::test]
async fn a_vm_is_created_without_an_external_address_and_its_zonal_operation_awaited() {
    let h = Harness::start().await;
    let zone = Some(("zone", "zones/us-central1-a"));
    Mock::given(method("POST"))
        .and(path(format!("{ROOT}/zones/us-central1-a/instances")))
        .respond_with(json(200, running(zone)))
        .expect(2)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "{ROOT}/zones/us-central1-a/operations/operation-1794830400000-5f1a2b3c4d5e6"
        )))
        .respond_with(json(200, done(zone)))
        .mount(&h.server)
        .await;
    let api = compute(&h);
    api.insert_instance(&new_vm(DataDisk {
        name: "zcd-pg-todo-data".into(),
        device_name: "zcd-pgdata".into(),
        create: Some(NewDiskSpec {
            size_gb: 15,
            disk_type: "pd-standard".into(),
            labels: [("zcd-data-of".to_owned(), "todo".to_owned())].into(),
        }),
    }))
    .await
    .expect("created");
    api.insert_instance(&new_vm(DataDisk {
        name: "zcd-pg-todo-data".into(),
        device_name: "zcd-pgdata".into(),
        create: None,
    }))
    .await
    .expect("created with the kept disk");

    let requests = h.requests().await;
    let posts: Vec<Value> = requests
        .iter()
        .filter(|r| r.method.as_str() == "POST")
        .map(body_of)
        .collect();
    let body = &posts[0];
    assert_eq!(body["name"], "zcd-pg-todo-vm");
    assert_eq!(
        body["machineType"],
        "projects/zcd-home-4f2a1c/zones/us-central1-a/machineTypes/e2-micro"
    );
    let nic = &body["networkInterfaces"][0];
    assert!(
        nic.get("accessConfigs").is_none(),
        "no external address: {nic}"
    );
    assert_eq!(nic["networkIP"], "10.80.0.2");
    assert_eq!(
        nic["subnetwork"],
        "projects/zcd-home-4f2a1c/regions/us-central1/subnetworks/zcd-net-us-central1"
    );
    assert_eq!(body["deletionProtection"], true);
    assert_eq!(body["shieldedInstanceConfig"]["enableSecureBoot"], true);
    assert_eq!(body["scheduling"]["preemptible"], false);
    assert_eq!(body["tags"]["items"], json!(["zcd-pg-todo-db"]));
    assert_eq!(
        body["metadata"]["items"],
        json!([{"key": "user-data", "value": "#cloud-config\n"}])
    );
    let boot = &body["disks"][0];
    assert_eq!(boot["boot"], true);
    assert_eq!(
        boot["initializeParams"]["sourceImage"],
        "projects/cos-cloud/global/images/family/cos-stable"
    );
    assert_eq!(boot["initializeParams"]["diskSizeGb"], "10");
    assert_eq!(
        boot["initializeParams"]["diskType"],
        "projects/zcd-home-4f2a1c/zones/us-central1-a/diskTypes/pd-standard"
    );
    let data = &body["disks"][1];
    assert_eq!(data["autoDelete"], false, "the data disk outlives the VM");
    assert_eq!(data["deviceName"], "zcd-pgdata");
    assert_eq!(data["initializeParams"]["diskName"], "zcd-pg-todo-data");
    assert_eq!(data["initializeParams"]["diskSizeGb"], "15");
    assert_eq!(data["initializeParams"]["labels"]["zcd-data-of"], "todo");
    let kept = &posts[1]["disks"][1];
    assert_eq!(
        kept["source"],
        "projects/zcd-home-4f2a1c/zones/us-central1-a/disks/zcd-pg-todo-data"
    );
    assert!(kept.get("initializeParams").is_none(), "{kept}");
    assert!(
        requests
            .iter()
            .any(|r| r.url.path().ends_with(
                "/zones/us-central1-a/operations/operation-1794830400000-5f1a2b3c4d5e6"
            )),
        "polled in the zone"
    );
    h.server.verify().await;
}

#[tokio::test]
async fn network_subnet_rule_and_address_are_created_and_their_operations_polled_in_scope() {
    let h = Harness::start().await;
    let region = Some(("region", "regions/us-central1"));
    for (endpoint, operation) in [
        (format!("{ROOT}/global/networks"), running(None)),
        (format!("{ROOT}/global/firewalls"), done(None)),
        (
            format!("{ROOT}/regions/us-central1/subnetworks"),
            running(region),
        ),
        (
            format!("{ROOT}/regions/us-central1/addresses"),
            done(region),
        ),
        (
            format!(
                "{ROOT}/regions/us-central1/subnetworks/zcd-net-us-central1/\
                 setPrivateIpGoogleAccess"
            ),
            done(region),
        ),
    ] {
        Mock::given(method("POST"))
            .and(path(endpoint))
            .respond_with(json(200, operation))
            .expect(1)
            .mount(&h.server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path(format!(
            "{ROOT}/global/operations/operation-1794830400000-5f1a2b3c4d5e6"
        )))
        .respond_with(json(200, done(None)))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "{ROOT}/regions/us-central1/operations/operation-1794830400000-5f1a2b3c4d5e6"
        )))
        .respond_with(json(200, done(region)))
        .expect(1)
        .mount(&h.server)
        .await;

    let api = compute(&h);
    api.insert_network(&home(), "zcd-net", "zcd network")
        .await
        .expect("network");
    api.insert_subnetwork(
        &home(),
        &NewSubnetwork {
            region: "us-central1".into(),
            name: "zcd-net-us-central1".into(),
            description: "zcd subnet".into(),
            network: "zcd-net".into(),
            ip_cidr_range: "10.80.0.0/24".into(),
            private_google_access: true,
        },
    )
    .await
    .expect("subnet");
    api.set_private_google_access(&home(), "us-central1", "zcd-net-us-central1", true)
        .await
        .expect("private access");
    api.insert_firewall(
        &home(),
        &NewFirewall {
            name: "zcd-pg-todo-5432".into(),
            description: "zcd: Postgres of todo".into(),
            network: "zcd-net".into(),
            priority: 1000,
            source_ranges: vec!["10.80.0.0/24".into()],
            target_tags: vec!["zcd-pg-todo-db".into()],
            allowed: vec![FirewallAllow {
                protocol: "tcp".into(),
                ports: vec!["5432".into()],
            }],
        },
    )
    .await
    .expect("rule");
    api.insert_internal_address(
        &home(),
        &NewInternalAddress {
            region: "us-central1".into(),
            name: "zcd-pg-todo-ip".into(),
            description: "zcd: address of todo".into(),
            subnetwork: "zcd-net-us-central1".into(),
        },
    )
    .await
    .expect("address");
    h.server.verify().await;

    let requests = h.requests().await;
    let body = |suffix: &str| {
        body_of(
            requests
                .iter()
                .find(|r| r.method.as_str() == "POST" && r.url.path().ends_with(suffix))
                .expect("sent"),
        )
    };
    assert_eq!(
        body("/global/networks"),
        json!({
            "name": "zcd-net",
            "description": "zcd network",
            "autoCreateSubnetworks": false,
            "routingConfig": {"routingMode": "REGIONAL"},
        })
    );
    assert_eq!(
        body("/subnetworks"),
        json!({
            "name": "zcd-net-us-central1",
            "description": "zcd subnet",
            "network": "projects/zcd-home-4f2a1c/global/networks/zcd-net",
            "ipCidrRange": "10.80.0.0/24",
            "privateIpGoogleAccess": true,
        })
    );
    assert_eq!(
        body("/setPrivateIpGoogleAccess"),
        json!({"privateIpGoogleAccess": true})
    );
    assert_eq!(
        body("/global/firewalls"),
        json!({
            "name": "zcd-pg-todo-5432",
            "description": "zcd: Postgres of todo",
            "network": "projects/zcd-home-4f2a1c/global/networks/zcd-net",
            "direction": "INGRESS",
            "priority": 1000,
            "sourceRanges": ["10.80.0.0/24"],
            "targetTags": ["zcd-pg-todo-db"],
            "allowed": [{"IPProtocol": "tcp", "ports": ["5432"]}],
        })
    );
    assert_eq!(
        body("/addresses"),
        json!({
            "name": "zcd-pg-todo-ip",
            "description": "zcd: address of todo",
            "addressType": "INTERNAL",
            "purpose": "GCE_ENDPOINT",
            "subnetwork": "projects/zcd-home-4f2a1c/regions/us-central1/subnetworks/zcd-net-us-central1",
        })
    );
    assert_auth_headers(&requests);
}

#[tokio::test]
async fn a_rule_is_patched_into_shape_and_the_data_disk_kept_by_query() {
    let h = Harness::start().await;
    Mock::given(method("PATCH"))
        .and(path(format!("{ROOT}/global/firewalls/zcd-pg-todo-5432")))
        .respond_with(json(200, done(None)))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{VM}/setDiskAutoDelete")))
        .and(query_param("autoDelete", "false"))
        .and(query_param("deviceName", "zcd-pgdata"))
        .respond_with(json(200, done(Some(("zone", "zones/us-central1-a")))))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = compute(&h);
    api.patch_firewall(
        &home(),
        &NewFirewall {
            name: "zcd-pg-todo-5432".into(),
            description: "zcd: Postgres of todo".into(),
            network: "zcd-net".into(),
            priority: 1000,
            source_ranges: vec!["10.80.0.0/24".into()],
            target_tags: vec!["zcd-pg-todo-db".into()],
            allowed: vec![FirewallAllow {
                protocol: "tcp".into(),
                ports: vec!["5432".into()],
            }],
        },
    )
    .await
    .expect("patched");
    api.set_disk_auto_delete(&vm(), "zcd-pgdata", false)
        .await
        .expect("kept");
    h.server.verify().await;
    let requests = h.requests().await;
    let patch = requests
        .iter()
        .find(|r| r.method.as_str() == "PATCH")
        .expect("sent");
    // Every field zcd does not set goes out empty, so a patch clears what was added by hand.
    assert_eq!(
        body_of(patch),
        json!({
            "name": "zcd-pg-todo-5432",
            "description": "zcd: Postgres of todo",
            "network": "projects/zcd-home-4f2a1c/global/networks/zcd-net",
            "direction": "INGRESS",
            "priority": 1000,
            "sourceRanges": ["10.80.0.0/24"],
            "sourceTags": [],
            "sourceServiceAccounts": [],
            "targetTags": ["zcd-pg-todo-db"],
            "targetServiceAccounts": [],
            "destinationRanges": [],
            "allowed": [{"IPProtocol": "tcp", "ports": ["5432"]}],
            "disabled": false,
        })
    );
    assert_auth_headers(&requests);
}

#[tokio::test]
async fn deletion_protection_goes_off_by_query_and_deletions_wait_for_their_operations() {
    let h = Harness::start().await;
    let zone = Some(("zone", "zones/us-central1-a"));
    let region = Some(("region", "regions/us-central1"));
    Mock::given(method("POST"))
        .and(path(format!("{VM}/setDeletionProtection")))
        .and(query_param("deletionProtection", "false"))
        .respond_with(json(200, done(zone)))
        .expect(1)
        .mount(&h.server)
        .await;
    for (endpoint, operation) in [
        (VM.to_owned(), done(zone)),
        (
            format!("{ROOT}/zones/us-central1-a/disks/zcd-pg-todo-data"),
            done(zone),
        ),
        (
            format!("{ROOT}/regions/us-central1/addresses/zcd-pg-todo-ip"),
            done(region),
        ),
        (
            format!("{ROOT}/global/firewalls/zcd-pg-todo-5432"),
            done(None),
        ),
        (
            format!("{ROOT}/regions/us-central1/subnetworks/zcd-net-us-central1"),
            done(region),
        ),
        (format!("{ROOT}/global/networks/zcd-net"), done(None)),
    ] {
        Mock::given(method("DELETE"))
            .and(path(endpoint))
            .respond_with(json(200, operation))
            .expect(1)
            .mount(&h.server)
            .await;
    }
    let api = compute(&h);
    api.set_deletion_protection(&vm(), false)
        .await
        .expect("unprotected");
    api.delete_instance(&vm()).await.expect("vm");
    api.delete_disk(&home(), "us-central1-a", "zcd-pg-todo-data")
        .await
        .expect("disk");
    api.delete_address(&home(), "us-central1", "zcd-pg-todo-ip")
        .await
        .expect("address");
    api.delete_firewall(&home(), "zcd-pg-todo-5432")
        .await
        .expect("rule");
    api.delete_subnetwork(&home(), "us-central1", "zcd-net-us-central1")
        .await
        .expect("subnet");
    api.delete_network(&home(), "zcd-net")
        .await
        .expect("network");
    h.server.verify().await;
}

#[tokio::test]
async fn a_failed_operation_and_unsafe_names_are_errors() {
    let h = Harness::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!("{ROOT}/global/networks/zcd-net")))
        .respond_with(json(
            200,
            json!({
                "kind": "compute#operation",
                "name": "operation-1",
                "status": "DONE",
                "httpErrorStatusCode": 400,
                "error": {"errors": [{
                    "code": "RESOURCE_IN_USE_BY_ANOTHER_RESOURCE",
                    "message": "The network resource is already being used",
                }]},
            }),
        ))
        .mount(&h.server)
        .await;
    let api = compute(&h);
    let result = api.delete_network(&home(), "zcd-net").await;
    assert!(
        matches!(&result, Err(err) if err.to_string().contains("RESOURCE_IN_USE_BY_ANOTHER_RESOURCE")),
        "{result:?}"
    );
    let unsafe_name = api.delete_firewall(&home(), "../networks/zcd-net").await;
    assert!(
        matches!(unsafe_name, Err(PortError::InvalidArgument { .. })),
        "{unsafe_name:?}"
    );
    let unsafe_zone = api
        .get_disk(&home(), "us-central1-a/../../x", "zcd-pg-todo-data")
        .await;
    assert!(
        matches!(unsafe_zone, Err(PortError::InvalidArgument { .. })),
        "{unsafe_zone:?}"
    );
    assert_eq!(
        h.requests().await.len(),
        1,
        "only the network deletion was sent"
    );
}

#[tokio::test]
async fn metadata_is_read_with_its_fingerprint_and_written_back_whole() {
    let h = Harness::start().await;
    let zone = Some(("zone", "zones/us-central1-a"));
    Mock::given(method("GET"))
        .and(path(VM))
        .respond_with(json(
            200,
            json!({
                "kind": "compute#instance",
                "name": "zcd-pg-todo-vm",
                "status": "RUNNING",
                "metadata": {
                    "kind": "compute#metadata",
                    "fingerprint": "zr9Xc1Vb0aA=",
                    "items": [
                        {"key": "user-data", "value": "#cloud-config\nold\n"},
                        {"key": "zcd-pg-new-data-disk", "value": "true"},
                        {"key": "google-logging-enabled", "value": "true"},
                        {"key": "no-value"},
                    ],
                },
            }),
        ))
        .mount(&h.server)
        .await;
    // `instances.setMetadata` replaces the whole metadata: every item goes out, with the
    // fingerprint of the read.
    Mock::given(method("POST"))
        .and(path(format!("{VM}/setMetadata")))
        .and(body_json(json!({
            "fingerprint": "zr9Xc1Vb0aA=",
            "items": [
                {"key": "google-logging-enabled", "value": "true"},
                {"key": "no-value", "value": ""},
                {"key": "user-data", "value": "#cloud-config\nnew\n"},
                {"key": "zcd-pg-new-data-disk", "value": "true"},
            ],
        })))
        .respond_with(json(200, running(zone)))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "{ROOT}/zones/us-central1-a/operations/operation-1794830400000-5f1a2b3c4d5e6"
        )))
        .respond_with(json(200, done(zone)))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = compute(&h);
    let (mut items, fingerprint) = api
        .instance_metadata(&vm())
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(fingerprint, "zr9Xc1Vb0aA=");
    assert_eq!(
        items,
        BTreeMap::from([
            ("google-logging-enabled".to_owned(), "true".to_owned()),
            ("no-value".to_owned(), String::new()),
            ("user-data".to_owned(), "#cloud-config\nold\n".to_owned()),
            ("zcd-pg-new-data-disk".to_owned(), "true".to_owned()),
        ])
    );
    items.insert("user-data".into(), "#cloud-config\nnew\n".into());
    api.set_instance_metadata(&vm(), &items, &fingerprint)
        .await
        .expect("written and awaited");
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn a_stale_metadata_fingerprint_is_a_conflict_and_a_missing_vm_is_none() {
    let h = Harness::start().await;
    // What the reference names for a stale fingerprint: 412 `conditionNotMet`.
    Mock::given(method("POST"))
        .and(path(format!("{VM}/setMetadata")))
        .respond_with(json(
            412,
            json!({"error": {
                "code": 412,
                "message": "Supplied fingerprint does not match current metadata fingerprint.",
                "errors": [{"domain": "global", "reason": "conditionNotMet",
                    "message": "Supplied fingerprint does not match current metadata fingerprint.",
                    "locationType": "header", "location": "If-Match"}]
            }}),
        ))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    // A 400 that names the fingerprint means "read it again" too; another 400 does not.
    Mock::given(method("POST"))
        .and(path(format!("{VM}/setMetadata")))
        .respond_with(json(
            400,
            json!({"error": {"code": 400, "message": "Invalid fingerprint.",
                "errors": [{"domain": "global", "reason": "invalid",
                    "message": "Invalid fingerprint."}]}}),
        ))
        .up_to_n_times(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{VM}/setMetadata")))
        .respond_with(json(
            400,
            json!({"error": {"code": 400,
                "message": "Invalid value for field 'resource.items[0].value'.",
                "errors": [{"domain": "global", "reason": "invalid"}]}}),
        ))
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(VM))
        .respond_with(replay_synthetic("error_404.json"))
        .mount(&h.server)
        .await;
    let api = compute(&h);
    let items = BTreeMap::from([("user-data".to_owned(), "#cloud-config\n".to_owned())]);
    for expected in ["412", "400 fingerprint"] {
        let result = api.set_instance_metadata(&vm(), &items, "stale").await;
        assert!(
            matches!(result, Err(PortError::Conflict { .. })),
            "{expected}: {result:?}"
        );
    }
    let other = api.set_instance_metadata(&vm(), &items, "fresh").await;
    assert!(
        matches!(other, Err(PortError::InvalidArgument { .. })),
        "{other:?}"
    );
    assert_eq!(api.instance_metadata(&vm()).await.expect("read"), None);
}
