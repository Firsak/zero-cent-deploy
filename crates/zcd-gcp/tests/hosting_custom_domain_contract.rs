//! `customDomains.create` and `customDomains.get` against the answers Firebase Hosting gave when
//! checked live (scrubbed: `example.com` names, a made-up project and site, made-up tokens).
//!
//! * The create answers an operation that is not done and carries only metadata, no response;
//!   polling that operation answered 404. The adapter therefore never polls it and reads the
//!   custom domain itself until it exists.
//! * The domain read back lists the records Firebase asks for in two places:
//!   `requiredDnsUpdates.desired[].records[]` (a CNAME for a subdomain; the A record and the
//!   ownership TXT for an apex) and `cert.verification.dns.desired[].records[]` (the
//!   `_acme-challenge` TXT), each with `requiredAction: "ADD"`.
//!
//! * A deleted custom domain is still returned by GET, with `deleteTime` and `expireTime` (the
//!   purge time) next to its old states and records. A create of the same name replaced it:
//!   about 6 s later GET read a fresh domain with a new `createTime` and neither time.
//!
//! * A record Firebase asks for and finds in DNS is listed under `discovered` with its value as
//!   well (the recorded active domain of `hosting_contract.rs`). The tests that put the
//!   challenge TXT there in the body of the domain created anew build that case from the
//!   recorded shapes; that exact answer was not recorded.
//!
//! A record with `requiredAction: "REMOVE"` was not seen live; the test that adds one to the
//! recorded body pins only that such a record is never presented as one to add. What GET
//! answers in the seconds between a create over a deleted domain and the fresh domain was not
//! recorded; the test assumes the deleted one, the case the adapter must not take as created.

mod common;

use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::matchers::{body_json, method, path, path_regex, query_param};
use zcd_core::ports::{CustomDomain, DnsRecordKind, HostingApi, RequiredDnsRecord, SiteId};
use zcd_core::reconcile::domain::certificate_record_listed;
use zcd_gcp::HostingRest;

use common::*;

const DOMAINS: &str = "/v1beta1/projects/zcd-home-4f2a1c/sites/zcd-home-4f2a1c/customDomains";

fn hosting(h: &Harness) -> HostingRest {
    HostingRest::new(h.client.clone(), home())
}

fn home_site() -> SiteId {
    SiteId(HOME.into())
}

fn record(name: &str, kind: DnsRecordKind, content: &str) -> RequiredDnsRecord {
    RequiredDnsRecord {
        name: name.into(),
        kind,
        content: content.into(),
    }
}

/// Mounts the live create of `domain`: the recorded operation for the POST, 404 for the first
/// read of the domain, then `body`. A poll of the operation would get 404, as live; it must not
/// happen.
async fn mount_live_create(h: &Harness, domain: &str, body: Value) {
    Mock::given(method("POST"))
        .and(path(DOMAINS))
        .and(query_param("customDomainId", domain))
        .respond_with(replay("hosting_custom_domain_create_operation.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex("/operations/"))
        .respond_with(json(
            404,
            json!({"error": {"code": 404, "status": "NOT_FOUND", "message": "not found"}}),
        ))
        .expect(0)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{DOMAINS}/{domain}")))
        .respond_with(json(
            404,
            json!({"error": {"code": 404, "status": "NOT_FOUND", "message": "not yet"}}),
        ))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{DOMAINS}/{domain}")))
        .respond_with(json(200, body))
        .with_priority(2)
        .mount(&h.server)
        .await;
}

fn states(domain: &CustomDomain) -> (&str, &str, &str) {
    (
        domain.host_state.as_str(),
        domain.ownership_state.as_str(),
        domain.cert_state.as_str(),
    )
}

#[test]
fn the_recorded_operation_is_not_done_and_has_no_response() {
    let operation: zcd_gcp::lro::Operation =
        serde_json::from_value(recorded_body("hosting_custom_domain_create_operation.json"))
            .expect("operation");
    assert!(!operation.done);
    assert_eq!(operation.response, None);
    assert_eq!(operation.outcome(), None, "still running");
}

#[tokio::test]
async fn a_live_subdomain_create_reads_the_domain_back_with_its_cname_and_challenge() {
    let h = Harness::start().await;
    mount_live_create(
        &h,
        "blog.example.com",
        recorded_body("hosting_custom_domain_created_subdomain.json"),
    )
    .await;
    let domain = hosting(&h)
        .create_custom_domain(&home_site(), "blog.example.com")
        .await
        .expect("created");
    assert_eq!(domain.domain, "blog.example.com");
    assert_eq!(
        states(&domain),
        ("HOST_UNHOSTED", "OWNERSHIP_MISSING", "CERT_VALIDATING")
    );
    // The ACME name is "discovered" without records: the TXT is still missing.
    assert_eq!(
        domain.required_records,
        [
            record(
                "blog.example.com",
                DnsRecordKind::Cname,
                "zcd-home-4f2a1c.web.app"
            ),
            record(
                "_acme-challenge.blog.example.com",
                DnsRecordKind::Txt,
                "made-up-acme-challenge-of-blog-example-com"
            ),
        ]
    );
    h.server.verify().await;
    // One POST and two reads of the domain (404, then the domain); the operation is never polled.
    let requests = h.requests().await;
    let summary: Vec<(String, String)> = requests
        .iter()
        .map(|r| (r.method.to_string(), r.url.path().to_owned()))
        .collect();
    assert_eq!(
        summary,
        [
            ("POST".to_owned(), DOMAINS.to_owned()),
            ("GET".to_owned(), format!("{DOMAINS}/blog.example.com")),
            ("GET".to_owned(), format!("{DOMAINS}/blog.example.com")),
        ]
    );
    assert_auth_headers(&requests);
}

#[tokio::test]
async fn a_live_apex_create_asks_for_the_a_record_the_ownership_txt_and_the_challenge() {
    let h = Harness::start().await;
    mount_live_create(
        &h,
        "example.com",
        recorded_body("hosting_custom_domain_created_apex.json"),
    )
    .await;
    let domain = hosting(&h)
        .create_custom_domain(&home_site(), "example.com")
        .await
        .expect("created");
    assert_eq!(
        states(&domain),
        ("HOST_UNHOSTED", "OWNERSHIP_MISSING", "CERT_VALIDATING")
    );
    assert_eq!(
        domain.required_records,
        [
            record("example.com", DnsRecordKind::A, "199.36.158.100"),
            record(
                "example.com",
                DnsRecordKind::Txt,
                "hosting-site=zcd-home-4f2a1c"
            ),
            record(
                "_acme-challenge.example.com",
                DnsRecordKind::Txt,
                "made-up-acme-challenge-of-example-com"
            ),
        ]
    );
    h.server.verify().await;
}

#[tokio::test]
async fn records_firebase_wants_removed_or_already_sees_are_not_presented_as_ones_to_add() {
    // The recorded apex body, plus a REMOVE of an old address record and, already in DNS, the
    // ownership TXT.
    let mut body = recorded_body("hosting_custom_domain_created_apex.json");
    let desired = body["requiredDnsUpdates"]["desired"][0]["records"]
        .as_array_mut()
        .expect("desired records");
    desired.push(json!({
        "domainName": "example.com",
        "type": "A",
        "rdata": "192.0.2.10",
        "requiredAction": "REMOVE"
    }));
    body["requiredDnsUpdates"]["discovered"] = json!([{
        "domainName": "example.com",
        "records": [
            {"domainName": "example.com", "type": "A", "rdata": "192.0.2.10"},
            {"domainName": "example.com", "type": "TXT", "rdata": "hosting-site=zcd-home-4f2a1c"}
        ]
    }]);
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{DOMAINS}/example.com")))
        .respond_with(json(200, body))
        .expect(1)
        .mount(&h.server)
        .await;
    let domain = hosting(&h)
        .get_custom_domain(&home_site(), "example.com")
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(
        domain.required_records,
        [
            record("example.com", DnsRecordKind::A, "199.36.158.100"),
            record(
                "_acme-challenge.example.com",
                DnsRecordKind::Txt,
                "made-up-acme-challenge-of-example-com"
            ),
        ]
    );
    // The ownership TXT Firebase finds is in place; the record to remove is in neither list.
    assert_eq!(
        domain.present_records,
        [record(
            "example.com",
            DnsRecordKind::Txt,
            "hosting-site=zcd-home-4f2a1c"
        )]
    );
    h.server.verify().await;
}

/// The recorded domain created anew, with `discovered` of its `_acme-challenge` name holding
/// `value`: a TXT record left in DNS, by the deleted domain or by hand.
fn recreated_with_challenge_in_dns(value: &str) -> Value {
    let mut body = recorded_body("hosting_custom_domain_recreated.json");
    body["cert"]["verification"]["dns"]["discovered"] = json!([{
        "domainName": "_acme-challenge.shop.example.com",
        "records": [
            {"domainName": "_acme-challenge.shop.example.com.", "type": "TXT", "rdata": value}
        ]
    }]);
    body
}

#[tokio::test]
async fn a_challenge_record_already_in_dns_is_listed_as_present_and_counts_as_listed() {
    let name = "shop.example.com";
    let challenge = "made-up-acme-challenge-of-shop-example-com";
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{DOMAINS}/{name}")))
        .respond_with(json(200, recreated_with_challenge_in_dns(challenge)))
        .expect(1)
        .mount(&h.server)
        .await;
    let domain = hosting(&h)
        .get_custom_domain(&home_site(), name)
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(
        domain.required_records,
        [record(
            name,
            DnsRecordKind::Cname,
            "zcd-home-4f2a1c.web.app"
        )]
    );
    assert_eq!(
        domain.present_records,
        [record(
            "_acme-challenge.shop.example.com",
            DnsRecordKind::Txt,
            challenge
        )]
    );
    // Firebase asks for it and finds it: nothing left to wait for.
    assert!(certificate_record_listed(name, &domain), "{domain:?}");
    h.server.verify().await;
}

#[tokio::test]
async fn a_challenge_record_in_dns_with_another_value_is_still_missing() {
    let name = "shop.example.com";
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{DOMAINS}/{name}")))
        .respond_with(json(
            200,
            recreated_with_challenge_in_dns("challenge-of-the-deleted-domain"),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let domain = hosting(&h)
        .get_custom_domain(&home_site(), name)
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(
        domain.required_records,
        [
            record(name, DnsRecordKind::Cname, "zcd-home-4f2a1c.web.app"),
            record(
                "_acme-challenge.shop.example.com",
                DnsRecordKind::Txt,
                "made-up-acme-challenge-of-shop-example-com"
            ),
        ]
    );
    assert!(domain.present_records.is_empty(), "{domain:?}");
    h.server.verify().await;
}

#[tokio::test]
async fn a_deleted_domain_reads_with_its_delete_and_purge_times_and_its_old_states() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{DOMAINS}/shop.example.com")))
        .respond_with(replay("hosting_custom_domain_soft_deleted.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let domain = hosting(&h)
        .get_custom_domain(&home_site(), "shop.example.com")
        .await
        .expect("read")
        .expect("a deleted domain is still returned");
    assert!(domain.is_deleted());
    assert_eq!(
        domain.deleted_at.as_deref(),
        Some("2026-11-28T20:15:18.877738403Z")
    );
    assert_eq!(
        domain.purge_at.as_deref(),
        Some("2026-12-28T20:15:18.877738403Z")
    );
    // Its states and records stay as they were before the delete.
    assert_eq!(
        states(&domain),
        ("HOST_UNHOSTED", "OWNERSHIP_MISSING", "CERT_VALIDATING")
    );
    assert_eq!(domain.required_records.len(), 2, "{domain:?}");
    h.server.verify().await;
}

#[tokio::test]
async fn a_create_over_a_deleted_domain_waits_for_the_fresh_one() {
    let h = Harness::start().await;
    let name = "shop.example.com";
    // The recorded create operation, for this name.
    let mut operation = recorded_body("hosting_custom_domain_create_operation.json");
    operation["name"] = json!(
        operation["name"]
            .as_str()
            .expect("operation name")
            .replace("blog.example.com", name)
    );
    Mock::given(method("POST"))
        .and(path(DOMAINS))
        .and(query_param("customDomainId", name))
        .and(body_json(json!({})))
        .respond_with(json(200, operation))
        .expect(1)
        .mount(&h.server)
        .await;
    // Right after the create GET may still answer the deleted domain; then the fresh one.
    Mock::given(method("GET"))
        .and(path(format!("{DOMAINS}/{name}")))
        .respond_with(replay("hosting_custom_domain_soft_deleted.json"))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{DOMAINS}/{name}")))
        .respond_with(replay("hosting_custom_domain_recreated.json"))
        .with_priority(2)
        .mount(&h.server)
        .await;
    let created = hosting(&h)
        .create_custom_domain(&home_site(), name)
        .await
        .expect("created anew");
    assert!(!created.is_deleted(), "{created:?}");
    assert_eq!(created.purge_at, None);
    // A fresh `updateTime`, unlike the deleted domain's (its delete time).
    assert_eq!(
        created.updated_at.as_deref(),
        Some("2026-11-28T23:48:37.780758406Z")
    );
    assert!(created.present_records.is_empty(), "{created:?}");
    assert_eq!(
        states(&created),
        ("HOST_UNHOSTED", "OWNERSHIP_MISSING", "CERT_VALIDATING")
    );
    assert_eq!(
        created.required_records,
        [
            record(name, DnsRecordKind::Cname, "zcd-home-4f2a1c.web.app"),
            record(
                "_acme-challenge.shop.example.com",
                DnsRecordKind::Txt,
                "made-up-acme-challenge-of-shop-example-com"
            ),
        ]
    );
    h.server.verify().await;
    // One POST, then reads until the domain is no longer the deleted one.
    let summary: Vec<String> = h
        .requests()
        .await
        .iter()
        .map(|r| r.method.to_string())
        .collect();
    assert_eq!(summary, ["POST", "GET", "GET"]);
}
