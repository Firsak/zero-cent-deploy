//! `CloudflareDns` against synthetic Cloudflare API v4 answers (`zcd domain`).
//!
//! * wiremock on 127.0.0.1 with `NetworkPolicy::Offline`: anything but the local mock server is
//!   refused before a socket is opened;
//! * fixtures in `tests/fixtures/synthetic/` are hand-built from the Cloudflare API reference
//!   (assumed shapes: envelope, pagination `result_info`, error codes, CAA `data`);
//! * the token is a fake and must never appear in a request other than its header, in `Debug`
//!   output or in an error.

use std::time::Duration;

use serde_json::{Value, json};
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zcd_core::ports::{DnsApi, DnsRecordKind, DnsRecordSpec, PortError, ZoneId};
use zcd_ext::{CloudflareDns, CloudflareToken};
use zcd_gcp::{NetworkPolicy, RetryPolicy};

const TOKEN: &str = "cf-test-token-0123456789";
const ZONE: &str = "023e105f4ecef8ad9ca31a8372d0c353";

fn fixture(name: &str) -> ResponseTemplate {
    let relative = format!("tests/fixtures/synthetic/{name}");
    let response =
        zcd_testkit::recorded!(&relative).unwrap_or_else(|err| panic!("fixture {name}: {err}"));
    ResponseTemplate::new(response.status).set_body_json(response.body)
}

fn fast_retry() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 3,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
    }
}

fn dns(server: &MockServer) -> CloudflareDns {
    CloudflareDns::new(
        CloudflareToken::new(TOKEN),
        &server.uri(),
        NetworkPolicy::Offline,
        fast_retry(),
    )
    .expect("adapter")
}

fn zone() -> ZoneId {
    ZoneId(ZONE.into())
}

async fn requests(server: &MockServer) -> Vec<Request> {
    server.received_requests().await.expect("recording on")
}

#[tokio::test]
async fn the_zone_is_found_from_the_most_specific_parent_with_the_bearer_token() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(query_param("name", "blog.example.com"))
        .and(query_param("status", "active"))
        .respond_with(fixture("cloudflare_zones_empty.json"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(query_param("name", "example.com"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(fixture("cloudflare_zones_example.json"))
        .expect(1)
        .mount(&server)
        .await;
    let api = dns(&server);
    assert_eq!(api.find_zone("Blog.Example.com.").await, Ok(Some(zone())));
    server.verify().await;
    // `com` alone is never asked for.
    assert_eq!(requests(&server).await.len(), 2);
}

#[tokio::test]
async fn an_unknown_domain_has_no_zone() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .respond_with(fixture("cloudflare_zones_empty.json"))
        .expect(2)
        .mount(&server)
        .await;
    assert_eq!(dns(&server).find_zone("a.example.org").await, Ok(None));
    server.verify().await;
}

#[tokio::test]
async fn records_of_a_name_are_listed_across_pages_with_caa_content() {
    let server = MockServer::start().await;
    let records = format!("/zones/{ZONE}/dns_records");
    Mock::given(method("GET"))
        .and(path(records.as_str()))
        .and(query_param("name", "blog.example.com"))
        .and(query_param("page", "1"))
        .respond_with(fixture("cloudflare_records_page1.json"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(records.as_str()))
        .and(query_param("page", "2"))
        .respond_with(fixture("cloudflare_records_page2.json"))
        .expect(1)
        .mount(&server)
        .await;
    let listed = dns(&server)
        .list_records(&zone(), "blog.example.com")
        .await
        .expect("listed");
    let summary: Vec<(DnsRecordKind, &str, bool)> = listed
        .iter()
        .map(|r| (r.spec.kind.clone(), r.spec.content.as_str(), r.spec.proxied))
        .collect();
    assert_eq!(
        summary,
        [
            (DnsRecordKind::A, "203.0.113.10", true),
            (DnsRecordKind::Aaaa, "2001:db8::10", true),
            (DnsRecordKind::Caa, "0 issue \"letsencrypt.org\"", false),
        ]
    );
    server.verify().await;
}

#[tokio::test]
async fn records_are_created_grey_cloud_replaced_and_deleted() {
    let server = MockServer::start().await;
    let records = format!("/zones/{ZONE}/dns_records");
    Mock::given(method("POST"))
        .and(path(records.as_str()))
        .and(body_json(json!({
            "type": "TXT", "name": "_acme-challenge.blog.example.com",
            "content": "acme-token-1", "ttl": 300,
        })))
        .respond_with(fixture("cloudflare_record_created.json"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("{records}/372e67954025e0ba6aaa6d586b9e0b59")))
        .and(body_json(json!({
            "type": "A", "name": "blog.example.com", "content": "199.36.158.100",
            "ttl": 300, "proxied": false,
        })))
        .respond_with(fixture("cloudflare_record_replaced.json"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("{records}/372e67954025e0ba6aaa6d586b9e0b60")))
        .respond_with(fixture("cloudflare_record_deleted.json"))
        .expect(1)
        .mount(&server)
        .await;
    let api = dns(&server);
    let created = api
        .create_record(
            &zone(),
            &DnsRecordSpec {
                name: "_acme-challenge.blog.example.com".into(),
                kind: DnsRecordKind::Txt,
                content: "acme-token-1".into(),
                ttl: 300,
                proxied: false,
            },
        )
        .await
        .expect("created");
    assert_eq!(created.id, "9a7806061c88ada191ed06f989cc3dac");
    let replaced = api
        .update_record(
            &zone(),
            "372e67954025e0ba6aaa6d586b9e0b59",
            &DnsRecordSpec {
                name: "blog.example.com".into(),
                kind: DnsRecordKind::A,
                content: "199.36.158.100".into(),
                ttl: 300,
                proxied: false,
            },
        )
        .await
        .expect("replaced");
    assert!(!replaced.spec.proxied);
    api.delete_record(&zone(), "372e67954025e0ba6aaa6d586b9e0b60")
        .await
        .expect("deleted");
    assert!(matches!(
        api.delete_record(&zone(), "../zones").await,
        Err(PortError::InvalidArgument { .. })
    ));
    server.verify().await;
}

#[tokio::test]
async fn a_create_is_never_repeated_after_a_5xx_but_reads_are() {
    let server = MockServer::start().await;
    let records = format!("/zones/{ZONE}/dns_records");
    Mock::given(method("POST"))
        .and(path(records.as_str()))
        .respond_with(ResponseTemplate::new(502))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(records.as_str()))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(records.as_str()))
        .and(query_param("page", "1"))
        .respond_with(fixture("cloudflare_records_page1.json"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(records.as_str()))
        .and(query_param("page", "2"))
        .respond_with(fixture("cloudflare_records_page2.json"))
        .mount(&server)
        .await;
    let api = dns(&server);
    let spec = DnsRecordSpec {
        name: "blog.example.com".into(),
        kind: DnsRecordKind::A,
        content: "199.36.158.100".into(),
        ttl: 1,
        proxied: false,
    };
    assert!(matches!(
        api.create_record(&zone(), &spec).await,
        Err(PortError::Unavailable { .. })
    ));
    let listed = api
        .list_records(&zone(), "blog.example.com")
        .await
        .expect("retried read");
    assert_eq!(listed.len(), 3);
    server.verify().await;
    let posts = requests(&server)
        .await
        .iter()
        .filter(|r| r.method.as_str() == "POST")
        .count();
    assert_eq!(posts, 1);
}

#[tokio::test]
async fn api_errors_map_to_port_errors_without_the_token() {
    let server = MockServer::start().await;
    let records = format!("/zones/{ZONE}/dns_records");
    Mock::given(method("POST"))
        .and(path(records.as_str()))
        .respond_with(fixture("cloudflare_error_record_exists.json"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .respond_with(fixture("cloudflare_error_auth.json"))
        .mount(&server)
        .await;
    let api = dns(&server);
    let spec = DnsRecordSpec {
        name: "blog.example.com".into(),
        kind: DnsRecordKind::A,
        content: "199.36.158.100".into(),
        ttl: 1,
        proxied: false,
    };
    assert!(matches!(
        api.create_record(&zone(), &spec).await,
        Err(PortError::AlreadyExists { .. })
    ));
    let rejected = api.find_zone("example.com").await;
    assert!(
        matches!(&rejected, Err(PortError::Unauthenticated { message }) if message.contains("CLOUDFLARE_API_TOKEN")),
        "{rejected:?}"
    );
    assert!(!format!("{rejected:?}").contains(TOKEN));
    assert!(!format!("{api:?}").contains(TOKEN));
    // MX and other types are never written.
    let mx = DnsRecordSpec {
        kind: DnsRecordKind::Other("MX".into()),
        ..spec
    };
    assert!(matches!(
        api.create_record(&zone(), &mx).await,
        Err(PortError::Forbidden { .. })
    ));
    let sent: Value = requests(&server).await[0].body_json().expect("body");
    assert!(!sent.to_string().contains(TOKEN));
}

#[tokio::test]
async fn offline_mode_refuses_cloudflare_before_any_connection() {
    let api = CloudflareDns::new(
        CloudflareToken::new(TOKEN),
        zcd_ext::cloudflare::CLOUDFLARE_ENDPOINT,
        NetworkPolicy::Offline,
        fast_retry(),
    )
    .expect("adapter");
    assert_eq!(
        api.find_zone("example.com").await,
        Err(PortError::Offline {
            host: "api.cloudflare.com".into()
        })
    );
    assert_eq!(
        api.list_records(&zone(), "example.com").await,
        Err(PortError::Offline {
            host: "api.cloudflare.com".into()
        })
    );
}
