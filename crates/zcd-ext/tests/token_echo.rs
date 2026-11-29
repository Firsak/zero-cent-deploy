//! The credential of a non-Google adapter never reaches an error or a result: every answer below
//! echoes the request's `Authorization` header back, in the body and in response headers (as a
//! proxy page or a misbehaving server could), for 4xx, 5xx and 2xx answers the adapter cannot
//! use. Neither the `Display` nor the `Debug` form of the outcome contains the credential.
//!
//! wiremock on 127.0.0.1 with `NetworkPolicy::Offline`; static fake credentials.

use std::fmt::Debug;
use std::time::Duration;

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zcd_core::ports::{
    DnsApi, GitHubApi, ImageRegistry, NeonApi, PortError, PublicImage, SecretValue, ZoneId,
};
use zcd_ext::{CloudflareDns, CloudflareToken, DockerHubRegistry, GitHubRest, NeonKey, NeonRest};
use zcd_gcp::{NetworkPolicy, RetryPolicy};

const CLOUDFLARE: &str = "cf-LEAKMARKER-0123456789abcdef";
const NEON: &str = "napi_LEAKMARKER0123456789abcdef";
const GITHUB: &str = "github_pat_11LEAKMARKER0123456789";
const DOCKER_HUB: &str = "dckr-LEAKMARKER-anonymous-pull-token";
const ZONE: &str = "023e105f4ecef8ad9ca31a8372d0c353";

/// Every error status the adapters map, and a few they do not.
const STATUSES: [u16; 10] = [400, 401, 403, 404, 409, 418, 429, 500, 502, 503];

fn retry() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 2,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(2),
    }
}

/// The `Authorization` header the mock server received.
fn authorization(request: &Request) -> String {
    request
        .headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// An answer with `status` and `body(<authorization>)`, the header echoed in response headers
/// too (`Retry-After` included: a value that is no number must not end up anywhere).
/// A JSON body built from the echoed header.
type Body = fn(&str) -> Value;
/// A mock answer chosen at run time.
type Responder = Box<dyn Fn(&Request) -> ResponseTemplate + Send + Sync>;

fn echo(status: u16, body: Body) -> impl Fn(&Request) -> ResponseTemplate {
    move |request: &Request| {
        let auth = authorization(request);
        ResponseTemplate::new(status)
            .set_body_json(body(&auth))
            .insert_header("x-echo-authorization", auth.as_str())
            .insert_header(
                "www-authenticate",
                format!("Bearer error=\"{auth}\"").as_str(),
            )
            .insert_header("retry-after", auth.as_str())
    }
}

/// A non-JSON proxy page that lists the request headers.
fn echo_page(status: u16) -> impl Fn(&Request) -> ResponseTemplate {
    move |request: &Request| {
        let auth = authorization(request);
        ResponseTemplate::new(status)
            .set_body_string(format!("<pre>Authorization: {auth}</pre>"))
            .insert_header("x-echo-authorization", auth.as_str())
    }
}

/// [`echo_page`] when `page`, else [`echo`] of `body`.
fn error_answer(status: u16, page: bool, body: Body) -> Responder {
    if page {
        Box::new(echo_page(status))
    } else {
        Box::new(echo(status, body))
    }
}

/// `text` with JSON escapes decoded leniently, twice (an echo may be double-encoded): `\uXXXX`
/// with surrogate pairs joined and anything invalid as U+FFFD, any other `\X` as `X`. Written
/// apart from the redaction it checks.
fn unescaped(text: &str) -> String {
    let once = |text: &str| {
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::new();
        let mut units: Vec<u16> = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            let unit = (chars[i] == '\\' && chars.get(i + 1) == Some(&'u'))
                .then(|| chars.get(i + 2..i + 6))
                .flatten()
                .filter(|digits| digits.iter().all(char::is_ascii_hexdigit))
                .and_then(|digits| {
                    u16::from_str_radix(&digits.iter().collect::<String>(), 16).ok()
                });
            if let Some(unit) = unit {
                units.push(unit);
                i += 6;
                continue;
            }
            out.push_str(&String::from_utf16_lossy(&units));
            units.clear();
            let escaped = chars[i] == '\\' && i + 1 < chars.len();
            out.push(chars[if escaped { i + 1 } else { i }]);
            i += if escaped { 2 } else { 1 };
        }
        out.push_str(&String::from_utf16_lossy(&units));
        out
    };
    once(&once(text))
}

/// Neither form of `outcome`, as it is or unescaped, holds `secret` or its first half.
fn assert_clean<T: Debug, E: Debug + ToString>(outcome: &Result<T, E>, secret: &str, case: &str) {
    let shown = match outcome {
        Ok(value) => vec![format!("{value:?}")],
        Err(err) => vec![err.to_string(), format!("{err:?}")],
    };
    for shown in shown {
        for text in [unescaped(&shown), shown] {
            assert!(!text.contains(secret), "{case}: credential in {text}");
            assert!(
                !text.contains(&secret[..secret.len() / 2]),
                "{case}: part of the credential in {text}"
            );
        }
    }
}

/// The credential was sent: without it the assertions above would pass vacuously.
async fn assert_sent(server: &MockServer, secret: &str) {
    let requests = server.received_requests().await.expect("recording on");
    assert!(!requests.is_empty(), "no request reached the mock server");
    assert!(
        requests
            .iter()
            .any(|request| authorization(request) == format!("Bearer {secret}")),
        "the credential was never sent"
    );
}

fn error_text<T>(outcome: &Result<T, PortError>) -> String {
    outcome
        .as_ref()
        .err()
        .map(ToString::to_string)
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// Cloudflare
// ---------------------------------------------------------------------------------------------

fn cloudflare(server: &MockServer) -> CloudflareDns {
    CloudflareDns::new(
        CloudflareToken::new(CLOUDFLARE),
        &server.uri(),
        NetworkPolicy::Offline,
        retry(),
    )
    .expect("adapter")
}

fn cloudflare_error(auth: &str) -> Value {
    json!({"success": false, "result": null, "errors": [
        {"code": 1000, "message": format!("request had {auth}")},
        {"code": 7003, "message": auth},
    ]})
}

#[tokio::test]
async fn cloudflare_errors_never_quote_the_token() {
    for status in STATUSES {
        for page in [false, true] {
            let server = MockServer::start().await;
            let answer = error_answer(status, page, cloudflare_error);
            Mock::given(method("GET"))
                .and(path(format!("/zones/{ZONE}/dns_records")))
                .respond_with(answer)
                .mount(&server)
                .await;
            let outcome = cloudflare(&server)
                .list_records(&ZoneId(ZONE.into()), "blog.example.com")
                .await;
            let case = format!("cloudflare {status} page={page}");
            assert!(outcome.is_err(), "{case}");
            assert_clean(&outcome, CLOUDFLARE, &case);
            // The JSON errors are quoted, redacted (a 404 or 409 names only the resource).
            if !page && ![404, 409].contains(&status) {
                assert!(
                    error_text(&outcome).contains("<redacted>"),
                    "{case}: {outcome:?}"
                );
            }
            assert_sent(&server, CLOUDFLARE).await;
        }
    }
}

#[tokio::test]
async fn cloudflare_answers_that_succeed_or_cannot_be_decoded_never_quote_the_token() {
    let cases: [(&str, Body); 3] = [
        // HTTP 200 with `success: false`: the envelope's errors are quoted.
        ("success false", cloudflare_error),
        // A JSON string instead of the envelope: serde quotes it.
        ("not an envelope", |auth| {
            json!(format!("request had {auth}"))
        }),
        // Records whose fields echo the header: they reach plans and backups.
        ("records", |auth| {
            json!({"success": true, "errors": [], "result_info": {"total_pages": 1}, "result": [
                {"id": "rec1", "type": "TXT", "name": "blog.example.com", "content": auth, "ttl": 1},
                {"id": "rec2", "type": "CNAME", "name": "blog.example.com", "content": format!("{auth}.example.net")},
            ]})
        }),
    ];
    for (case, body) in cases {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/zones/{ZONE}/dns_records")))
            .respond_with(echo(200, body))
            .mount(&server)
            .await;
        let outcome = cloudflare(&server)
            .list_records(&ZoneId(ZONE.into()), "blog.example.com")
            .await;
        assert_clean(&outcome, CLOUDFLARE, case);
        let shown = match &outcome {
            Ok(records) => format!("{records:?}"),
            Err(err) => err.to_string(),
        };
        assert!(shown.contains("<redacted>"), "{case}: {shown}");
        assert_sent(&server, CLOUDFLARE).await;
    }
}

// ---------------------------------------------------------------------------------------------
// Neon
// ---------------------------------------------------------------------------------------------

fn neon(server: &MockServer) -> NeonRest {
    NeonRest::new(
        NeonKey::new(NEON),
        &server.uri(),
        NetworkPolicy::Offline,
        retry(),
    )
    .expect("adapter")
}

fn neon_error(auth: &str) -> Value {
    json!({"code": "", "message": format!("request had {auth}")})
}

#[tokio::test]
async fn neon_errors_never_quote_the_key() {
    for status in STATUSES {
        for page in [false, true] {
            let server = MockServer::start().await;
            let answer = error_answer(status, page, neon_error);
            Mock::given(method("GET"))
                .and(path("/projects"))
                .respond_with(answer)
                .mount(&server)
                .await;
            let outcome = neon(&server).list_projects().await;
            let case = format!("neon {status} page={page}");
            assert!(outcome.is_err(), "{case}");
            assert_clean(&outcome, NEON, &case);
            assert_sent(&server, NEON).await;
        }
    }
}

#[tokio::test]
async fn neon_answers_that_cannot_be_used_never_quote_the_key() {
    // Projects that are not a list: serde quotes the string.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/projects"))
        .respond_with(echo(200, |auth| json!({"projects": auth})))
        .mount(&server)
        .await;
    let outcome = neon(&server).list_projects().await;
    assert!(
        matches!(outcome, Err(PortError::Unsupported { .. })),
        "{outcome:?}"
    );
    assert_clean(&outcome, NEON, "projects");
    assert!(error_text(&outcome).contains("<redacted>"), "{outcome:?}");

    // Names that echo the header reach `zcd ls` and the dashboard.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/projects"))
        .respond_with(echo(200, |auth| {
            json!({"projects": [{"id": "quiet-river-12345678", "name": auth, "region_id": auth}]})
        }))
        .mount(&server)
        .await;
    let outcome = neon(&server).list_projects().await;
    assert_clean(&outcome, NEON, "project names");
    assert!(format!("{outcome:?}").contains("<redacted>"), "{outcome:?}");

    // A default branch whose ID echoes the header is refused by the ID check, which quotes it.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/projects/quiet-river-12345678/branches"))
        .respond_with(echo(
            200,
            |auth| json!({"branches": [{"id": auth, "name": "main", "default": true}]}),
        ))
        .mount(&server)
        .await;
    let outcome = neon(&server)
        .connection_uri("quiet-river-12345678", None)
        .await;
    assert!(
        matches!(outcome, Err(PortError::InvalidArgument { .. })),
        "{outcome:?}"
    );
    assert_clean(&outcome, NEON, "branch id");
    assert!(error_text(&outcome).contains("<redacted>"), "{outcome:?}");

    // Database names are listed in the refusal of a branch with several databases.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/projects/quiet-river-12345678/branches/br-main-1/databases",
        ))
        .respond_with(echo(200, |auth| {
            json!({"databases": [
                {"name": auth, "owner_name": "neondb_owner"},
                {"name": "other", "owner_name": auth},
            ]})
        }))
        .mount(&server)
        .await;
    let outcome = neon(&server)
        .connection_uri("quiet-river-12345678", Some("br-main-1"))
        .await;
    assert!(
        matches!(outcome, Err(PortError::FailedPrecondition { .. })),
        "{outcome:?}"
    );
    assert_clean(&outcome, NEON, "database names");
    assert!(error_text(&outcome).contains("<redacted>"), "{outcome:?}");
    assert_sent(&server, NEON).await;
}

// ---------------------------------------------------------------------------------------------
// GitHub
// ---------------------------------------------------------------------------------------------

fn github(server: &MockServer) -> GitHubRest {
    GitHubRest::new(&server.uri(), NetworkPolicy::Offline, retry()).expect("adapter")
}

fn github_error(auth: &str) -> Value {
    json!({"message": format!("Bad credentials for {auth}"), "documentation_url": auth})
}

#[tokio::test]
async fn github_errors_never_quote_the_token() {
    let token = SecretValue::new(GITHUB);
    for status in STATUSES {
        for page in [false, true] {
            let server = MockServer::start().await;
            let answer = error_answer(status, page, github_error);
            Mock::given(method("GET"))
                .and(path("/repos/Firsak/blog"))
                .respond_with(answer)
                .mount(&server)
                .await;
            let outcome = github(&server)
                .check_dispatch_token(&token, "Firsak/blog", "zcd-deploy.yml")
                .await;
            let case = format!("github {status} page={page}");
            assert!(outcome.is_err(), "{case}");
            assert_clean(&outcome, GITHUB, &case);
            assert_sent(&server, GITHUB).await;
        }
    }
}

#[tokio::test]
async fn github_answers_that_succeed_or_cannot_be_decoded_never_quote_the_token() {
    let token = SecretValue::new(GITHUB);
    // A JSON string instead of the repository: serde quotes it.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/Firsak/blog"))
        .respond_with(echo(200, |auth| json!(format!("request had {auth}"))))
        .mount(&server)
        .await;
    let outcome = github(&server)
        .check_dispatch_token(&token, "Firsak/blog", "zcd-deploy.yml")
        .await;
    assert!(
        matches!(outcome, Err(PortError::Unsupported { .. })),
        "{outcome:?}"
    );
    assert_clean(&outcome, GITHUB, "not a repository");
    assert!(error_text(&outcome).contains("<redacted>"), "{outcome:?}");

    // A repository name and scopes that echo the header: zcd quotes the name when it differs
    // from the git remote.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/Firsak/blog"))
        .respond_with(|request: &Request| {
            let auth = authorization(request);
            ResponseTemplate::new(200)
                .set_body_json(json!({"id": 2002, "full_name": auth}))
                .insert_header("x-oauth-scopes", format!("repo, {auth}").as_str())
                .insert_header("github-authentication-token-expiration", auth.as_str())
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/Firsak/blog/actions/workflows/zcd-deploy.yml"))
        .respond_with(echo(200, |auth| json!({"id": 1, "name": auth})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/repos"))
        .respond_with(echo(200, |auth| json!([{"full_name": auth}])))
        .mount(&server)
        .await;
    let outcome = github(&server)
        .check_dispatch_token(&token, "Firsak/blog", "zcd-deploy.yml")
        .await;
    let check = outcome.as_ref().expect("a usable answer");
    assert!(check.full_name.contains("<redacted>"), "{check:?}");
    assert!(
        check
            .oauth_scopes
            .as_deref()
            .is_some_and(|scopes| scopes.contains("<redacted>")),
        "{check:?}"
    );
    assert_eq!(check.expires, None, "an echo is no date");
    assert_clean(&outcome, GITHUB, "repository");
    assert_sent(&server, GITHUB).await;
}

// ---------------------------------------------------------------------------------------------
// Docker Hub
// ---------------------------------------------------------------------------------------------

const MANIFEST: &str = "/registry/v2/library/postgres/manifests/17-alpine";

fn hub(server: &MockServer) -> DockerHubRegistry {
    DockerHubRegistry::new(
        &format!("{}/auth", server.uri()),
        &format!("{}/registry", server.uri()),
        NetworkPolicy::Offline,
        retry(),
    )
    .expect("adapter")
}

fn postgres() -> PublicImage {
    PublicImage {
        registry: "docker.io".into(),
        repository: "library/postgres".into(),
        tag: "17-alpine".into(),
    }
}

async fn mount_token(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/auth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"token": DOCKER_HUB})))
        .mount(server)
        .await;
}

/// A manifest answer with the pull token echoed in the headers (a HEAD answer has no body).
fn manifest_echo(status: u16) -> impl Fn(&Request) -> ResponseTemplate {
    move |request: &Request| {
        let auth = authorization(request);
        ResponseTemplate::new(status)
            .set_body_json(json!({"errors": [{"code": "DENIED", "message": auth}]}))
            .insert_header(
                "www-authenticate",
                format!("Bearer error=\"{auth}\"").as_str(),
            )
            .insert_header("docker-content-digest", auth.as_str())
            .insert_header("retry-after", auth.as_str())
    }
}

#[tokio::test]
async fn docker_hub_errors_never_quote_the_pull_token() {
    // 200 is included: a digest header that echoes the token is no digest.
    for status in [200].into_iter().chain(STATUSES) {
        let server = MockServer::start().await;
        mount_token(&server).await;
        Mock::given(method("HEAD"))
            .and(path(MANIFEST))
            .respond_with(manifest_echo(status))
            .mount(&server)
            .await;
        let outcome = hub(&server).tag_digest(&postgres()).await;
        let case = format!("docker hub {status}");
        assert!(outcome.is_err(), "{case}");
        assert_clean(&outcome, DOCKER_HUB, &case);
        assert_sent(&server, DOCKER_HUB).await;
    }
}

// ---------------------------------------------------------------------------------------------
// Every adapter: escaped echoes, redirects, transport errors
// ---------------------------------------------------------------------------------------------

/// `text` with every character written as a JSON `\uXXXX` escape. serde decodes the escapes
/// before a message or a result quotes the value, so a redaction of the raw bytes alone would
/// miss this echo.
fn json_escaped(text: &str) -> String {
    text.encode_utf16()
        .map(|unit| format!("\\u{unit:04x}"))
        .collect()
}

/// Raw JSON text built from the escaped header.
type Text = fn(&str) -> String;

/// A raw JSON answer whose body `body(<escaped authorization>)` is sent as written.
fn escaped_echo(status: u16, body: Text) -> impl Fn(&Request) -> ResponseTemplate {
    move |request: &Request| {
        let escaped = json_escaped(&authorization(request));
        ResponseTemplate::new(status).set_body_raw(body(&escaped).into_bytes(), "application/json")
    }
}

#[tokio::test]
async fn json_escaped_echoes_never_reach_a_result_or_an_error() {
    // Cloudflare: quoted error messages, an envelope serde cannot decode, record contents.
    let cases: [(u16, Text); 3] = [
        (400, |auth| {
            format!(
                r#"{{"success": false, "errors": [{{"code": 1000, "message": "had {auth}"}}]}}"#
            )
        }),
        (200, |auth| format!(r#""request had {auth}""#)),
        (200, |auth| {
            format!(
                r#"{{"success": true, "errors": [], "result_info": {{"total_pages": 1}}, "result": [
                    {{"id": "rec1", "type": "TXT", "name": "blog.example.com", "content": "{auth}", "ttl": 1}}]}}"#
            )
        }),
    ];
    for (status, body) in cases {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/zones/{ZONE}/dns_records")))
            .respond_with(escaped_echo(status, body))
            .mount(&server)
            .await;
        let outcome = cloudflare(&server)
            .list_records(&ZoneId(ZONE.into()), "blog.example.com")
            .await;
        let case = format!("cloudflare escaped {status}");
        assert_clean(&outcome, CLOUDFLARE, &case);
        let shown = match &outcome {
            Ok(records) => format!("{records:?}"),
            Err(err) => err.to_string(),
        };
        assert!(shown.contains("<redacted>"), "{case}: {shown}");
        assert_sent(&server, CLOUDFLARE).await;
    }

    // Neon: project names reach `zcd ls`; a decode error quotes the string.
    let bodies: [Text; 2] = [
        |auth| {
            format!(
                r#"{{"projects": [{{"id": "quiet-river-12345678", "name": "{auth}", "region_id": "aws-eu-central-1"}}]}}"#
            )
        },
        |auth| format!(r#"{{"projects": "{auth}"}}"#),
    ];
    for body in bodies {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/projects"))
            .respond_with(escaped_echo(200, body))
            .mount(&server)
            .await;
        let outcome = neon(&server).list_projects().await;
        assert_clean(&outcome, NEON, "neon escaped");
        assert!(format!("{outcome:?}").contains("<redacted>"), "{outcome:?}");
        assert_sent(&server, NEON).await;
    }

    // GitHub: a decode error quotes the string.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/Firsak/blog"))
        .respond_with(escaped_echo(200, |auth| format!(r#""request had {auth}""#)))
        .mount(&server)
        .await;
    let outcome = github(&server)
        .check_dispatch_token(&SecretValue::new(GITHUB), "Firsak/blog", "zcd-deploy.yml")
        .await;
    assert!(
        matches!(outcome, Err(PortError::Unsupported { .. })),
        "{outcome:?}"
    );
    assert_clean(&outcome, GITHUB, "github escaped");
    assert!(error_text(&outcome).contains("<redacted>"), "{outcome:?}");
    assert_sent(&server, GITHUB).await;
}

/// A redirect to a URL that carries the echoed header; the body echoes it too.
fn redirect_echo(status: u16) -> impl Fn(&Request) -> ResponseTemplate {
    move |request: &Request| {
        let auth = authorization(request);
        ResponseTemplate::new(status)
            .insert_header(
                "location",
                format!("http://127.0.0.1:9/?t={}", auth.replace(' ', "+")).as_str(),
            )
            .set_body_string(format!("moved: {auth}"))
    }
}

#[tokio::test]
async fn redirects_are_neither_followed_nor_quoted() {
    for status in [301, 302, 303, 307, 308] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(redirect_echo(status))
            .mount(&server)
            .await;
        let case = format!("redirect {status}");
        let outcome = cloudflare(&server)
            .list_records(&ZoneId(ZONE.into()), "blog.example.com")
            .await;
        assert!(outcome.is_err(), "{case}");
        assert_clean(&outcome, CLOUDFLARE, &format!("cloudflare {case}"));
        let outcome = neon(&server).list_projects().await;
        assert!(outcome.is_err(), "{case}");
        assert_clean(&outcome, NEON, &format!("neon {case}"));
        let outcome = github(&server)
            .check_dispatch_token(&SecretValue::new(GITHUB), "Firsak/blog", "zcd-deploy.yml")
            .await;
        assert!(outcome.is_err(), "{case}");
        assert_clean(&outcome, GITHUB, &format!("github {case}"));
        // One request per adapter: none followed the redirect.
        let requests = server.received_requests().await.expect("recording on");
        assert_eq!(requests.len(), 3, "{case}");
    }
}

#[tokio::test]
async fn a_neon_cursor_that_echoes_the_key_never_reaches_a_url() {
    // A full page whose cursor echoes the header: the next request (and any transport error,
    // which names the URL) carries the redacted cursor, not the key.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/projects"))
        .and(wiremock::matchers::query_param_is_missing("cursor"))
        .respond_with(|request: &Request| {
            let projects: Vec<Value> = (0..400)
                .map(|n| json!({"id": format!("p-{n}"), "name": "x", "region_id": "aws-eu-central-1"}))
                .collect();
            ResponseTemplate::new(200).set_body_json(json!({
                "projects": projects,
                "pagination": {"cursor": authorization(request)},
            }))
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/projects"))
        .and(wiremock::matchers::query_param(
            "cursor",
            "Bearer <redacted>",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"projects": []})))
        .expect(1)
        .mount(&server)
        .await;
    let outcome = neon(&server).list_projects().await;
    assert_eq!(outcome.as_ref().map(Vec::len), Ok(400), "{outcome:?}");
    let requests = server.received_requests().await.expect("recording on");
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert!(!request.url.as_str().contains(NEON), "{}", request.url);
    }
    server.verify().await;
    assert_sent(&server, NEON).await;
}

#[tokio::test]
async fn connection_failures_never_quote_the_credential() {
    // Nothing listens on the discard port: every attempt fails to connect, and the error names
    // the URL, never the headers.
    let root = "http://127.0.0.1:9";
    let outcome = CloudflareDns::new(
        CloudflareToken::new(CLOUDFLARE),
        root,
        NetworkPolicy::Offline,
        retry(),
    )
    .expect("adapter")
    .list_records(&ZoneId(ZONE.into()), "blog.example.com")
    .await;
    assert!(
        matches!(outcome, Err(PortError::Unavailable { .. })),
        "{outcome:?}"
    );
    assert_clean(&outcome, CLOUDFLARE, "cloudflare connect");
    let outcome = NeonRest::new(NeonKey::new(NEON), root, NetworkPolicy::Offline, retry())
        .expect("adapter")
        .list_projects()
        .await;
    assert!(
        matches!(outcome, Err(PortError::Unavailable { .. })),
        "{outcome:?}"
    );
    assert_clean(&outcome, NEON, "neon connect");
    let outcome = GitHubRest::new(root, NetworkPolicy::Offline, retry())
        .expect("adapter")
        .check_dispatch_token(&SecretValue::new(GITHUB), "Firsak/blog", "zcd-deploy.yml")
        .await;
    assert!(
        matches!(outcome, Err(PortError::Unavailable { .. })),
        "{outcome:?}"
    );
    assert_clean(&outcome, GITHUB, "github connect");
}

#[tokio::test]
async fn a_docker_hub_token_answer_that_cannot_be_decoded_is_not_quoted() {
    // A bare JSON string instead of `{"token": ...}`: serde would quote it.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/auth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(DOCKER_HUB)))
        .mount(&server)
        .await;
    let outcome = hub(&server).tag_digest(&postgres()).await;
    assert!(
        matches!(outcome, Err(PortError::Unsupported { .. })),
        "{outcome:?}"
    );
    assert_clean(&outcome, DOCKER_HUB, "token answer");
}

// ---------------------------------------------------------------------------------------------
// HTTP probe with a preview password
// ---------------------------------------------------------------------------------------------

const PREVIEW_PASSWORD: &str = "LEAKMARKER-preview-password-0123";
/// `preview:<password>` in base64, as the `Authorization: Basic` header sends it.
const PREVIEW_BASIC: &str = "cHJldmlldzpMRUFLTUFSS0VSLXByZXZpZXctcGFzc3dvcmQtMDEyMw==";

#[tokio::test]
async fn probe_headers_that_echo_the_preview_password_are_redacted() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(|request: &Request| {
            let auth = authorization(request);
            ResponseTemplate::new(401)
                .insert_header(
                    "www-authenticate",
                    format!("Basic realm=\"{auth}\"").as_str(),
                )
                .insert_header("x-echo-password", format!("pw={PREVIEW_PASSWORD}").as_str())
                .insert_header("cache-control", "private, no-store")
        })
        .mount(&server)
        .await;
    let probe =
        zcd_ext::ReqwestProbe::new(NetworkPolicy::Offline, Duration::from_secs(5)).expect("probe");
    let request = zcd_core::ports::HttpProbeRequest {
        url: server.uri(),
        basic_auth: Some(("preview".into(), SecretValue::new(PREVIEW_PASSWORD))),
    };
    let outcome = zcd_core::ports::HttpProbe::get(&probe, &request).await;
    let response = outcome.as_ref().expect("an answer");
    assert_eq!(response.status, 401);
    assert_clean(&outcome, PREVIEW_PASSWORD, "password");
    assert_clean(
        &outcome,
        PREVIEW_BASIC.trim_end_matches('='),
        "basic header",
    );
    assert!(
        response.headers["www-authenticate"].contains("<redacted>"),
        "{response:?}"
    );
    assert!(
        response.headers["x-echo-password"].contains("<redacted>"),
        "{response:?}"
    );
    // Other headers are untouched: audit reads `cache-control`.
    assert_eq!(response.headers["cache-control"], "private, no-store");
    let requests = server.received_requests().await.expect("recording on");
    assert_eq!(
        authorization(&requests[0]),
        format!("Basic {PREVIEW_BASIC}"),
        "the password was sent"
    );
}
