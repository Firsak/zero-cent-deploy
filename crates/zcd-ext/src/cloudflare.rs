//! [`DnsApi`] over the Cloudflare API v4 (`zcd domain`).
//!
//! * Token: a custom API token with `Zone: Read` and `DNS: Edit` on the zone (the pair verified
//!   live) from [`TOKEN_ENV`]; it lives only in the process environment of the human's terminal
//!   (never in CI). It is sent as a bearer header marked sensitive, `Debug` prints `<redacted>`,
//!   and no error message contains it.
//! * `ZCD_OFFLINE`: every URL is checked with the same [`NetworkPolicy`] as the Google
//!   adapters before anything else happens.
//! * Retries: the method-aware rule of `zcd_gcp::http::is_retryable` (POST only on 429 and
//!   connect errors: a repeated create could add a duplicate record).
//! * Zones: `GET zones?name=<candidate>&status=active`, trying the domain and each parent down
//!   to two labels, most specific first. Records: `GET zones/{z}/dns_records?name=<fqdn>`
//!   (paginated), `POST` create, `PUT` replace, `DELETE`.
//! * CAA records are written as structured `data` (`flags`, `tag`, `value`) parsed from the
//!   `0 issue "pki.goog"` content form, and read back in that form.
//!
//! Assumed (Cloudflare API reference, not exercised live): the envelope `{success, errors[],
//! result, result_info}`, error codes 81053/81057/81058 for an existing record, 10000/9109 for a
//! rejected token, and the CAA `data` shape.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use reqwest::{Method, StatusCode, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use zcd_core::ports::{DnsApi, DnsRecord, DnsRecordKind, DnsRecordSpec, PortError, ZoneId};
use zcd_gcp::http::{Failure, is_retryable, parse_retry_after, without_token};
use zcd_gcp::{NetworkPolicy, RetryPolicy};

/// Environment variable holding the Cloudflare API token.
pub const TOKEN_ENV: &str = "CLOUDFLARE_API_TOKEN";
/// Production API root.
pub const CLOUDFLARE_ENDPOINT: &str = "https://api.cloudflare.com/client/v4/";
/// Records per listing page (the API's maximum is 5000; zcd lists one name at a time).
const PER_PAGE: &str = "100";
/// Cloudflare error codes for "a record like this already exists".
const RECORD_EXISTS: [i64; 3] = [81053, 81057, 81058];
/// Cloudflare error codes for a missing, malformed or rejected token.
const TOKEN_REJECTED: [i64; 2] = [9109, 10000];

/// Cloudflare API token. `Debug` never prints it.
#[derive(Clone, PartialEq, Eq)]
pub struct CloudflareToken(String);

impl CloudflareToken {
    /// Wraps a token.
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    /// Reads [`TOKEN_ENV`]; [`PortError::Unauthenticated`] when it is unset or empty.
    pub fn from_env() -> Result<Self, PortError> {
        Self::from_env_value(std::env::var(TOKEN_ENV).ok())
    }

    /// Interprets a value of [`TOKEN_ENV`] (tests pass it directly).
    pub fn from_env_value(value: Option<String>) -> Result<Self, PortError> {
        match value.map(|token| token.trim().to_owned()) {
            Some(token) if !token.is_empty() => Ok(Self(token)),
            _ => Err(PortError::Unauthenticated {
                message: format!(
                    "{TOKEN_ENV} is not set; create a custom Cloudflare API token with Zone: Read \
                     and DNS: Edit on the domain's zone and export it in this terminal only \
                     (never in CI)"
                ),
            }),
        }
    }

    fn header(&self) -> Result<HeaderValue, PortError> {
        let mut value = HeaderValue::from_str(&format!("Bearer {}", self.0)).map_err(|_| {
            PortError::Unauthenticated {
                message: format!("{TOKEN_ENV} contains characters not allowed in an HTTP header"),
            }
        })?;
        value.set_sensitive(true);
        Ok(value)
    }
}

impl fmt::Debug for CloudflareToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CloudflareToken(<redacted>)")
    }
}

/// Cloudflare DNS adapter.
pub struct CloudflareDns {
    http: reqwest::Client,
    token: CloudflareToken,
    root: Url,
    network: NetworkPolicy,
    retry: RetryPolicy,
}

impl fmt::Debug for CloudflareDns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareDns")
            .field("token", &self.token)
            .field("root", &self.root.as_str())
            .field("network", &self.network)
            .finish()
    }
}

impl CloudflareDns {
    /// Production adapter: token from [`TOKEN_ENV`], `ZCD_OFFLINE` from the environment.
    pub fn from_env() -> Result<Self, PortError> {
        Self::new(
            CloudflareToken::from_env()?,
            CLOUDFLARE_ENDPOINT,
            NetworkPolicy::from_env(),
            RetryPolicy::default(),
        )
    }

    /// Adapter against `root` (tests: a local mock server). Creating it opens no connection.
    pub fn new(
        token: CloudflareToken,
        root: &str,
        network: NetworkPolicy,
        retry: RetryPolicy,
    ) -> Result<Self, PortError> {
        let normalized = if root.ends_with('/') {
            root.to_owned()
        } else {
            format!("{root}/")
        };
        let root = Url::parse(&normalized).map_err(|err| PortError::InvalidArgument {
            message: format!("`{root}` is not an API root URL: {err}"),
        })?;
        let mut builder = reqwest::Client::builder()
            .user_agent(concat!("zcd/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            // The offline check sees only the first URL; the API does not redirect.
            .redirect(reqwest::redirect::Policy::none());
        if network.is_offline() {
            builder = builder.no_proxy();
        }
        let http = builder.build().map_err(|err| PortError::Unavailable {
            message: format!("cannot initialise the HTTP client: {err}"),
        })?;
        Ok(Self {
            http,
            token,
            root,
            network,
            retry,
        })
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        let url = self
            .root
            .join(relative)
            .map_err(|err| PortError::InvalidArgument {
                message: format!("cannot build a Cloudflare URL for `{relative}`: {err}"),
            })?;
        if url.origin() == self.root.origin() && url.path().starts_with(self.root.path()) {
            Ok(url)
        } else {
            Err(PortError::InvalidArgument {
                message: format!("`{relative}` leaves the Cloudflare API root"),
            })
        }
    }

    /// Sends one logical request with retries and decodes the envelope's `result`.
    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: Option<&Value>,
        resource: &str,
    ) -> Result<Envelope<T>, PortError> {
        // Offline refusal first: no header is built, no DNS lookup, no socket.
        self.network.check(&url)?;
        let body =
            body.map(serde_json::to_vec)
                .transpose()
                .map_err(|err| PortError::InvalidArgument {
                    message: format!("cannot encode the request body: {err}"),
                })?;
        let max_attempts = self.retry.max_attempts.max(1);
        let mut attempt = 1;
        loop {
            let mut request = self
                .http
                .request(method.clone(), url.clone())
                .header(AUTHORIZATION, self.token.header()?);
            if let Some(body) = &body {
                request = request
                    .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
                    .body(body.clone());
            }
            let retry_after = match request.send().await {
                Ok(response) => {
                    let status = response.status();
                    let retry_after = parse_retry_after(response.headers());
                    let bytes = response
                        .bytes()
                        .await
                        .map_err(|err| PortError::Unavailable {
                            message: format!(
                                "{method} {resource}: reading the Cloudflare response failed: \
                                 {err}"
                            ),
                        })?;
                    // An answer that echoes the token (a proxy page, a misbehaving server) is
                    // redacted before anything quotes it: error messages, decode errors, records.
                    let bytes = without_token(&bytes, self.token.0.as_bytes());
                    if status.is_success() {
                        return decode(&bytes, status, resource);
                    }
                    if !is_retryable(&method, Failure::Status(status)) || attempt >= max_attempts {
                        return Err(error_from(status, &bytes, resource));
                    }
                    retry_after
                }
                Err(err) => {
                    let failure = if err.is_connect() {
                        Failure::Connect
                    } else if err.is_timeout() {
                        Failure::Timeout
                    } else {
                        Failure::Other
                    };
                    if !is_retryable(&method, failure) || attempt >= max_attempts {
                        // reqwest errors name the URL, never the headers: no token here.
                        return Err(PortError::Unavailable {
                            message: format!(
                                "{method} {resource} failed after {attempt} attempt(s): {err}"
                            ),
                        });
                    }
                    None
                }
            };
            let delay = retry_after
                .map(|delay| delay.min(self.retry.max_backoff))
                .unwrap_or_else(|| self.retry.backoff(attempt));
            tokio::time::sleep(delay).await;
            attempt += 1;
        }
    }

    /// `GET` every page of a record listing.
    async fn list_pages(&self, base: Url, resource: &str) -> Result<Vec<WireRecord>, PortError> {
        let mut records = Vec::new();
        let mut page = 1u32;
        loop {
            let mut url = base.clone();
            url.query_pairs_mut()
                .append_pair("per_page", PER_PAGE)
                .append_pair("page", &page.to_string());
            let envelope: Envelope<Vec<WireRecord>> =
                self.call(Method::GET, url, None, resource).await?;
            records.extend(envelope.result.unwrap_or_default());
            let total = envelope.result_info.and_then(|info| info.total_pages);
            match total {
                Some(total) if page < total => page += 1,
                _ => return Ok(records),
            }
        }
    }
}

/// Lower case without a trailing dot: the form Cloudflare stores names in.
fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Checks a DNS name: labels of `[a-z0-9_-]` separated by single dots.
fn dns_name(name: &str) -> Result<String, PortError> {
    let name = normalize(name);
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        });
    if valid {
        Ok(name)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{name}` is not a DNS name"),
        })
    }
}

/// Zone and record IDs are opaque hex strings; nothing else may reach a path.
fn object_id<'a>(kind: &str, id: &'a str) -> Result<&'a str, PortError> {
    if !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Ok(id)
    } else {
        Err(PortError::InvalidArgument {
            message: format!("`{id}` is not a Cloudflare {kind} ID"),
        })
    }
}

fn kind_to_wire(kind: &DnsRecordKind) -> Result<&'static str, PortError> {
    match kind {
        DnsRecordKind::A => Ok("A"),
        DnsRecordKind::Aaaa => Ok("AAAA"),
        DnsRecordKind::Cname => Ok("CNAME"),
        DnsRecordKind::Txt => Ok("TXT"),
        DnsRecordKind::Caa => Ok("CAA"),
        DnsRecordKind::Other(other) => Err(PortError::Forbidden {
            message: format!("zcd never writes {other} records"),
        }),
    }
}

fn kind_from_wire(kind: &str) -> DnsRecordKind {
    match kind {
        "A" => DnsRecordKind::A,
        "AAAA" => DnsRecordKind::Aaaa,
        "CNAME" => DnsRecordKind::Cname,
        "TXT" => DnsRecordKind::Txt,
        "CAA" => DnsRecordKind::Caa,
        other => DnsRecordKind::Other(other.to_owned()),
    }
}

/// Parses CAA content `<flags> <tag> "<value>"` into Cloudflare's `data` object.
fn caa_data(content: &str) -> Result<Value, PortError> {
    let invalid = || PortError::InvalidArgument {
        message: format!("`{content}` is not CAA content of the form 0 issue \"pki.goog\""),
    };
    let mut parts = content.trim().splitn(3, ' ');
    let flags: u8 = parts
        .next()
        .and_then(|flags| flags.parse().ok())
        .ok_or_else(invalid)?;
    let tag = parts
        .next()
        .filter(|tag| !tag.is_empty() && tag.bytes().all(|b| b.is_ascii_alphanumeric()))
        .ok_or_else(invalid)?;
    let value = parts
        .next()
        .map(|value| value.trim().trim_matches('"'))
        .filter(|value| !value.is_empty())
        .ok_or_else(invalid)?;
    Ok(json!({ "flags": flags, "tag": tag, "value": value }))
}

/// The JSON body of a create or replace.
fn record_to_wire(spec: &DnsRecordSpec) -> Result<Value, PortError> {
    let kind = kind_to_wire(&spec.kind)?;
    let mut wire = Map::new();
    wire.insert("type".into(), json!(kind));
    wire.insert("name".into(), json!(dns_name(&spec.name)?));
    // TTL 1 means "automatic" to Cloudflare.
    wire.insert("ttl".into(), json!(spec.ttl.max(1)));
    match spec.kind {
        DnsRecordKind::Caa => {
            wire.insert("data".into(), caa_data(&spec.content)?);
        }
        _ => {
            wire.insert("content".into(), json!(spec.content));
        }
    }
    // Only these types can be proxied; Firebase records are always grey cloud.
    if matches!(
        spec.kind,
        DnsRecordKind::A | DnsRecordKind::Aaaa | DnsRecordKind::Cname
    ) {
        wire.insert("proxied".into(), json!(spec.proxied));
    }
    Ok(Value::Object(wire))
}

#[async_trait]
impl DnsApi for CloudflareDns {
    async fn find_zone(&self, domain: &str) -> Result<Option<ZoneId>, PortError> {
        let domain = dns_name(domain)?;
        let labels: Vec<&str> = domain.split('.').collect();
        // `a.b.example.com` → `a.b.example.com`, `b.example.com`, `example.com`.
        for start in 0..labels.len().saturating_sub(1) {
            let candidate = labels[start..].join(".");
            let mut url = self.url("zones")?;
            url.query_pairs_mut()
                .append_pair("name", &candidate)
                .append_pair("status", "active");
            let envelope: Envelope<Vec<WireZone>> =
                self.call(Method::GET, url, None, "zones").await?;
            if let Some(zone) = envelope
                .result
                .unwrap_or_default()
                .into_iter()
                .find(|zone| normalize(&zone.name) == candidate)
            {
                return Ok(Some(ZoneId(object_id("zone", &zone.id)?.to_owned())));
            }
        }
        Ok(None)
    }

    async fn list_records(&self, zone: &ZoneId, name: &str) -> Result<Vec<DnsRecord>, PortError> {
        let name = dns_name(name)?;
        let resource = format!("zones/{}/dns_records", object_id("zone", &zone.0)?);
        let mut url = self.url(&resource)?;
        url.query_pairs_mut().append_pair("name", &name);
        self.list_pages(url, &resource)
            .await?
            .into_iter()
            // The filter is the server's; a record of another name is never reported.
            .filter(|record| normalize(&record.name) == name)
            .map(record_from_wire)
            .collect()
    }

    async fn create_record(
        &self,
        zone: &ZoneId,
        spec: &DnsRecordSpec,
    ) -> Result<DnsRecord, PortError> {
        let resource = format!("zones/{}/dns_records", object_id("zone", &zone.0)?);
        let body = record_to_wire(spec)?;
        let envelope: Envelope<WireRecord> = self
            .call(Method::POST, self.url(&resource)?, Some(&body), &resource)
            .await?;
        result(envelope, &resource).and_then(record_from_wire)
    }

    async fn update_record(
        &self,
        zone: &ZoneId,
        record_id: &str,
        spec: &DnsRecordSpec,
    ) -> Result<DnsRecord, PortError> {
        let resource = format!(
            "zones/{}/dns_records/{}",
            object_id("zone", &zone.0)?,
            object_id("record", record_id)?
        );
        let body = record_to_wire(spec)?;
        let envelope: Envelope<WireRecord> = self
            .call(Method::PUT, self.url(&resource)?, Some(&body), &resource)
            .await?;
        result(envelope, &resource).and_then(record_from_wire)
    }

    async fn delete_record(&self, zone: &ZoneId, record_id: &str) -> Result<(), PortError> {
        let resource = format!(
            "zones/{}/dns_records/{}",
            object_id("zone", &zone.0)?,
            object_id("record", record_id)?
        );
        let _: Envelope<Value> = self
            .call(Method::DELETE, self.url(&resource)?, None, &resource)
            .await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Wire
// ---------------------------------------------------------------------------------------------

/// Cloudflare's response envelope.
#[derive(Deserialize)]
struct Envelope<T> {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    errors: Vec<WireError>,
    #[serde(default = "Option::default")]
    result: Option<T>,
    #[serde(default)]
    result_info: Option<ResultInfo>,
}

#[derive(Deserialize)]
struct WireError {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct ResultInfo {
    #[serde(default)]
    total_pages: Option<u32>,
}

#[derive(Deserialize)]
struct WireZone {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct WireRecord {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    name: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    ttl: u32,
    #[serde(default)]
    proxied: bool,
    #[serde(default)]
    data: Option<WireCaa>,
}

#[derive(Deserialize)]
struct WireCaa {
    #[serde(default)]
    flags: u8,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    value: String,
}

fn record_from_wire(wire: WireRecord) -> Result<DnsRecord, PortError> {
    object_id("record", &wire.id).map_err(|_| PortError::Unsupported {
        message: format!("Cloudflare returned a record with ID `{}`", wire.id),
    })?;
    let kind = kind_from_wire(&wire.kind);
    let content = match (&kind, wire.data) {
        (DnsRecordKind::Caa, Some(data)) => {
            format!("{} {} \"{}\"", data.flags, data.tag, data.value)
        }
        _ => wire.content,
    };
    Ok(DnsRecord {
        id: wire.id,
        spec: DnsRecordSpec {
            name: normalize(&wire.name),
            kind,
            content,
            ttl: wire.ttl,
            proxied: wire.proxied,
        },
    })
}

/// The `result` of a successful answer; a missing one fails closed.
fn result<T>(envelope: Envelope<T>, resource: &str) -> Result<T, PortError> {
    envelope.result.ok_or_else(|| PortError::Unsupported {
        message: format!("Cloudflare answered {resource} without a result"),
    })
}

/// Decodes a 2xx body; `success: false` is mapped like an error answer.
fn decode<T: DeserializeOwned>(
    bytes: &[u8],
    status: StatusCode,
    resource: &str,
) -> Result<Envelope<T>, PortError> {
    let envelope: Envelope<T> =
        serde_json::from_slice(bytes).map_err(|err| PortError::Unsupported {
            message: format!("cannot decode the Cloudflare answer for {resource}: {err}"),
        })?;
    if envelope.success {
        Ok(envelope)
    } else {
        Err(classify(status, &envelope.errors, resource))
    }
}

/// Maps a non-2xx answer to a [`PortError`].
fn error_from(status: StatusCode, bytes: &[u8], resource: &str) -> PortError {
    #[derive(Deserialize)]
    struct Errors {
        #[serde(default)]
        errors: Vec<WireError>,
    }
    let errors = serde_json::from_slice::<Errors>(bytes)
        .map(|parsed| parsed.errors)
        .unwrap_or_default();
    classify(status, &errors, resource)
}

fn classify(status: StatusCode, errors: &[WireError], resource: &str) -> PortError {
    let has = |codes: &[i64]| errors.iter().any(|error| codes.contains(&error.code));
    let message = if errors.is_empty() {
        format!(
            "Cloudflare answered HTTP {} for {resource}",
            status.as_u16()
        )
    } else {
        errors
            .iter()
            .map(|error| format!("{} ({})", error.message, error.code))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let resource = resource.to_owned();
    if has(&RECORD_EXISTS) {
        return PortError::AlreadyExists { resource };
    }
    if has(&TOKEN_REJECTED) || status == StatusCode::UNAUTHORIZED {
        return PortError::Unauthenticated {
            message: format!(
                "Cloudflare rejected the token from {TOKEN_ENV}: {message}. Cloudflare gives the \
                 same answer to a valid token that lacks a permission (seen live): create a \
                 custom token with Zone: Read and DNS: Edit on the zone of the domain"
            ),
        };
    }
    match status.as_u16() {
        403 => PortError::PermissionDenied { message },
        404 => PortError::NotFound { resource },
        409 => PortError::Conflict { resource },
        429 => PortError::QuotaExceeded { message },
        500..=599 => PortError::Unavailable { message },
        _ => PortError::InvalidArgument { message },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_redacted_and_required() {
        let token = CloudflareToken::new("cf-secret-token");
        assert_eq!(format!("{token:?}"), "CloudflareToken(<redacted>)");
        assert!(matches!(
            CloudflareToken::from_env_value(None),
            Err(PortError::Unauthenticated { .. })
        ));
        assert!(CloudflareToken::from_env_value(Some("  ".into())).is_err());
        let api = CloudflareDns::new(
            token,
            "http://127.0.0.1:9",
            NetworkPolicy::Offline,
            RetryPolicy::default(),
        )
        .expect("adapter");
        assert!(!format!("{api:?}").contains("cf-secret-token"));
    }

    #[test]
    fn names_and_ids_are_checked_before_they_reach_a_url() {
        assert_eq!(
            dns_name("_acme-challenge.Blog.Example.com."),
            Ok("_acme-challenge.blog.example.com".into())
        );
        for bad in ["", "a..b", "a b.com", "a/b.com", "ex%2Fample.com"] {
            assert!(dns_name(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            object_id("zone", "023e105f4ecef8ad9ca31a8372d0c353"),
            Ok("023e105f4ecef8ad9ca31a8372d0c353")
        );
        for bad in ["", "../x", "a/b", "a?b"] {
            assert!(object_id("zone", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn records_encode_grey_cloud_and_caa_data() {
        let a = DnsRecordSpec {
            name: "blog.example.com".into(),
            kind: DnsRecordKind::A,
            content: "199.36.158.100".into(),
            ttl: 300,
            proxied: false,
        };
        assert_eq!(
            record_to_wire(&a).expect("A"),
            json!({"type": "A", "name": "blog.example.com", "content": "199.36.158.100",
                   "ttl": 300, "proxied": false})
        );
        let txt = DnsRecordSpec {
            name: "_acme-challenge.blog.example.com".into(),
            kind: DnsRecordKind::Txt,
            content: "token".into(),
            ttl: 0,
            proxied: false,
        };
        let wire = record_to_wire(&txt).expect("TXT");
        assert_eq!(wire["ttl"], 1);
        assert!(wire.get("proxied").is_none());
        let caa = DnsRecordSpec {
            name: "example.com".into(),
            kind: DnsRecordKind::Caa,
            content: "0 issue \"pki.goog\"".into(),
            ttl: 1,
            proxied: false,
        };
        assert_eq!(
            record_to_wire(&caa).expect("CAA")["data"],
            json!({"flags": 0, "tag": "issue", "value": "pki.goog"})
        );
        let mx = DnsRecordSpec {
            kind: DnsRecordKind::Other("MX".into()),
            ..a
        };
        assert!(matches!(
            record_to_wire(&mx),
            Err(PortError::Forbidden { .. })
        ));
        assert!(caa_data("issue pki.goog").is_err());
    }

    #[test]
    fn errors_map_to_port_errors() {
        let error = |code: i64| WireError {
            code,
            message: "m".into(),
        };
        assert!(matches!(
            classify(StatusCode::BAD_REQUEST, &[error(81057)], "r"),
            PortError::AlreadyExists { .. }
        ));
        assert!(matches!(
            classify(StatusCode::FORBIDDEN, &[error(10000)], "r"),
            PortError::Unauthenticated { .. }
        ));
        assert!(matches!(
            classify(StatusCode::FORBIDDEN, &[error(1)], "r"),
            PortError::PermissionDenied { .. }
        ));
        assert!(matches!(
            classify(StatusCode::NOT_FOUND, &[], "r"),
            PortError::NotFound { .. }
        ));
        assert!(matches!(
            classify(StatusCode::BAD_GATEWAY, &[], "r"),
            PortError::Unavailable { .. }
        ));
        assert!(matches!(
            classify(StatusCode::BAD_REQUEST, &[error(9005)], "r"),
            PortError::InvalidArgument { .. }
        ));
    }
}
