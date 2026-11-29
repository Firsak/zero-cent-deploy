//! Google API error JSON → [`PortError`].
//!
//! REST errors arrive as `{"error": {"code": <http>, "status": "<CANONICAL>", "message": ...,
//! "details": [...]}}`; failed long-running operations carry a `google.rpc.Status` whose `code`
//! is the numeric gRPC code instead. Both end up in one mapping table, so a 403
//! `SERVICE_DISABLED` or a 404 maps to the same typed error whichever way it was reported.

use serde::Deserialize;
use serde_json::Value;
use zcd_core::ports::PortError;

/// `@type` of the `google.rpc.ErrorInfo` detail.
const ERROR_INFO: &str = "type.googleapis.com/google.rpc.ErrorInfo";
/// `@type` of the `google.rpc.QuotaFailure` detail.
const QUOTA_FAILURE: &str = "type.googleapis.com/google.rpc.QuotaFailure";
/// `ErrorInfo` reason of a 403 from a project whose billing is off or not propagated yet.
const BILLING_DISABLED: &str = "BILLING_DISABLED";
/// Legacy `errors[].reason` of a failed precondition (Cloud Storage, Compute Engine).
const CONDITION_NOT_MET: &str = "conditionNotMet";
/// Legacy `errors[].reason` of the same 403 (Cloud Storage JSON API).
const ACCOUNT_DISABLED: &str = "accountDisabled";
/// Lowercase message text of the same 403. Cloud Storage media downloads send it as plain text,
/// without a JSON envelope.
const BILLING_DISABLED_TEXT: &str = "billing account for the owning project is disabled";
/// Longest piece of a non-JSON error body copied into an error message.
const SNIPPET_CHARS: usize = 200;

/// `google.rpc.Status` as Google REST APIs return it.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct ApiStatus {
    /// HTTP status in REST error bodies; numeric gRPC code in LRO `error` fields.
    #[serde(default)]
    pub code: i64,
    #[serde(default)]
    pub message: String,
    /// Canonical code name such as `PERMISSION_DENIED` (REST error bodies only).
    #[serde(default)]
    pub status: Option<String>,
    /// Typed details (`ErrorInfo`, `QuotaFailure`, `Help`, ...), kept raw.
    #[serde(default)]
    pub details: Vec<Value>,
    /// Legacy `errors` list (`domain`, `reason`, `message`) that some APIs, such as Cloud
    /// Storage, still send instead of typed details; kept raw.
    #[serde(default)]
    pub errors: Vec<Value>,
}

impl ApiStatus {
    /// `reason` and `metadata` of the first `ErrorInfo` detail, if any.
    pub fn error_info(&self) -> Option<(&str, &serde_json::Map<String, Value>)> {
        self.details.iter().find_map(|detail| {
            if detail.get("@type")?.as_str()? != ERROR_INFO {
                return None;
            }
            let reason = detail.get("reason")?.as_str()?;
            let metadata = detail.get("metadata")?.as_object()?;
            Some((reason, metadata))
        })
    }

    /// Google says the project's billing is off (or a fresh link has not propagated): an
    /// `ErrorInfo` reason `BILLING_DISABLED`, a legacy reason `accountDisabled`, or the message.
    fn billing_disabled(&self) -> bool {
        let reason_is = |value: &Value, reason: &str| {
            value.get("reason").and_then(Value::as_str) == Some(reason)
        };
        self.details.iter().any(|detail| {
            detail.get("@type").and_then(Value::as_str) == Some(ERROR_INFO)
                && reason_is(detail, BILLING_DISABLED)
        }) || self
            .errors
            .iter()
            .any(|error| reason_is(error, ACCOUNT_DISABLED))
            || self
                .message
                .to_ascii_lowercase()
                .contains(BILLING_DISABLED_TEXT)
    }

    fn has_detail(&self, type_url: &str) -> bool {
        self.details
            .iter()
            .any(|detail| detail.get("@type").and_then(Value::as_str) == Some(type_url))
    }
}

#[derive(Deserialize)]
struct Envelope {
    error: ApiStatus,
}

/// Parses a Google error body (`{"error": {...}}`); `None` when the body is not one.
pub fn parse_error_body(body: &[u8]) -> Option<ApiStatus> {
    serde_json::from_slice::<Envelope>(body)
        .ok()
        .map(|envelope| envelope.error)
}

/// Maps a non-2xx HTTP response to a [`PortError`]. `resource` names what the request was about
/// (used for not-found / already-exists / conflict errors).
pub fn from_http(http_status: u16, body: &[u8], resource: &str) -> PortError {
    match parse_error_body(body) {
        Some(status) => {
            let canonical = status
                .status
                .clone()
                .unwrap_or_else(|| canonical_for_http(http_status).to_owned());
            classify(&canonical, Some(http_status), &status, resource)
        }
        None => {
            // Not Google's JSON envelope (proxy page, empty body): keep a short snippet so the
            // user sees what came back instead of a bare status code.
            let text = String::from_utf8_lossy(body);
            let snippet: String = text.trim().chars().take(SNIPPET_CHARS).collect();
            let status = ApiStatus {
                code: i64::from(http_status),
                message: if snippet.is_empty() {
                    format!("HTTP {http_status}")
                } else {
                    format!("HTTP {http_status}: {snippet}")
                },
                status: None,
                details: Vec::new(),
                errors: Vec::new(),
            };
            // The billing text may sit past the snippet (an HTML page): look at the whole body.
            if http_status == 403 && text.to_ascii_lowercase().contains(BILLING_DISABLED_TEXT) {
                return PortError::BillingDisabled {
                    message: status.message,
                };
            }
            classify(
                canonical_for_http(http_status),
                Some(http_status),
                &status,
                resource,
            )
        }
    }
}

/// Maps the `error` of a finished long-running operation (numeric gRPC code) to a [`PortError`].
pub fn from_rpc_status(status: &ApiStatus, resource: &str) -> PortError {
    let canonical = status
        .status
        .clone()
        .unwrap_or_else(|| canonical_for_grpc(status.code).to_owned());
    classify(&canonical, None, status, resource)
}

/// The single mapping table from Google's canonical codes to domain errors.
fn classify(
    canonical: &str,
    http_status: Option<u16>,
    status: &ApiStatus,
    resource: &str,
) -> PortError {
    // SERVICE_DISABLED comes as PERMISSION_DENIED but needs its own variant: the fix is
    // enabling an API (or waiting for a fresh enablement to propagate), not granting a role.
    if let Some(("SERVICE_DISABLED", metadata)) = status.error_info() {
        let field = |key: &str| metadata.get(key).and_then(Value::as_str);
        let service = field("service").unwrap_or("<unknown service>").to_owned();
        let project = field("consumer")
            .map(|consumer| consumer.trim_start_matches("projects/"))
            .or_else(|| field("containerInfo"))
            .unwrap_or("<unknown project>")
            .to_owned();
        return PortError::ServiceDisabled { service, project };
    }
    let message = status.message.clone();
    // A 403 from a project whose billing is off, or was linked seconds ago and has not reached
    // this API yet: the caller may wait and repeat the request, which had no effect.
    if (canonical == "PERMISSION_DENIED" || http_status == Some(403)) && status.billing_disabled() {
        return PortError::BillingDisabled { message };
    }
    // A QuotaFailure detail means "some quota is used up" whatever the canonical code says
    // (billing-account project links fail this way): retrying or fixing the request won't help.
    if status.has_detail(QUOTA_FAILURE) {
        return PortError::QuotaExceeded { message };
    }
    let resource = resource.to_owned();
    // The legacy reason of a failed precondition (a stale fingerprint or generation) with HTTP
    // 412. A 400 with the same reason keeps Google's message: only the caller knows whether it
    // means "read it again" (`set_instance_labels` maps that case itself).
    if http_status == Some(412)
        && status
            .errors
            .iter()
            .any(|error| error.get("reason").and_then(Value::as_str) == Some(CONDITION_NOT_MET))
    {
        return PortError::Conflict { resource };
    }
    match canonical {
        "NOT_FOUND" => PortError::NotFound { resource },
        "ALREADY_EXISTS" => PortError::AlreadyExists { resource },
        "ABORTED" => PortError::Conflict { resource },
        // GCS reports a failed ifGenerationMatch as HTTP 412 FAILED_PRECONDITION: that is an
        // optimistic-concurrency conflict, not a state the caller must fix.
        "FAILED_PRECONDITION" if http_status == Some(412) => PortError::Conflict { resource },
        "FAILED_PRECONDITION" => PortError::FailedPrecondition { message },
        "PERMISSION_DENIED" => PortError::PermissionDenied { message },
        "UNAUTHENTICATED" => PortError::Unauthenticated { message },
        "RESOURCE_EXHAUSTED" => PortError::QuotaExceeded { message },
        "INVALID_ARGUMENT" | "OUT_OF_RANGE" => PortError::InvalidArgument { message },
        "UNAVAILABLE" | "INTERNAL" | "UNKNOWN" | "DEADLINE_EXCEEDED" | "CANCELLED"
        | "DATA_LOSS" => PortError::Unavailable { message },
        "UNIMPLEMENTED" => PortError::Unsupported { message },
        other => PortError::Unsupported {
            message: format!("unexpected API error {other}: {message}"),
        },
    }
}

/// Canonical code for an HTTP status when the body does not name one.
fn canonical_for_http(http_status: u16) -> &'static str {
    match http_status {
        400 => "INVALID_ARGUMENT",
        401 => "UNAUTHENTICATED",
        403 => "PERMISSION_DENIED",
        404 => "NOT_FOUND",
        409 => "ABORTED",
        412 => "FAILED_PRECONDITION",
        429 => "RESOURCE_EXHAUSTED",
        501 => "UNIMPLEMENTED",
        500..=599 => "UNAVAILABLE",
        _ => "UNKNOWN_HTTP_STATUS",
    }
}

/// Canonical code for a numeric gRPC code (`google.rpc.Code`).
fn canonical_for_grpc(code: i64) -> &'static str {
    match code {
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn body(value: Value) -> Vec<u8> {
        serde_json::to_vec(&value).expect("serialize test body")
    }

    #[test]
    fn service_disabled_wins_over_permission_denied() {
        let raw = body(json!({"error": {
            "code": 403, "status": "PERMISSION_DENIED", "message": "API disabled",
            "details": [{
                "@type": ERROR_INFO, "reason": "SERVICE_DISABLED",
                "metadata": {"service": "run.googleapis.com", "consumer": "projects/zcd-home-4f2a1c"}
            }]
        }}));
        assert_eq!(
            from_http(403, &raw, "x"),
            PortError::ServiceDisabled {
                service: "run.googleapis.com".into(),
                project: "zcd-home-4f2a1c".into()
            }
        );
    }

    /// The text Google sent on 2026-11-11 for seconds after a billing link (GCS and Cloud Run).
    const BILLING_TEXT: &str =
        "The billing account for the owning project is disabled in state absent";

    #[test]
    fn gcs_json_billing_error_is_billing_disabled() {
        let raw = body(json!({"error": {
            "code": 403, "message": BILLING_TEXT,
            "errors": [{"message": BILLING_TEXT, "domain": "global", "reason": "accountDisabled"}]
        }}));
        assert_eq!(
            from_http(403, &raw, "b/zcd-state-1/o/killswitch%2Fstate.json"),
            PortError::BillingDisabled {
                message: BILLING_TEXT.into()
            }
        );
    }

    #[test]
    fn a_failed_precondition_reason_is_a_conflict_only_with_412() {
        let raw = |code: u16| {
            body(json!({"error": {
                "code": code, "message": "Labels fingerprint either invalid or resource labels have changed",
                "errors": [{"domain": "global", "reason": "conditionNotMet"}]
            }}))
        };
        assert_eq!(
            from_http(412, &raw(412), "instances/pg-micro"),
            PortError::Conflict {
                resource: "instances/pg-micro".into()
            }
        );
        // A 400 keeps Google's message for the caller to judge.
        let err = from_http(400, &raw(400), "instances/pg-micro");
        assert!(!matches!(err, PortError::Conflict { .. }), "{err:?}");
        assert!(format!("{err:?}").contains("fingerprint"), "{err:?}");
    }

    #[test]
    fn legacy_account_disabled_reason_alone_is_billing_disabled() {
        let raw = body(json!({"error": {
            "code": 403, "message": "Forbidden",
            "errors": [{"message": "Forbidden", "domain": "global", "reason": "accountDisabled"}]
        }}));
        assert_eq!(
            from_http(403, &raw, "r"),
            PortError::BillingDisabled {
                message: "Forbidden".into()
            }
        );
    }

    #[test]
    fn billing_disabled_error_info_is_billing_disabled() {
        // Cloud Run v2 shape (assumed): PERMISSION_DENIED with an ErrorInfo detail.
        let raw = body(json!({"error": {
            "code": 403, "status": "PERMISSION_DENIED",
            "message": "This API method requires billing to be enabled.",
            "details": [{
                "@type": ERROR_INFO, "reason": "BILLING_DISABLED", "domain": "googleapis.com",
                "metadata": {"service": "run.googleapis.com", "consumer": "projects/1"}
            }]
        }}));
        assert_eq!(
            from_http(403, &raw, "r"),
            PortError::BillingDisabled {
                message: "This API method requires billing to be enabled.".into()
            }
        );
        // An ErrorInfo without metadata counts as well.
        let raw = body(json!({"error": {
            "code": 403, "status": "PERMISSION_DENIED", "message": "m",
            "details": [{"@type": ERROR_INFO, "reason": "BILLING_DISABLED"}]
        }}));
        assert_eq!(
            from_http(403, &raw, "r"),
            PortError::BillingDisabled {
                message: "m".into()
            }
        );
    }

    #[test]
    fn billing_message_alone_is_billing_disabled() {
        // Cloud Run v2 shape without details: the canonical status and the message.
        let raw = body(json!({"error": {
            "code": 403, "status": "PERMISSION_DENIED", "message": BILLING_TEXT
        }}));
        assert_eq!(
            from_http(403, &raw, "r"),
            PortError::BillingDisabled {
                message: BILLING_TEXT.into()
            }
        );
        // A media download answers in plain text, without the JSON envelope.
        assert_eq!(
            from_http(403, BILLING_TEXT.as_bytes(), "r"),
            PortError::BillingDisabled {
                message: format!("HTTP 403: {BILLING_TEXT}")
            }
        );
        // The match ignores case.
        let raw = body(json!({"error": {
            "code": 403, "message": BILLING_TEXT.to_uppercase()
        }}));
        assert!(matches!(
            from_http(403, &raw, "r"),
            PortError::BillingDisabled { .. }
        ));
        // A failed long-running operation (gRPC code 7).
        let status = ApiStatus {
            code: 7,
            message: BILLING_TEXT.into(),
            ..ApiStatus::default()
        };
        assert_eq!(
            from_rpc_status(&status, "op"),
            PortError::BillingDisabled {
                message: BILLING_TEXT.into()
            }
        );
    }

    #[test]
    fn billing_text_past_the_snippet_is_still_found() {
        let page = format!(
            "<html><head><title>403</title></head><body>{}<p>{BILLING_TEXT}</p></body></html>",
            "<p>Forbidden.</p>".repeat(20)
        );
        assert!(page.find(BILLING_TEXT).expect("in the page") > SNIPPET_CHARS);
        let err = from_http(403, page.as_bytes(), "r");
        let PortError::BillingDisabled { message } = err else {
            panic!("expected BillingDisabled, got {err:?}");
        };
        assert!(message.starts_with("HTTP 403: <html>"), "{message}");
        // The same page with another status is not read this way.
        assert!(matches!(
            from_http(500, page.as_bytes(), "r"),
            PortError::Unavailable { .. }
        ));
    }

    #[test]
    fn other_403s_and_non_403s_keep_their_mapping() {
        let raw = body(json!({"error": {
            "code": 403, "message": "zcd@example.com does not have storage.objects.get access",
            "errors": [{"message": "denied", "domain": "global", "reason": "forbidden"}]
        }}));
        assert_eq!(
            from_http(403, &raw, "r"),
            PortError::PermissionDenied {
                message: "zcd@example.com does not have storage.objects.get access".into()
            }
        );
        // SERVICE_DISABLED is checked first, whatever the message says.
        let raw = body(json!({"error": {
            "code": 403, "status": "PERMISSION_DENIED", "message": BILLING_TEXT,
            "details": [{
                "@type": ERROR_INFO, "reason": "SERVICE_DISABLED",
                "metadata": {"service": "run.googleapis.com", "consumer": "projects/zcd-home-4f2a1c"}
            }]
        }}));
        assert!(matches!(
            from_http(403, &raw, "r"),
            PortError::ServiceDisabled { .. }
        ));
        // Only a 403 is read this way.
        let raw = body(json!({"error": {
            "code": 400, "status": "FAILED_PRECONDITION", "message": BILLING_TEXT
        }}));
        assert_eq!(
            from_http(400, &raw, "r"),
            PortError::FailedPrecondition {
                message: BILLING_TEXT.into()
            }
        );
    }

    #[test]
    fn canonical_status_names_map_to_variants() {
        let cases = [
            (
                404,
                "NOT_FOUND",
                PortError::NotFound {
                    resource: "r".into(),
                },
            ),
            (
                409,
                "ALREADY_EXISTS",
                PortError::AlreadyExists {
                    resource: "r".into(),
                },
            ),
            (
                409,
                "ABORTED",
                PortError::Conflict {
                    resource: "r".into(),
                },
            ),
            (
                412,
                "FAILED_PRECONDITION",
                PortError::Conflict {
                    resource: "r".into(),
                },
            ),
            (
                400,
                "FAILED_PRECONDITION",
                PortError::FailedPrecondition {
                    message: "m".into(),
                },
            ),
            (
                403,
                "PERMISSION_DENIED",
                PortError::PermissionDenied {
                    message: "m".into(),
                },
            ),
            (
                401,
                "UNAUTHENTICATED",
                PortError::Unauthenticated {
                    message: "m".into(),
                },
            ),
            (
                429,
                "RESOURCE_EXHAUSTED",
                PortError::QuotaExceeded {
                    message: "m".into(),
                },
            ),
            (
                400,
                "INVALID_ARGUMENT",
                PortError::InvalidArgument {
                    message: "m".into(),
                },
            ),
            (
                503,
                "UNAVAILABLE",
                PortError::Unavailable {
                    message: "m".into(),
                },
            ),
            (
                501,
                "UNIMPLEMENTED",
                PortError::Unsupported {
                    message: "m".into(),
                },
            ),
        ];
        for (http, canonical, expected) in cases {
            let raw = body(json!({"error": {"code": http, "status": canonical, "message": "m"}}));
            assert_eq!(from_http(http, &raw, "r"), expected, "{http} {canonical}");
        }
    }

    #[test]
    fn quota_failure_detail_is_quota_exceeded() {
        let raw = body(json!({"error": {
            "code": 400, "status": "FAILED_PRECONDITION", "message": "too many projects",
            "details": [{"@type": QUOTA_FAILURE, "violations": []}]
        }}));
        assert_eq!(
            from_http(400, &raw, "r"),
            PortError::QuotaExceeded {
                message: "too many projects".into()
            }
        );
    }

    #[test]
    fn non_json_bodies_fall_back_to_the_http_status() {
        assert_eq!(
            from_http(502, b"<html>Bad Gateway</html>", "r"),
            PortError::Unavailable {
                message: "HTTP 502: <html>Bad Gateway</html>".into()
            }
        );
        assert_eq!(
            from_http(404, b"", "projects/p/x"),
            PortError::NotFound {
                resource: "projects/p/x".into()
            }
        );
        assert_eq!(
            from_http(401, b"nope", "r"),
            PortError::Unauthenticated {
                message: "HTTP 401: nope".into()
            }
        );
    }

    #[test]
    fn lro_errors_use_numeric_grpc_codes() {
        let status = ApiStatus {
            code: 9,
            message: "revision failed to start".into(),
            ..ApiStatus::default()
        };
        assert_eq!(
            from_rpc_status(&status, "op"),
            PortError::FailedPrecondition {
                message: "revision failed to start".into()
            }
        );
        let status = ApiStatus {
            code: 5,
            ..ApiStatus::default()
        };
        assert_eq!(
            from_rpc_status(&status, "projects/p/locations/r/services/s"),
            PortError::NotFound {
                resource: "projects/p/locations/r/services/s".into()
            }
        );
    }
}
