//! Wire codecs shared by several adapters: IAM policies, protobuf JSON scalars (`int64` as
//! string, `Duration` as `"600s"`, `Timestamp` as RFC 3339) and base64.
//!
//! Hand-written instead of extra crates: each codec is a few lines, pinned by unit tests below.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize};
use zcd_core::ports::{
    IAM_POLICY_VERSION, IamBinding, IamCondition, IamPolicy, PortError, Principal,
};

/// [`PortError::Unsupported`]: an answer zcd does not model.
pub(crate) fn unsupported(message: String) -> PortError {
    PortError::Unsupported { message }
}

// ---------------------------------------------------------------------------------------------
// IAM policy
// ---------------------------------------------------------------------------------------------

/// `google.iam.v1.Policy` as the REST APIs send it. Fields zcd does not model (`auditConfigs`,
/// GCS `kind`/`resourceId`) are dropped on read; that is safe because writes either use the
/// default `bindings,etag` update mask (Resource Manager) or the resource has no such fields.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WirePolicy {
    #[serde(default)]
    pub version: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default)]
    pub bindings: Vec<WireBinding>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct WireBinding {
    pub role: String,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<WireExpr>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct WireExpr {
    #[serde(default)]
    pub expression: String,
    #[serde(default)]
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

impl From<WirePolicy> for IamPolicy {
    fn from(wire: WirePolicy) -> Self {
        IamPolicy {
            version: wire.version,
            etag: wire.etag.filter(|etag| !etag.is_empty()),
            bindings: wire
                .bindings
                .into_iter()
                .map(|binding| IamBinding {
                    role: binding.role,
                    members: binding.members.into_iter().map(Principal).collect(),
                    condition: binding.condition.map(|expr| IamCondition {
                        title: expr.title,
                        description: expr.description,
                        expression: expr.expression,
                        location: expr.location,
                    }),
                })
                .collect(),
        }
    }
}

/// Domain policy → wire, always at [`IAM_POLICY_VERSION`] (allowed for policies without
/// conditions, required for those with them) and with the etag of the read.
pub(crate) fn policy_to_wire(policy: &IamPolicy) -> WirePolicy {
    WirePolicy {
        version: IAM_POLICY_VERSION,
        etag: policy.etag.clone(),
        bindings: policy
            .bindings
            .iter()
            .map(|binding| WireBinding {
                role: binding.role.clone(),
                members: binding
                    .members
                    .iter()
                    .map(|member| member.0.clone())
                    .collect(),
                condition: binding.condition.as_ref().map(|condition| WireExpr {
                    expression: condition.expression.clone(),
                    title: condition.title.clone(),
                    description: condition.description.clone(),
                    location: condition.location.clone(),
                }),
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------------------------
// Protobuf JSON scalars
// ---------------------------------------------------------------------------------------------

/// proto3 JSON writes `int64` as a string, but accepts (and some APIs send) plain numbers.
#[derive(Deserialize)]
#[serde(untagged)]
enum Int64Wire {
    Text(String),
    Number(i64),
}

/// Deserializes an `int64` field sent as `"123"` or `123`.
pub(crate) fn int64<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
    match Int64Wire::deserialize(deserializer)? {
        Int64Wire::Number(value) => Ok(value),
        Int64Wire::Text(text) => text.parse().map_err(serde::de::Error::custom),
    }
}

/// Like [`int64`] for an optional field.
pub(crate) fn opt_int64<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<i64>, D::Error> {
    match Option::<Int64Wire>::deserialize(deserializer)? {
        None => Ok(None),
        Some(Int64Wire::Number(value)) => Ok(Some(value)),
        Some(Int64Wire::Text(text)) => text.parse().map(Some).map_err(serde::de::Error::custom),
    }
}

/// `google.protobuf.Duration` JSON form: `"600s"`, `"0.5s"`.
pub(crate) fn duration_to_wire(duration: Duration) -> String {
    if duration.subsec_nanos() == 0 {
        return format!("{}s", duration.as_secs());
    }
    let fraction = format!("{:09}", duration.subsec_nanos());
    format!("{}.{}s", duration.as_secs(), fraction.trim_end_matches('0'))
}

/// Parses [`duration_to_wire`] output (non-negative durations only).
pub(crate) fn duration_from_wire(text: &str) -> Result<Duration, PortError> {
    let invalid = || unsupported(format!("`{text}` is not a protobuf duration"));
    let number = text.strip_suffix('s').ok_or_else(invalid)?;
    let (seconds, fraction) = match number.split_once('.') {
        Some((_, "")) => return Err(invalid()),
        Some(parts) => parts,
        None => (number, ""),
    };
    if seconds.is_empty()
        || !seconds.bytes().all(|b| b.is_ascii_digit())
        || fraction.len() > 9
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }
    let seconds: u64 = seconds.parse().map_err(|_| invalid())?;
    let nanos: u32 = if fraction.is_empty() {
        0
    } else {
        format!("{fraction:0<9}").parse().map_err(|_| invalid())?
    };
    Ok(Duration::new(seconds, nanos))
}

/// `google.protobuf.Timestamp` JSON form (RFC 3339, e.g. `2026-11-08T11:59:32.051Z`) →
/// `SystemTime`. Offsets other than `Z` are applied.
pub(crate) fn timestamp_from_wire(text: &str) -> Result<SystemTime, PortError> {
    let invalid = || unsupported(format!("`{text}` is not an RFC 3339 timestamp"));
    let bytes = text.as_bytes();
    if bytes.len() < 20 || !matches!(bytes[10], b'T' | b't') {
        return Err(invalid());
    }
    let digits = |range: std::ops::Range<usize>| -> Result<i64, PortError> {
        let part = text.get(range).ok_or_else(invalid)?;
        if part.bytes().all(|b| b.is_ascii_digit()) {
            part.parse().map_err(|_| invalid())
        } else {
            Err(invalid())
        }
    };
    let separators_ok =
        bytes[4] == b'-' && bytes[7] == b'-' && bytes[13] == b':' && bytes[16] == b':';
    if !separators_ok {
        return Err(invalid());
    }
    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (hour, minute, second) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return Err(invalid());
    }
    // Leap seconds (`:60`) are folded into the next second, like most parsers do.
    if second > 60 {
        return Err(invalid());
    }
    let mut rest = &text[19..];
    let mut nanos = 0u32;
    if let Some(fraction) = rest.strip_prefix('.') {
        let end = fraction
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(fraction.len());
        if end == 0 || end > 9 {
            return Err(invalid());
        }
        nanos = format!("{:0<9}", &fraction[..end])
            .parse()
            .map_err(|_| invalid())?;
        rest = &fraction[end..];
    }
    let offset_seconds = match rest {
        "Z" | "z" => 0,
        _ if rest.len() == 6 && matches!(rest.as_bytes()[0], b'+' | b'-') => {
            let sign = if rest.starts_with('-') { -1 } else { 1 };
            let hours = digits(text.len() - 5..text.len() - 3)?;
            let minutes = digits(text.len() - 2..text.len())?;
            if rest.as_bytes()[3] != b':' || hours > 23 || minutes > 59 {
                return Err(invalid());
            }
            sign * (hours * 3600 + minutes * 60)
        }
        _ => return Err(invalid()),
    };
    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second - offset_seconds;
    let seconds = u64::try_from(seconds).map_err(|_| invalid())?;
    Ok(UNIX_EPOCH + Duration::new(seconds, nanos))
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

// ---------------------------------------------------------------------------------------------
// base64
// ---------------------------------------------------------------------------------------------

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (RFC 4648), as Pub/Sub expects for `PubsubMessage.data`.
pub(crate) fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let symbols = [(n >> 18) & 63, (n >> 12) & 63, (n >> 6) & 63, n & 63];
        for (index, symbol) in symbols.iter().enumerate() {
            if index <= chunk.len() {
                out.push(char::from(BASE64_ALPHABET[*symbol as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Decodes standard base64 with or without padding (RFC 4648); whitespace is not allowed.
pub(crate) fn base64_decode(text: &str) -> Result<Vec<u8>, PortError> {
    let invalid = || unsupported("a value is not base64".to_owned());
    let trimmed = text.trim_end_matches('=');
    if text.len() - trimmed.len() > 2 || trimmed.len() % 4 == 1 {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(trimmed.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in trimmed.bytes() {
        let value = BASE64_ALPHABET
            .iter()
            .position(|symbol| *symbol == byte)
            .ok_or_else(invalid)?;
        buffer = (buffer << 6) | u32::try_from(value).map_err(|_| invalid())?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).map_err(|_| invalid())?);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn base64_matches_rfc_4648_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(plain.as_bytes()), encoded, "{plain}");
        }
        assert_eq!(base64_encode(&[0xfb, 0xff]), "+/8=");
        for plain in [
            "",
            "f",
            "fo",
            "foo",
            "foob",
            "fooba",
            "foobar",
            "{\"app\":\"blog\"}",
        ] {
            let encoded = base64_encode(plain.as_bytes());
            assert_eq!(
                base64_decode(&encoded),
                Ok(plain.as_bytes().to_vec()),
                "{plain}"
            );
            let unpadded = encoded.trim_end_matches('=');
            assert_eq!(
                base64_decode(unpadded),
                Ok(plain.as_bytes().to_vec()),
                "{plain}"
            );
        }
        assert_eq!(base64_decode("+/8="), Ok(vec![0xfb, 0xff]));
        for bad in ["Z", "Zg===", "Z g=", "Zg-="] {
            assert!(base64_decode(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn durations_round_trip() {
        for (duration, wire) in [
            (Duration::from_secs(600), "600s"),
            (Duration::from_secs(604_800), "604800s"),
            (Duration::from_millis(500), "0.5s"),
            (Duration::new(3, 1), "3.000000001s"),
            (Duration::ZERO, "0s"),
        ] {
            assert_eq!(duration_to_wire(duration), wire);
            assert_eq!(duration_from_wire(wire), Ok(duration));
        }
        for bad in ["600", "s", "-1s", "1.s", "1.0000000001s", "1e3s", ""] {
            assert!(duration_from_wire(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn timestamps_are_utc_seconds_since_the_epoch() {
        let at = |seconds: u64, nanos: u32| UNIX_EPOCH + Duration::new(seconds, nanos);
        assert_eq!(timestamp_from_wire("1970-01-01T00:00:00Z"), Ok(at(0, 0)));
        // date -u -d 2026-11-08T11:59:32Z +%s
        assert_eq!(
            timestamp_from_wire("2026-11-08T11:59:32.051Z"),
            Ok(at(1_794_139_172, 51_000_000))
        );
        assert_eq!(
            timestamp_from_wire("2026-11-08T12:59:32+01:00"),
            Ok(at(1_794_139_172, 0))
        );
        assert_eq!(
            timestamp_from_wire("2024-02-29T23:59:59.123456789Z"),
            Ok(at(1_709_251_199, 123_456_789))
        );
        for bad in [
            "2026-11-08",
            "2026-11-08 11:59:32Z",
            "2026-13-08T11:59:32Z",
            "2026-11-08T11:59:32",
            "2026-11-08T11:59:32.Z",
            "1969-12-31T23:59:59Z",
            "2026-11-08T11:59:32+0100",
        ] {
            assert!(timestamp_from_wire(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn int64_fields_accept_strings_and_numbers() {
        #[derive(Deserialize)]
        struct Probe {
            #[serde(deserialize_with = "int64")]
            a: i64,
            #[serde(default, deserialize_with = "opt_int64")]
            b: Option<i64>,
        }
        let probe: Probe = serde_json::from_value(json!({"a": "42", "b": 7})).expect("probe");
        assert_eq!((probe.a, probe.b), (42, Some(7)));
        let probe: Probe = serde_json::from_value(json!({"a": 1})).expect("probe");
        assert_eq!(probe.b, None);
        assert!(serde_json::from_value::<Probe>(json!({"a": "x"})).is_err());
    }

    #[test]
    fn policies_round_trip_with_conditions_and_etag() {
        let wire: WirePolicy = serde_json::from_value(json!({
            "version": 1,
            "etag": "BwX1",
            "auditConfigs": [{"service": "allServices"}],
            "bindings": [
                {"role": "roles/owner", "members": ["user:a@example.com"]},
                {"role": "roles/viewer", "members": ["group:g@example.com"],
                 "condition": {"title": "t", "expression": "request.time < timestamp('2030-01-01T00:00:00Z')"}}
            ]
        }))
        .expect("policy");
        let policy = IamPolicy::from(wire);
        assert_eq!(policy.version, 1);
        assert_eq!(
            policy.bindings[1]
                .condition
                .as_ref()
                .map(|c| c.title.as_str()),
            Some("t")
        );
        let back = serde_json::to_value(policy_to_wire(&policy)).expect("encode");
        assert_eq!(back["version"], 3);
        assert_eq!(back["etag"], "BwX1");
        assert_eq!(back["bindings"][1]["condition"]["title"], "t");
        assert!(back["bindings"][0].get("condition").is_none());
        assert!(back.get("auditConfigs").is_none());
    }
}
