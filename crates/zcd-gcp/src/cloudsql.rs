//! [`CloudSqlApi`] over the Cloud SQL Admin API `v1` (REST, `sqladmin.googleapis.com`).
//!
//! * `projects/{p}/instances[/{i}]`: `POST` creates (about 10 minutes, verified live), `GET`
//!   reads, `PATCH` turns deletion protection on or off, `DELETE` deletes the instance with its
//!   data;
//! * `.../databases[/{d}]` and `.../users`: `POST`/`DELETE` and `POST`/`PUT ?name=`; a password
//!   travels only in a redacted request ([`GcpClient::post_secret`], [`GcpClient::put_secret`]);
//! * `.../export`: a SQL dump of one database to Cloud Storage;
//! * every mutation answers a Cloud SQL operation (`sql#operation`: `status`
//!   `PENDING`/`RUNNING`/`DONE`, failures in `error.errors[]`), not a `google.longrunning` one,
//!   polled at `projects/{p}/operations/{o}`. Creating an instance and exporting return the
//!   operation to the caller, which records it before waiting; the short calls (database, user,
//!   deletion protection, delete) wait here;
//! * an instance is created with `region` only, never a zone next to it (Google picks the zone
//!   in the region; gcloud refuses both flags together, verified live), Enterprise edition, and
//!   automatic storage growth and point-in-time recovery sent explicitly;
//! * the Admin API has no call that lists Postgres versions. They come from `GET v1/flags`
//!   (every flag names the versions it `appliesTo`); whether a version is in extended support
//!   comes from [`EXTENDED_SUPPORT_STARTS`], the dates on Google's database versions page (read
//!   2026-12-13), because the API does not report it either.
//!
//! Field names follow Google's REST reference; the answers in the contract tests are synthetic.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zcd_core::ports::{
    CloudSqlApi, NewSqlInstance, PortError, ProjectId, SecretValue, SqlDatabaseVersion,
    SqlDiskKind, SqlEdition, SqlInstance, SqlInstanceName, SqlInstanceState, SqlOperation,
    SqlOperationOutcome,
};

use crate::http::{GcpClient, api_url, path_segment};
use crate::labels;
use crate::wire::{opt_int64, unsupported};

/// Smallest data disk Cloud SQL accepts, in GB.
const MIN_DISK_GB: u32 = 10;

/// Start of extended support of each Postgres major version (1 February, 00:00 UTC, as seconds
/// since the Unix epoch), from Google's database versions page. 9.6, 10 and 11 share the first
/// date. A major version below the first entry is extended too; [`NEWEST_LISTED_MAJOR`] and
/// newer ones are in regular support.
pub const EXTENDED_SUPPORT_STARTS: [(u32, u64); 6] = [
    (12, 1_738_368_000), // 2025-02-01
    (13, 1_769_904_000), // 2026-02-01
    (14, 1_801_440_000), // 2027-02-01
    (15, 1_832_976_000), // 2028-02-01
    (16, 1_864_598_400), // 2029-02-01
    (17, 1_896_134_400), // 2030-02-01
];

/// Newest major version on Google's page, without an extended support date yet.
pub const NEWEST_LISTED_MAJOR: u32 = 18;

/// Cloud SQL Admin API v1 adapter.
pub struct CloudSqlRest {
    client: Arc<GcpClient>,
}

impl CloudSqlRest {
    /// Adapter over `client`.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(
            &api_url(&self.client.endpoints().sql_admin, "v1/")?,
            relative,
        )
    }

    fn instance_url(&self, name: &SqlInstanceName, suffix: &str) -> Result<Url, PortError> {
        self.url(&format!("{}{suffix}", instance_path(name)?))
    }

    /// Waits for a short operation and fails unless it is done.
    async fn finish(&self, project: &ProjectId, wire: WireOperation) -> Result<(), PortError> {
        let operation = operation_from_wire(project, wire)?;
        match self.wait_operation(&operation).await? {
            SqlOperationOutcome::Done => Ok(()),
            SqlOperationOutcome::Failed { message } => Err(PortError::FailedPrecondition {
                message: format!(
                    "Cloud SQL operation {} failed: {message}",
                    operation.operation
                ),
            }),
            SqlOperationOutcome::StillRunning => Err(PortError::Unavailable {
                message: format!(
                    "Cloud SQL operation {} did not finish within {:?}",
                    operation.operation,
                    self.client.lro_policy().timeout
                ),
            }),
        }
    }
}

#[async_trait]
impl CloudSqlApi for CloudSqlRest {
    async fn get_instance(&self, name: &SqlInstanceName) -> Result<Option<SqlInstance>, PortError> {
        let wire: Option<WireInstance> = self
            .client
            .get_optional(self.instance_url(name, "")?)
            .await?;
        wire.map(|wire| instance_from_wire(name, wire)).transpose()
    }

    async fn create_instance(&self, spec: &NewSqlInstance) -> Result<SqlOperation, PortError> {
        let body = new_instance_to_wire(spec)?;
        let url = self.url(&format!("projects/{}/instances", spec.name.project))?;
        // A POST: not repeated on 5xx or a timeout, it may have started the instance.
        let wire: WireOperation = self.client.post(url, &body).await?;
        operation_from_wire(&spec.name.project, wire)
    }

    async fn wait_operation(
        &self,
        operation: &SqlOperation,
    ) -> Result<SqlOperationOutcome, PortError> {
        let url = self.url(&format!(
            "projects/{}/operations/{}",
            operation.project,
            path_segment("Cloud SQL operation", &operation.operation)?
        ))?;
        let policy = *self.client.lro_policy();
        let deadline = tokio::time::Instant::now() + policy.timeout;
        let mut interval = policy.initial_interval;
        loop {
            let current: WireOperation = self.client.get(url.clone()).await?;
            if let Some(outcome) = current.outcome() {
                return Ok(outcome);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(SqlOperationOutcome::StillRunning);
            }
            tokio::time::sleep(interval.min(deadline - now)).await;
            interval = interval.saturating_mul(2).min(policy.max_interval);
        }
    }

    async fn list_database_versions(
        &self,
        project: &ProjectId,
    ) -> Result<Vec<SqlDatabaseVersion>, PortError> {
        // `flags.list` is global: the project only decides the quota project, which the client
        // sends.
        let _ = project;
        let flags: WireFlags = self.client.get(self.url("flags")?).await?;
        Ok(versions_from_flags(&flags, SystemTime::now()))
    }

    async fn set_deletion_protection(
        &self,
        name: &SqlInstanceName,
        on: bool,
    ) -> Result<SqlInstance, PortError> {
        let body = json!({ "settings": { "deletionProtectionEnabled": on } });
        let wire: WireOperation = self
            .client
            .patch(self.instance_url(name, "")?, &body)
            .await?;
        self.finish(&name.project, wire).await?;
        self.get_instance(name)
            .await?
            .ok_or_else(|| PortError::NotFound {
                resource: format!("projects/{}/instances/{}", name.project, name.instance),
            })
    }

    async fn delete_instance(&self, name: &SqlInstanceName) -> Result<(), PortError> {
        let wire: WireOperation = self.client.delete(self.instance_url(name, "")?).await?;
        self.finish(&name.project, wire).await
    }

    async fn create_database(
        &self,
        name: &SqlInstanceName,
        database: &str,
    ) -> Result<(), PortError> {
        let database = path_segment("database name", database)?;
        let url = self.instance_url(name, "/databases")?;
        let wire: WireOperation = self.client.post(url, &json!({ "name": database })).await?;
        self.finish(&name.project, wire).await
    }

    async fn delete_database(
        &self,
        name: &SqlInstanceName,
        database: &str,
    ) -> Result<(), PortError> {
        let suffix = format!("/databases/{}", path_segment("database name", database)?);
        let wire: WireOperation = self
            .client
            .delete(self.instance_url(name, &suffix)?)
            .await?;
        self.finish(&name.project, wire).await
    }

    async fn create_user(
        &self,
        name: &SqlInstanceName,
        user: &str,
        password: &SecretValue,
    ) -> Result<(), PortError> {
        let body = user_body(user, password)?;
        let url = self.instance_url(name, "/users")?;
        let wire: WireOperation = self.client.post_secret(url, &body, password).await?;
        self.finish(&name.project, wire).await
    }

    async fn set_user_password(
        &self,
        name: &SqlInstanceName,
        user: &str,
        password: &SecretValue,
    ) -> Result<(), PortError> {
        let body = user_body(user, password)?;
        let mut url = self.instance_url(name, "/users")?;
        url.query_pairs_mut().append_pair("name", user);
        let wire: WireOperation = self.client.put_secret(url, &body, password).await?;
        self.finish(&name.project, wire).await
    }

    async fn export_database(
        &self,
        name: &SqlInstanceName,
        database: &str,
        gs_uri: &str,
    ) -> Result<SqlOperation, PortError> {
        let database = path_segment("database name", database)?;
        let object = gs_uri
            .strip_prefix("gs://")
            .and_then(|rest| rest.split_once('/'));
        if !matches!(object, Some((bucket, path)) if !bucket.is_empty() && !path.is_empty()) {
            return Err(PortError::InvalidArgument {
                message: format!("`{gs_uri}` is not a gs://bucket/object URI"),
            });
        }
        let body = json!({ "exportContext": {
            "kind": "sql#exportContext",
            "fileType": "SQL",
            "uri": gs_uri,
            "databases": [database],
        }});
        // A POST: not repeated on 5xx or a timeout.
        let wire: WireOperation = self
            .client
            .post(self.instance_url(name, "/export")?, &body)
            .await?;
        operation_from_wire(&name.project, wire)
    }
}

// ---------------------------------------------------------------------------------------------
// Wire → domain
// ---------------------------------------------------------------------------------------------

/// `sql#operation`.
#[derive(Deserialize)]
struct WireOperation {
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    error: Option<WireOperationErrors>,
}

#[derive(Deserialize)]
struct WireOperationErrors {
    #[serde(default)]
    errors: Vec<WireOperationError>,
}

#[derive(Deserialize)]
struct WireOperationError {
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
}

impl WireOperation {
    /// `None` while the operation runs.
    fn outcome(&self) -> Option<SqlOperationOutcome> {
        if self.status != "DONE" {
            return None;
        }
        Some(match &self.error {
            Some(errors) if errors.errors.is_empty() => SqlOperationOutcome::Failed {
                message: "the operation reported an error without details".into(),
            },
            Some(errors) => SqlOperationOutcome::Failed {
                message: errors
                    .errors
                    .iter()
                    .map(|error| format!("{}: {}", error.code, error.message))
                    .collect::<Vec<_>>()
                    .join("; "),
            },
            None => SqlOperationOutcome::Done,
        })
    }
}

fn operation_from_wire(
    project: &ProjectId,
    wire: WireOperation,
) -> Result<SqlOperation, PortError> {
    path_segment("Cloud SQL operation", &wire.name)
        .map_err(|_| unsupported(format!("`{}` is not a Cloud SQL operation name", wire.name)))?;
    Ok(SqlOperation {
        project: project.clone(),
        operation: wire.name,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireInstance {
    #[serde(default)]
    name: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    connection_name: String,
    #[serde(default)]
    database_version: String,
    #[serde(default)]
    service_account_email_address: String,
    /// Deprecated by Google in favour of a Monitoring metric; read while it is still sent.
    #[serde(default, deserialize_with = "opt_int64")]
    current_disk_size: Option<i64>,
    #[serde(default)]
    settings: WireSettings,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSettings {
    #[serde(default)]
    tier: String,
    #[serde(default)]
    data_disk_type: Option<String>,
    #[serde(default, deserialize_with = "opt_int64")]
    data_disk_size_gb: Option<i64>,
    /// Google's default is `true` when the field is absent.
    #[serde(default)]
    storage_auto_resize: Option<bool>,
    #[serde(default)]
    deletion_protection_enabled: bool,
    #[serde(default)]
    backup_configuration: WireBackups,
}

#[derive(Default, Deserialize)]
struct WireBackups {
    #[serde(default)]
    enabled: bool,
}

fn instance_from_wire(
    name: &SqlInstanceName,
    wire: WireInstance,
) -> Result<SqlInstance, PortError> {
    if wire.name != name.instance {
        return Err(unsupported(format!(
            "instance {} answered as `{}`",
            name.instance, wire.name
        )));
    }
    let state = match wire.state.as_str() {
        "RUNNABLE" => SqlInstanceState::Runnable,
        "PENDING_CREATE" => SqlInstanceState::PendingCreate,
        "MAINTENANCE" => SqlInstanceState::Maintenance,
        "SUSPENDED" => SqlInstanceState::Suspended,
        "FAILED" => SqlInstanceState::Failed,
        other => SqlInstanceState::Other(other.to_owned()),
    };
    let disk_kind = match wire.settings.data_disk_type.as_deref() {
        Some("PD_HDD") => SqlDiskKind::Hdd,
        // SSD is Google's default when the field is absent.
        None | Some("PD_SSD") => SqlDiskKind::Ssd,
        Some(other) => {
            return Err(unsupported(format!(
                "instance {} has disk type {other}",
                name.instance
            )));
        }
    };
    let disk_gb = wire
        .settings
        .data_disk_size_gb
        .and_then(|gb| u32::try_from(gb).ok())
        .ok_or_else(|| {
            unsupported(format!(
                "instance {} reports no valid disk size",
                name.instance
            ))
        })?;
    Ok(SqlInstance {
        name: name.clone(),
        state,
        connection_name: wire.connection_name,
        database_version: wire.database_version,
        tier: wire.settings.tier,
        disk_kind,
        disk_gb,
        disk_used_bytes: wire
            .current_disk_size
            .and_then(|bytes| u64::try_from(bytes).ok()),
        service_account_email: wire.service_account_email_address,
        deletion_protection: wire.settings.deletion_protection_enabled,
        backups: wire.settings.backup_configuration.enabled,
        storage_auto_resize: wire.settings.storage_auto_resize.unwrap_or(true),
    })
}

/// `sql#flagsList`.
#[derive(Deserialize)]
struct WireFlags {
    #[serde(default)]
    items: Vec<WireFlag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireFlag {
    #[serde(default)]
    applies_to: Vec<String>,
}

/// The major number of a `POSTGRES_<major>[_<minor>]` version (`POSTGRES_9_6` → 9).
fn postgres_major(version: &str) -> Option<u32> {
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let mut parts = version.strip_prefix("POSTGRES_")?.split('_');
    let major = parts.next().filter(|major| digits(major))?;
    if !parts.all(digits) {
        return None;
    }
    major.parse().ok()
}

/// Whether `major` is in extended support at `now`. A version missing from the table but older
/// than [`NEWEST_LISTED_MAJOR`] counts as extended: it would cost more, so zcd does not pick it.
fn in_extended_support(major: u32, now: SystemTime) -> bool {
    if major >= NEWEST_LISTED_MAJOR {
        return false;
    }
    let now = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    EXTENDED_SUPPORT_STARTS
        .iter()
        .find(|(listed, _)| *listed == major)
        .is_none_or(|(_, start)| now >= *start)
}

/// The Postgres versions the flags name, oldest major first.
fn versions_from_flags(flags: &WireFlags, now: SystemTime) -> Vec<SqlDatabaseVersion> {
    let versions: BTreeSet<(u32, &str)> = flags
        .items
        .iter()
        .flat_map(|flag| &flag.applies_to)
        .filter_map(|version| postgres_major(version).map(|major| (major, version.as_str())))
        .collect();
    versions
        .into_iter()
        .map(|(major, version)| SqlDatabaseVersion {
            version: version.to_owned(),
            extended_support: in_extended_support(major, now),
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Domain → wire
// ---------------------------------------------------------------------------------------------

fn new_instance_to_wire(spec: &NewSqlInstance) -> Result<Value, PortError> {
    let invalid = |message: String| PortError::InvalidArgument { message };
    path_segment("Cloud SQL instance name", &spec.name.instance)?;
    path_segment("region", &spec.region)?;
    if postgres_major(&spec.version).is_none() {
        return Err(invalid(format!(
            "`{}` is not a Postgres version",
            spec.version
        )));
    }
    if spec.disk_gb < MIN_DISK_GB {
        return Err(invalid(format!(
            "a Cloud SQL disk of {} GB is below the minimum of {MIN_DISK_GB} GB",
            spec.disk_gb
        )));
    }
    if spec.pitr && !spec.backups {
        return Err(invalid(
            "point-in-time recovery needs automated backups".into(),
        ));
    }
    labels::validate(&spec.labels)?;
    let edition = match spec.edition {
        SqlEdition::Enterprise => "ENTERPRISE",
    };
    let disk_type = match spec.disk_kind {
        SqlDiskKind::Hdd => "PD_HDD",
        SqlDiskKind::Ssd => "PD_SSD",
    };
    let mut settings = Map::new();
    settings.insert("tier".into(), json!(spec.tier));
    settings.insert("edition".into(), json!(edition));
    settings.insert(
        "availabilityType".into(),
        json!(if spec.zonal { "ZONAL" } else { "REGIONAL" }),
    );
    settings.insert("dataDiskType".into(), json!(disk_type));
    settings.insert("dataDiskSizeGb".into(), json!(spec.disk_gb.to_string()));
    settings.insert("storageAutoResize".into(), json!(spec.storage_auto_resize));
    settings.insert(
        "deletionProtectionEnabled".into(),
        json!(spec.deletion_protection),
    );
    settings.insert(
        "backupConfiguration".into(),
        json!({ "enabled": spec.backups, "pointInTimeRecoveryEnabled": spec.pitr }),
    );
    // Every connection zcd makes goes through the Cloud SQL connector, which encrypts it; a
    // plain connection is refused.
    settings.insert(
        "ipConfiguration".into(),
        json!({ "sslMode": "ENCRYPTED_ONLY" }),
    );
    settings.insert("userLabels".into(), json!(spec.labels));
    Ok(json!({
        "name": spec.name.instance,
        "region": spec.region,
        "databaseVersion": spec.version,
        "settings": settings,
    }))
}

/// `{name, password}` of a built-in user. The password must be text: JSON carries no raw bytes.
fn user_body(user: &str, password: &SecretValue) -> Result<Value, PortError> {
    if user.is_empty() || user.contains(char::is_control) {
        return Err(PortError::InvalidArgument {
            message: format!("`{user}` is not a Postgres user name"),
        });
    }
    let password =
        std::str::from_utf8(password.expose()).map_err(|_| PortError::InvalidArgument {
            message: format!("the password of user {user} is not UTF-8 text"),
        })?;
    Ok(json!({ "name": user, "password": password }))
}

/// `projects/{p}/instances/{i}` with the instance ID checked.
fn instance_path(name: &SqlInstanceName) -> Result<String, PortError> {
    Ok(format!(
        "projects/{}/instances/{}",
        name.project,
        path_segment("Cloud SQL instance name", &name.instance)?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    /// 2026-12-13 00:00 UTC.
    const DEC_13_2026: u64 = 1_797_120_000;

    #[test]
    fn postgres_majors_are_parsed() {
        assert_eq!(postgres_major("POSTGRES_17"), Some(17));
        assert_eq!(postgres_major("POSTGRES_9_6"), Some(9));
        for other in [
            "MYSQL_8_0",
            "POSTGRES_",
            "POSTGRES_17x",
            "POSTGRES_9__6",
            "SQLSERVER_2019_STANDARD",
        ] {
            assert_eq!(postgres_major(other), None, "{other}");
        }
    }

    #[test]
    fn extended_support_follows_the_published_dates() {
        let extended: Vec<u32> = (9..=19)
            .filter(|major| in_extended_support(*major, at(DEC_13_2026)))
            .collect();
        assert_eq!(extended, [9, 10, 11, 12, 13]);
        assert!(!in_extended_support(14, at(1_801_440_000 - 1)));
        assert!(in_extended_support(14, at(1_801_440_000)));
        // The newest listed version and anything newer stay in regular support.
        let far = at(u64::from(u32::MAX));
        assert!(!in_extended_support(NEWEST_LISTED_MAJOR, far));
        assert!(!in_extended_support(NEWEST_LISTED_MAJOR + 1, far));
        assert!(in_extended_support(17, far));
    }

    #[test]
    fn versions_are_collected_once_from_every_flag() {
        let flags: WireFlags = serde_json::from_value(json!({"items": [
            {"name": "a", "appliesTo": ["POSTGRES_17", "POSTGRES_13", "MYSQL_8_0"]},
            {"name": "b", "appliesTo": ["POSTGRES_17", "POSTGRES_9_6", "POSTGRES_18"]},
            {"name": "c"},
        ]}))
        .expect("flags");
        let versions = versions_from_flags(&flags, at(DEC_13_2026));
        let listed: Vec<(&str, bool)> = versions
            .iter()
            .map(|v| (v.version.as_str(), v.extended_support))
            .collect();
        assert_eq!(
            listed,
            [
                ("POSTGRES_9_6", true),
                ("POSTGRES_13", true),
                ("POSTGRES_17", false),
                ("POSTGRES_18", false),
            ]
        );
    }

    #[test]
    fn operations_end_done_or_failed() {
        let op = |value: Value| -> WireOperation { serde_json::from_value(value).expect("op") };
        assert_eq!(
            op(json!({"name": "o", "status": "RUNNING"})).outcome(),
            None
        );
        assert_eq!(
            op(json!({"name": "o", "status": "PENDING"})).outcome(),
            None
        );
        assert_eq!(
            op(json!({"name": "o", "status": "DONE"})).outcome(),
            Some(SqlOperationOutcome::Done)
        );
        assert_eq!(
            op(json!({"name": "o", "status": "DONE", "error": {"errors": [
                {"code": "ERROR_RDBMS", "message": "disk full"},
                {"code": "X", "message": "y"}
            ]}}))
            .outcome(),
            Some(SqlOperationOutcome::Failed {
                message: "ERROR_RDBMS: disk full; X: y".into()
            })
        );
    }

    #[test]
    fn passwords_must_be_text() {
        assert!(user_body("app", &SecretValue::new(vec![0xff, 0xfe])).is_err());
        assert!(user_body("", &SecretValue::new("x")).is_err());
        assert_eq!(
            user_body("app", &SecretValue::new("s3cret")),
            Ok(json!({"name": "app", "password": "s3cret"}))
        );
    }
}
