//! The database of the paid project: its list prices from the Catalog API, the fixed monthly
//! cost F it adds to the ceiling, and the create-stage steps that make it.
//!
//! **Cloud SQL**: the newest Postgres major the project is offered that is not in extended
//! support (Google bills those at a higher price), Enterprise edition, one zone, the tier, disk
//! type and size of `[graduate.cloud_sql]`, a fixed disk (`storageAutoResize = false`, so F never
//! grows by itself), daily backups and deletion protection as set there, no point-in-time
//! recovery. F = the instance for 730 hours + the disk + about 1 GiB of backups, at list price.
//! The instance's admin `postgres` gets a password zcd draws and keeps in Secret Manager; a
//! Cloud Run job through the Cloud SQL connector then creates the app's role `app` (a login
//! role, not a superuser), lets `postgres` act as it and creates the database `app` it owns.
//! The app's connection string goes to the database secret of the paid project. No password
//! is ever printed: the job reads them as Secret Manager references, and its script prints
//! nothing of them.
//!
//! **Firestore**: the `(default)` database in the location of the old project's, with
//! deny-all security rules (the app reads it with its own account, never from browsers), and
//! the app's account may only read (`roles/datastore.viewer`) until the move's switch stage. F
//! prices 1 GiB of storage (the data moves later, in the data stage); the reads, writes and
//! deletes of the old project's last 30 days count as traffic outside Cloud Run.

use std::collections::BTreeMap;

use super::super::ceiling::FixedCost;
use super::super::prices::{GraduatePrices, PriceItem, PriceKind};
use super::refused;
use super::{GraduateError, GraduatePorts};
use crate::ks_state::Amount;
use crate::manifest::{CloudSqlDisk, GraduateCloudSql};
use crate::ports::{
    CatalogApi, EnvValue, EnvVar, JobScript, JobSpec, Labels, NewDatabase, NewSqlInstance,
    PortError, Principal, ProjectId, RunJobName, SecretName, SecretValue, ServiceAccountName, Sku,
    SqlDiskKind, SqlEdition, SqlInstance, SqlInstanceName, SqlInstanceState, SqlOperationOutcome,
};

/// Billing service of Cloud SQL in the Catalog API.
pub const CLOUD_SQL_SERVICE_ID: &str = "9662-B51E-5089";
/// Billing service of Cloud Firestore in the Catalog API.
pub const FIRESTORE_SERVICE_ID: &str = "EE2C-7FAC-5E08";
/// The Cloud SQL Admin API.
pub const SQL_API: &str = "sqladmin.googleapis.com";
/// Backups priced into F: about 1 GiB.
const BACKUP_GIB: i64 = 1;
/// Firestore storage priced into F: 1 GiB.
const FIRESTORE_STORAGE_GIB: i64 = 1;
/// Hours of the 730-hour month of the formulas.
const MONTH_HOURS: i64 = 730;

/// The database the app's role owns, and the role.
pub const SQL_DATABASE: &str = "app";
pub const SQL_APP_ROLE: &str = "app";
/// The instance's built-in admin.
pub const SQL_ADMIN: &str = "postgres";
/// Annotation on the database secret once the roles job ran: the instance it set up.
pub const ANNOTATION_ROLES: &str = "zcd-sql-roles";
/// Environment variables of the roles job.
const ENV_SCRIPT: &str = "ZCD_SCRIPT";
const ENV_APP_PASSWORD: &str = "ZCD_APP_PASSWORD";
/// The job's task limit.
const ROLES_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
/// Line the roles script prints last.
pub const ROLES_DONE: &str = "zcd-pg roles-done";
/// Waits for the create operation before polling the instance.
const SQL_OPERATION_WAITS: u32 = 30;
/// Polls of a Cloud SQL instance that is still being created (10 s apart).
const SQL_WAIT_POLLS: u32 = 120;
const SQL_WAIT_PAUSE: std::time::Duration = std::time::Duration::from_secs(10);
/// Polls of the roles job (5 s apart).
const JOB_POLLS: u32 = 120;
const JOB_PAUSE: std::time::Duration = std::time::Duration::from_secs(5);

/// `roles/cloudsql.client`: the app's account connects through the connector.
pub const ROLE_SQL_CLIENT: &str = "roles/cloudsql.client";
/// `roles/datastore.viewer`: the app's account reads Firestore of the paid project.
pub const ROLE_DATASTORE_VIEWER: &str = "roles/datastore.viewer";

/// The secret of the instance admin's password in the paid project.
pub fn admin_secret(project: &ProjectId, app: &str) -> SecretName {
    SecretName {
        project: project.clone(),
        secret: format!("zcd-{app}-sql-admin"),
    }
}

/// Prefix of the account the Cloud SQL roles job of a move runs as ([`job_account`]).
pub const JOB_ACCOUNT_PREFIX: &str = "zcd-job-";

/// `zcd-job-` and the first 22 hex characters of the SHA-256 of the app name, in `project`: the
/// only account that reads the instance admin's password. The app's runtime account never does;
/// the move deletes this one with its jobs.
pub fn job_account(project: &ProjectId, app: &str) -> ServiceAccountName {
    let hash = crate::plan::sha256_hex(app.as_bytes());
    ServiceAccountName {
        project: project.clone(),
        account_id: format!(
            "{JOB_ACCOUNT_PREFIX}{}",
            &hash[..crate::reconcile::app_account::APP_RUNTIME_HASH_CHARS]
        ),
    }
}

/// The secret of the app role's password in the paid project.
pub fn app_password_secret(project: &ProjectId, app: &str) -> SecretName {
    SecretName {
        project: project.clone(),
        secret: format!("zcd-{app}-sql-app"),
    }
}

/// The connection string of the app role through the Cloud Run connector's socket. The password
/// is percent-encoded only in the characters a URL user-info cannot hold; zcd draws passwords
/// from letters and digits, so it stays as it is.
pub fn connection_string(connection_name: &str, password: &SecretValue) -> SecretValue {
    let mut bytes = format!("postgresql://{SQL_APP_ROLE}:").into_bytes();
    bytes.extend_from_slice(password.expose());
    bytes
        .extend_from_slice(format!("@/{SQL_DATABASE}?host=/cloudsql/{connection_name}").as_bytes());
    SecretValue::new(bytes)
}

// ---------------------------------------------------------------------------------------------
// Prices
// ---------------------------------------------------------------------------------------------

fn lower(sku: &Sku) -> String {
    sku.description.to_ascii_lowercase()
}

/// The one SKU of `service` that `wanted` matches; none or several refuse (a ceiling is never
/// planned on a guess).
fn single<'s>(
    skus: &'s [Sku],
    what: &str,
    wanted: impl Fn(&Sku) -> bool,
) -> Result<&'s Sku, GraduateError> {
    let found: Vec<&Sku> = skus.iter().filter(|sku| wanted(sku)).collect();
    match found.as_slice() {
        [only] => Ok(only),
        [] => Err(refused(format!(
            "the Catalog API lists no price of {what}: zcd cannot plan a ceiling without it"
        ))),
        many => Err(refused(format!(
            "the Catalog API lists several prices of {what} ({}): zcd cannot tell which one \
             applies",
            many.iter()
                .map(|sku| sku.sku_id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

fn item(kind: PriceKind, sku: &Sku) -> (String, PriceItem) {
    (
        sku.sku_id.clone(),
        PriceItem {
            kind,
            unit: sku.usage_unit.clone(),
            price: Amount::from_money(&sku.unit_price),
        },
    )
}

/// Cloud SQL for PostgreSQL list prices in `region`: the zonal instance of `tier`, its disk
/// type, and backups.
pub(super) async fn sql_prices(
    catalog: &dyn CatalogApi,
    currency: &str,
    region: &str,
    sql: &GraduateCloudSql,
) -> Result<BTreeMap<String, PriceItem>, GraduateError> {
    let skus = catalog.skus(CLOUD_SQL_SERVICE_ID, currency).await?;
    let postgres = |sku: &Sku| {
        let text = lower(sku);
        text.contains("postgres") && sku.regions.iter().any(|r| r == region)
    };
    let tier_word = match sql.tier.as_str() {
        "db-g1-small" => "small",
        _ => "micro",
    };
    let instance = single(
        &skus,
        &format!(
            "a zonal Cloud SQL for PostgreSQL {} instance in {region}",
            sql.tier.as_str()
        ),
        |sku| {
            let text = lower(sku);
            postgres(sku)
                && text.contains("zonal")
                && text.contains(tier_word)
                && !text.contains("storage")
                && !text.contains("backup")
        },
    )?;
    let disk_word = match sql.disk {
        CloudSqlDisk::Hdd => "standard storage",
        CloudSqlDisk::Ssd => "ssd storage",
    };
    let disk = single(
        &skus,
        &format!("zonal Cloud SQL for PostgreSQL {disk_word} in {region}"),
        |sku| {
            let text = lower(sku);
            postgres(sku) && text.contains("zonal") && text.contains(disk_word)
        },
    )?;
    let mut items = BTreeMap::from([
        item(PriceKind::SqlInstance, instance),
        item(PriceKind::SqlStorage, disk),
    ]);
    if sql.backups {
        let backup = single(
            &skus,
            &format!("Cloud SQL for PostgreSQL backups in {region}"),
            |sku| postgres(sku) && lower(sku).contains("backup"),
        )?;
        items.extend([item(PriceKind::SqlBackup, backup)]);
    }
    Ok(items)
}

/// Firestore list prices in `location`: document reads, writes, deletes and stored data.
pub(super) async fn firestore_prices(
    catalog: &dyn CatalogApi,
    currency: &str,
    location: &str,
) -> Result<BTreeMap<String, PriceItem>, GraduateError> {
    let skus = catalog.skus(FIRESTORE_SERVICE_ID, currency).await?;
    let here = |sku: &Sku| sku.regions.iter().any(|r| r == location);
    let mut items = BTreeMap::new();
    // "Firestore" itself holds "stor": stored data is told apart by "stored" or "storage".
    let stored = |text: &str| text.contains("stored") || text.contains("storage");
    for (kind, word, ops) in [
        (PriceKind::FirestoreReads, "read", true),
        (PriceKind::FirestoreWrites, "write", true),
        (PriceKind::FirestoreDeletes, "delete", true),
        (PriceKind::FirestoreStorage, "stor", false),
    ] {
        let sku = single(
            &skus,
            &format!("Firestore {word} operations or data in {location}"),
            |sku| {
                let text = lower(sku);
                let wanted = if ops {
                    text.contains(word) && !stored(&text)
                } else {
                    stored(&text)
                };
                here(sku) && wanted && (sku.usage_unit == "count") == ops
            },
        )?;
        items.extend([item(kind, sku)]);
    }
    Ok(items)
}

/// One month of `item`'s unit price: an hourly price for 730 hours, a daily price for 31 days,
/// a monthly one as it is.
fn monthly(item: &PriceItem, quantity: i64) -> Result<Amount, GraduateError> {
    let factor = match item.unit.as_str() {
        "GiBy.mo" | "mo" => 1,
        "GiBy.d" | "d" => 31,
        "GiBy.h" | "h" => MONTH_HOURS,
        "min" => MONTH_HOURS * 60,
        "s" => MONTH_HOURS * 3600,
        other => {
            return Err(refused(format!(
                "the Catalog price {:?} is per `{other}`, which zcd cannot turn into a month",
                item.kind
            )));
        }
    };
    item.price
        .checked_mul(factor)
        .and_then(|price| price.checked_mul(quantity))
        .ok_or_else(|| refused("a database price is too large to plan"))
}

fn priced(prices: &GraduatePrices, kind: PriceKind) -> Result<&PriceItem, GraduateError> {
    prices
        .price_of(kind)
        .ok_or_else(|| refused(format!("the prices object has no price for {kind:?}")))
}

/// F of a Cloud SQL database: the instance for 730 hours, the disk, and about 1 GiB of backups.
/// The disk is sized in GB and priced per GiB (a GB is less than a GiB: never too low).
pub(super) fn sql_fixed(
    sql: &GraduateCloudSql,
    prices: &GraduatePrices,
) -> Result<Vec<FixedCost>, GraduateError> {
    let mut fixed = vec![
        FixedCost {
            what: format!("Cloud SQL instance {}", sql.tier.as_str()),
            monthly: monthly(priced(prices, PriceKind::SqlInstance)?, 1)?,
        },
        FixedCost {
            what: format!(
                "Cloud SQL disk {} GB {}",
                sql.disk_gb,
                match sql.disk {
                    CloudSqlDisk::Hdd => "HDD",
                    CloudSqlDisk::Ssd => "SSD",
                }
            ),
            monthly: monthly(
                priced(prices, PriceKind::SqlStorage)?,
                i64::from(sql.disk_gb),
            )?,
        },
    ];
    if sql.backups {
        fixed.push(FixedCost {
            what: "Cloud SQL backups (about 1 GiB)".to_owned(),
            monthly: monthly(priced(prices, PriceKind::SqlBackup)?, BACKUP_GIB)?,
        });
    }
    Ok(fixed)
}

/// F of a Firestore database: 1 GiB of stored data.
pub(super) fn firestore_fixed(prices: &GraduatePrices) -> Result<Vec<FixedCost>, GraduateError> {
    Ok(vec![FixedCost {
        what: "Firestore storage (1 GiB)".to_owned(),
        monthly: monthly(
            priced(prices, PriceKind::FirestoreStorage)?,
            FIRESTORE_STORAGE_GIB,
        )?,
    }])
}

// ---------------------------------------------------------------------------------------------
// Cloud SQL steps
// ---------------------------------------------------------------------------------------------

/// The instance a plan creates.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlPlan {
    pub region: String,
    pub tier: String,
    pub disk: CloudSqlDisk,
    pub disk_gb: u32,
    pub backups: bool,
    pub deletion_protection: bool,
    /// e.g. `POSTGRES_17`.
    pub version: String,
}

impl SqlPlan {
    fn new_instance(&self, name: &SqlInstanceName, labels: &Labels) -> NewSqlInstance {
        NewSqlInstance {
            name: name.clone(),
            region: self.region.clone(),
            tier: self.tier.clone(),
            edition: SqlEdition::Enterprise,
            zonal: true,
            disk_kind: match self.disk {
                CloudSqlDisk::Hdd => SqlDiskKind::Hdd,
                CloudSqlDisk::Ssd => SqlDiskKind::Ssd,
            },
            disk_gb: self.disk_gb,
            backups: self.backups,
            deletion_protection: self.deletion_protection,
            storage_auto_resize: false,
            pitr: false,
            version: self.version.clone(),
            labels: labels.clone(),
        }
    }

    /// The Postgres major (`POSTGRES_17` → 17): the client image of the roles job.
    pub fn major(&self) -> Option<u32> {
        self.version
            .strip_prefix("POSTGRES_")?
            .split('_')
            .next()?
            .parse()
            .ok()
    }
}

/// The newest `POSTGRES_<major>` the project is offered that is not in extended support.
pub(super) async fn newest_version(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
) -> Result<String, GraduateError> {
    let versions = ports.cloudsql.list_database_versions(project).await?;
    versions
        .iter()
        .filter(|v| !v.extended_support)
        .filter_map(|v| {
            let major: u32 = v
                .version
                .strip_prefix("POSTGRES_")?
                .split('_')
                .next()?
                .parse()
                .ok()?;
            (v.version == format!("POSTGRES_{major}")).then_some((major, v.version.clone()))
        })
        .max()
        .map(|(_, version)| version)
        .ok_or_else(|| {
            refused(format!(
                "Cloud SQL offers {project} no Postgres version outside extended support"
            ))
        })
}

/// What differs between a live instance and the plan's (the disk type never changes).
pub(super) fn instance_differences(found: &SqlInstance, plan: &SqlPlan) -> Vec<String> {
    let mut out = Vec::new();
    let kind = match plan.disk {
        CloudSqlDisk::Hdd => SqlDiskKind::Hdd,
        CloudSqlDisk::Ssd => SqlDiskKind::Ssd,
    };
    if found.tier != plan.tier {
        out.push(format!("tier {} (zcd.toml: {})", found.tier, plan.tier));
    }
    if found.disk_kind != kind {
        out.push("disk type (it cannot change after creation)".to_owned());
    }
    if found.disk_gb != plan.disk_gb {
        out.push(format!(
            "disk {} GB (zcd.toml: {})",
            found.disk_gb, plan.disk_gb
        ));
    }
    if found.storage_auto_resize {
        out.push("automatic disk growth is on".to_owned());
    }
    out
}

/// Creates the instance (unless it exists) and waits until it runs.
pub(super) async fn create_instance(
    ports: GraduatePorts<'_>,
    name: &SqlInstanceName,
    plan: &SqlPlan,
    labels: &Labels,
) -> Result<SqlInstance, PortError> {
    ports
        .service_usage
        .batch_enable(&name.project, &[SQL_API.to_owned()])
        .await?;
    if ports.cloudsql.get_instance(name).await?.is_none() {
        let operation = match ports
            .cloudsql
            .create_instance(&plan.new_instance(name, labels))
            .await
        {
            Ok(operation) => operation,
            // No instance has the name, yet it is taken: an instance of that name was deleted
            // (an earlier `--abort` or `--delete-data`), and Cloud SQL keeps the name for up to
            // a week.
            Err(PortError::AlreadyExists { .. }) => {
                return Err(PortError::FailedPrecondition {
                    message: format!(
                        "Cloud SQL keeps the name {} of a deleted instance for up to a week \
                         after the deletion, and no instance of that name exists in {}: run \
                         the command again once that week is over",
                        name.instance, name.project
                    ),
                });
            }
            Err(err) => return Err(err),
        };
        // Each wait lasts up to the adapter's deadline; the instance poll below takes over
        // after these.
        for _ in 0..SQL_OPERATION_WAITS {
            match ports.cloudsql.wait_operation(&operation).await? {
                SqlOperationOutcome::Done => break,
                SqlOperationOutcome::StillRunning => {}
                SqlOperationOutcome::Failed { message } => {
                    return Err(PortError::FailedPrecondition {
                        message: format!(
                            "creating Cloud SQL instance {} failed: {message}",
                            name.instance
                        ),
                    });
                }
            }
        }
    }
    for attempt in 1..=SQL_WAIT_POLLS {
        match ports.cloudsql.get_instance(name).await? {
            Some(found) if found.state == SqlInstanceState::Runnable => return Ok(found),
            Some(SqlInstance {
                state: SqlInstanceState::Failed,
                ..
            }) => {
                return Err(PortError::FailedPrecondition {
                    message: format!("Cloud SQL instance {} failed", name.instance),
                });
            }
            _ => {}
        }
        ports
            .pause
            .pause(
                SQL_WAIT_PAUSE,
                &format!(
                    "waiting for Cloud SQL instance {} to run ({attempt}/{SQL_WAIT_POLLS})",
                    name.instance
                ),
            )
            .await;
    }
    Err(PortError::Unavailable {
        message: format!(
            "Cloud SQL instance {} does not run yet; run `zcd graduate --resume` later",
            name.instance
        ),
    })
}

/// The SQL the roles job runs as `postgres`: the app's login role (its password from the job's
/// environment), `postgres` a member of it (so a restore can run as it), and the database it
/// owns. Repeatable: an existing role gets the password again, an existing database stays.
/// psql prints no statement (`ECHO none`) and terse errors, so the password never reaches the
/// log.
pub fn roles_script() -> String {
    format!(
        "\\set ON_ERROR_STOP 1\n\
         \\set ECHO none\n\
         \\set VERBOSITY terse\n\
         \\set SHOW_CONTEXT never\n\
         \\getenv app_password {ENV_APP_PASSWORD}\n\
         SELECT format('CREATE ROLE {SQL_APP_ROLE} LOGIN PASSWORD %L', :'app_password') \
         WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{SQL_APP_ROLE}') \\gexec\n\
         SELECT format('ALTER ROLE {SQL_APP_ROLE} WITH LOGIN NOSUPERUSER PASSWORD %L', \
         :'app_password') \\gexec\n\
         GRANT {SQL_APP_ROLE} TO {SQL_ADMIN};\n\
         SELECT 'CREATE DATABASE {SQL_DATABASE} OWNER {SQL_APP_ROLE}' \
         WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '{SQL_DATABASE}') \\gexec\n\
         \\echo {ROLES_DONE}\n"
    )
}

/// The roles job: `postgres:<major>-alpine` (pinned) through the connector, as the app's
/// account, with both passwords as Secret Manager references.
pub(super) fn roles_job(
    image: &str,
    instance: &SqlInstance,
    account_email: &str,
    admin: &SecretName,
    app_password: &SecretName,
) -> JobSpec {
    let script = base64(roles_script().as_bytes());
    JobSpec {
        image: image.to_owned(),
        args: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "printf %s \"${ENV_SCRIPT}\" | base64 -d > /tmp/roles.sql && psql -X -q -f \
                 /tmp/roles.sql"
            ),
        ],
        env: vec![
            EnvVar {
                name: "PGHOST".to_owned(),
                value: EnvValue::Literal(format!("/cloudsql/{}", instance.connection_name)),
            },
            EnvVar {
                name: "PGUSER".to_owned(),
                value: EnvValue::Literal(SQL_ADMIN.to_owned()),
            },
            EnvVar {
                name: "PGDATABASE".to_owned(),
                value: EnvValue::Literal(SQL_ADMIN.to_owned()),
            },
            EnvVar {
                name: "PGPASSWORD".to_owned(),
                value: EnvValue::Secret {
                    secret: admin.clone(),
                    version: "latest".to_owned(),
                },
            },
            EnvVar {
                name: ENV_APP_PASSWORD.to_owned(),
                value: EnvValue::Secret {
                    secret: app_password.clone(),
                    version: "latest".to_owned(),
                },
            },
        ],
        script: Some(JobScript {
            env: ENV_SCRIPT.to_owned(),
            base64: script,
        }),
        service_account: account_email.to_owned(),
        cloudsql_instances: vec![instance.connection_name.clone()],
        vpc_egress: None,
        timeout: ROLES_TIMEOUT,
        labels: Labels::new(),
        resources: None,
    }
}

/// Standard base64 with padding (RFC 4648), for a job script in an environment variable.
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (index, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if index <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Runs `job` once and waits for it; its log must end with [`ROLES_DONE`].
pub(super) async fn run_roles_job(
    ports: GraduatePorts<'_>,
    name: &RunJobName,
    spec: &JobSpec,
) -> Result<(), PortError> {
    use crate::ports::ExecutionOutcome;
    ports.run_jobs.upsert_job(name, spec).await?;
    let execution = ports.run_jobs.run_job(name, &[]).await?;
    for attempt in 1..=JOB_POLLS {
        match ports.run_jobs.get_execution(&execution).await? {
            ExecutionOutcome::Running => {}
            ExecutionOutcome::Succeeded => {
                // The job exits 0 only after the last statement (ON_ERROR_STOP); the log line is
                // a second check where the adapter can read it.
                return match ports.run_jobs.execution_log(&execution).await {
                    Ok(log) if !log.iter().any(|line| line.contains(ROLES_DONE)) => {
                        Err(PortError::FailedPrecondition {
                            message: format!(
                                "the database roles job {} ended without its last line",
                                name.job
                            ),
                        })
                    }
                    Ok(_) | Err(PortError::Unsupported { .. }) => Ok(()),
                    Err(err) => Err(err),
                };
            }
            ExecutionOutcome::Failed { message } => {
                return Err(PortError::FailedPrecondition {
                    message: format!("the database roles job {} failed: {message}", name.job),
                });
            }
            ExecutionOutcome::Cancelled => {
                return Err(PortError::FailedPrecondition {
                    message: format!("the database roles job {} was cancelled", name.job),
                });
            }
        }
        ports
            .pause
            .pause(
                JOB_PAUSE,
                &format!("waiting for the database roles job ({attempt}/{JOB_POLLS})"),
            )
            .await;
    }
    Err(PortError::Unavailable {
        message: format!("the database roles job {} did not finish", name.job),
    })
}

// ---------------------------------------------------------------------------------------------
// Firestore steps
// ---------------------------------------------------------------------------------------------

/// Creates `(default)` in `location` unless it exists, with deny-all rules.
pub(super) async fn create_firestore(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    location: &str,
) -> Result<(), PortError> {
    use crate::reconcile::firestore::{
        DEFAULT_DATABASE, FIRESTORE_API, NATIVE_MODE, RULES_API, RULES_RELEASE, deny_all_files,
    };
    ports
        .service_usage
        .batch_enable(project, &[FIRESTORE_API.to_owned(), RULES_API.to_owned()])
        .await?;
    match ports
        .firestore
        .get_database(project, DEFAULT_DATABASE)
        .await?
    {
        Some(found) if found.location != location => {
            return Err(PortError::FailedPrecondition {
                message: format!(
                    "Firestore (default) of {project} is in {}, the old project's in {location}",
                    found.location
                ),
            });
        }
        Some(_) => {}
        None => {
            ports
                .firestore
                .create_database(
                    project,
                    DEFAULT_DATABASE,
                    &NewDatabase {
                        location: location.to_owned(),
                        database_type: NATIVE_MODE.to_owned(),
                        delete_protection: true,
                    },
                )
                .await?;
        }
    }
    if ports
        .firestore
        .get_release(project, RULES_RELEASE)
        .await?
        .is_none()
    {
        let ruleset = ports
            .firestore
            .create_ruleset(project, &deny_all_files())
            .await?;
        ports
            .firestore
            .create_release(project, RULES_RELEASE, &ruleset.name)
            .await?;
    }
    Ok(())
}

/// `member` holds `role` on the project (unconditionally).
pub(super) async fn has_project_role(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    role: &str,
    member: &Principal,
) -> Result<bool, PortError> {
    Ok(ports
        .projects
        .get_iam_policy(project)
        .await?
        .has_member(role, member))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc_4648() {
        for (input, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), encoded, "{input}");
        }
    }

    #[test]
    fn the_roles_script_reads_the_password_from_the_environment_and_echoes_nothing() {
        let script = roles_script();
        assert!(script.contains("\\getenv app_password ZCD_APP_PASSWORD"));
        assert!(script.contains("\\set ECHO none"));
        assert!(script.contains("GRANT app TO postgres;"));
        assert!(script.contains("CREATE DATABASE app OWNER app"));
        assert!(script.ends_with("\\echo zcd-pg roles-done\n"));
    }

    #[test]
    fn the_connection_string_goes_through_the_connector_socket() {
        let url = connection_string(
            "p:europe-west1:zcd-shop",
            &SecretValue::new(b"pw1".to_vec()),
        );
        assert_eq!(
            url.expose(),
            b"postgresql://app:pw1@/app?host=/cloudsql/p:europe-west1:zcd-shop"
        );
    }
}
