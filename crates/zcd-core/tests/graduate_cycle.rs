//! The whole round trip on in-memory fakes, for every recipe and database: `zcd init` makes the
//! zero-cost project, the app runs there, `zcd graduate` moves it to its paid project in five
//! stages (create, ci, data, switch, cleanup), and `zcd downgrade` brings it back in five stages,
//! until the paid project is a zero-cost project again.
//!
//! At every stage a repeated plan has nothing left to do, and every call goes to a fake (the
//! fakes never wait: a call that did real I/O would leave a future pending and fail the test).
//! At the end the budget is back at the zero-cost amount, the kill-switch state at schema 1,
//! nothing paid is left in the fakes, and the month's spend so far does not close the project.
//!
//! The jobs of the stages run against a model of the databases ([`Jobs`]): the SQL each job
//! carries changes the model and prints what the real script prints; Firestore probe jobs take
//! their 15 minutes and answer by the IAM roles of their account. On top of the round trips:
//! every stage's apply killed in the middle and continued with `--resume`, and `--abort` from
//! every point of a Cloud SQL move in both directions.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use zcd_core::changes::RepoFiles;
use zcd_core::domain::{BackupFile, BackupOrigin, DnsBackups};
use zcd_core::killswitch_image::KillswitchSources;
use zcd_core::ks_guard::killswitch_service;
use zcd_core::ks_state::{Amount, KsState, LABEL_KS_LEVEL, Timestamp, TripLevel, state_object};
use zcd_core::manifest::Manifest;
use zcd_core::ports::{
    BillingAccount, BillingAccountId, BudgetsApi, EnvValue, EnvVar, ExecutionName,
    ExecutionOutcome, IdTokenSource, Ingress, JobSpec, Labels, NewService, ObjectName, OciRepo,
    PortError, Principal, ProjectId, ProjectNumber, ProjectsApi, QuotaRoutes, QuotaRouting,
    RevisionTemplate, RunApi, RunJobName, RunJobsApi, SecretValue, ServiceName, Site, SiteId, Sku,
    TopicName,
};
use zcd_core::reconcile::deploy::{AuditFinding, EmbeddedAudit};
use zcd_core::reconcile::graduate::create::{
    GUARD_TOPIC_PREFIX, HOSTING_EGRESS_SKU, HOSTING_SERVICE_ID,
};
use zcd_core::reconcile::graduate::image_copy::oci_repo;
use zcd_core::reconcile::graduate::progress::{Progress, progress_location};
use zcd_core::reconcile::graduate::{
    BillingChoice, Direction, DowngradeDatabase, GraduateError, GraduatePlan, GraduatePorts,
    GraduateRequest, Stage, apply_downgrade, apply_graduate, plan_downgrade, plan_graduate,
};
use zcd_core::reconcile::init::{
    DistBinary, FixedQuota, InitPorts, InitRequest, apply_init, budget_display_name, plan_init,
};
use zcd_core::reconcile::revive::history::{history_object_name, interval_start, trip_threshold};
use zcd_core::reconcile::{Clock, NoPause, Pause};
use zcd_testkit::catalog::money;
use zcd_testkit::{
    FakeAlerting, FakeAr, FakeAsset, FakeBilling, FakeBuckets, FakeBudgets, FakeCatalog,
    FakeCloudSql, FakeCompute, FakeFirebase, FakeFirestore, FakeFirestoreData, FakeGitHub,
    FakeHosting, FakeHttpProbe, FakeIam, FakeImageBuilder, FakeLocalSmoke, FakeLogging,
    FakeMonitoring, FakeOci, FakePasswords, FakeProjects, FakePubSub, FakeRegistry,
    FakeRemoteBranch, FakeRun, FakeRunJobs, FakeScheduler, FakeSecrets, FakeServiceUsage,
    FakeStateStore, FakeWorkloadIdentity, MemoryPlanStore, MemoryRepo, ScriptedExecution,
    SteppingClock, block_on, http_response,
};

const OLD_ACCOUNT: &str = "000000-000000-000000";
const PAID_ACCOUNT: &str = "111111-111111-111111";
const PAID: &str = "zcd-shop-9b8c7d";
const T0: u64 = 1_796_032_800; // 2026-11-30T10:00:00Z
const DOCKERFILE: &str = "FROM nginx:1.29-alpine\nCOPY . /usr/share/nginx/html\n";

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn project(id: &str) -> ProjectId {
    ProjectId::parse(id).expect("project id")
}

fn paid() -> ProjectId {
    project(PAID)
}

fn account(id: &str) -> BillingAccount {
    BillingAccount {
        id: BillingAccountId(id.into()),
        display_name: "My Billing Account".into(),
        open: true,
        currency_code: "EUR".into(),
    }
}

fn dist() -> DistBinary {
    DistBinary {
        version: "0.3.0".into(),
        target: "x86_64-unknown-linux-musl".into(),
        bytes: b"\x7fELF zcd".to_vec(),
    }
}

fn sku(id: &str, description: &str, unit: &str, price: &str, region: &str) -> Sku {
    Sku {
        sku_id: id.into(),
        description: description.into(),
        usage_unit: unit.into(),
        unit_price: money("EUR", price),
        regions: vec![region.into()],
    }
}

/// List prices of every service a paid app may use, in `region`.
fn catalog(region: &str) -> FakeCatalog {
    use zcd_core::reconcile::graduate::create::{CLOUD_SQL_SERVICE_ID, FIRESTORE_SERVICE_ID};
    let place = if region == "us-central1" {
        "Iowa"
    } else {
        "Belgium"
    };
    let run: Vec<Sku> = block_on(zcd_core::ports::CatalogApi::skus(
        &FakeCatalog::synthetic(),
        "152E-C115-5142",
        "EUR",
    ))
    .expect("synthetic prices")
    .into_iter()
    .map(|mut sku| {
        sku.regions.push(region.into());
        sku
    })
    .collect();
    FakeCatalog::synthetic()
        .with_skus("152E-C115-5142", "EUR", run)
        .with_skus(
            HOSTING_SERVICE_ID,
            "EUR",
            vec![sku(
                HOSTING_EGRESS_SKU,
                "Outgoing Bandwidth",
                "GiBy",
                "0.1347",
                "global",
            )],
        )
        .with_skus(
            CLOUD_SQL_SERVICE_ID,
            "EUR",
            vec![
                sku(
                    "S-I",
                    &format!("Cloud SQL for PostgreSQL: Zonal - Micro instance in {place}"),
                    "h",
                    "0.0096",
                    region,
                ),
                sku(
                    "S-D",
                    &format!("Cloud SQL for PostgreSQL: Zonal - Standard storage in {place}"),
                    "GiBy.mo",
                    "0.083",
                    region,
                ),
                sku(
                    "S-B",
                    &format!("Cloud SQL for PostgreSQL: Backups in {place}"),
                    "GiBy.mo",
                    "0.074",
                    region,
                ),
            ],
        )
        .with_skus(
            FIRESTORE_SERVICE_ID,
            "EUR",
            vec![
                sku(
                    "F-R",
                    "Cloud Firestore Read Ops",
                    "count",
                    "0.00000031",
                    "eur3",
                ),
                sku(
                    "F-W",
                    "Cloud Firestore Entity Writes",
                    "count",
                    "0.00000093",
                    "eur3",
                ),
                sku(
                    "F-D",
                    "Cloud Firestore Entity Deletes",
                    "count",
                    "0.00000010",
                    "eur3",
                ),
                sku(
                    "F-S",
                    "Cloud Firestore Stored Data",
                    "GiBy.mo",
                    "0.17",
                    "eur3",
                ),
            ],
        )
}

#[derive(Default)]
struct Routes(Mutex<Vec<QuotaRoutes>>);

impl QuotaRouting for Routes {
    fn route(&self, routes: &QuotaRoutes) {
        self.0.lock().expect("lock").push(routes.clone());
    }
}

struct Tokens;

#[async_trait]
impl IdTokenSource for Tokens {
    async fn id_token(&self, _audience: &str) -> Result<SecretValue, PortError> {
        Ok(SecretValue::new(b"id-token".to_vec()))
    }
}

struct NoBackups;

impl DnsBackups for NoBackups {
    fn save(&self, _: &str, _: &BackupFile, _: BackupOrigin) -> std::io::Result<String> {
        Err(std::io::Error::other("no DNS in this test"))
    }
    fn list(&self, _: &str) -> std::io::Result<Vec<(BackupFile, String, BackupOrigin)>> {
        Ok(Vec::new())
    }
}

struct NoAudit;

#[async_trait]
impl EmbeddedAudit for NoAudit {
    async fn audit(
        &self,
        _project: &ProjectId,
        _service: &str,
        _ci: bool,
    ) -> Result<Vec<AuditFinding>, PortError> {
        Ok(Vec::new())
    }
}

/// Builds into both registry fakes: Artifact Registry (tags, sizes) and the OCI registry API
/// (manifests and blobs a copy reads).
struct SystemBuilder {
    ar: Arc<FakeAr>,
    oci: Arc<FakeOci>,
}

#[async_trait]
impl zcd_core::ports::ImageBuilder for SystemBuilder {
    async fn build_and_push(
        &self,
        context: &zcd_core::ports::BuildContext,
        image: &zcd_core::ports::DockerImageRef,
    ) -> Result<String, PortError> {
        let layer = format!(
            "{:?}",
            context.files().iter().map(|f| &f.path).collect::<Vec<_>>()
        );
        let digest = self.oci.put_image(
            &oci_repo(&image.repository, &image.package),
            &image.tag,
            &[layer.as_str()],
        );
        self.ar.push_tagged(
            &image.repository,
            zcd_core::ports::DockerImage {
                package: image.package.clone(),
                digest: digest.clone(),
                tags: vec![image.tag.clone()],
                size_bytes: 1024,
                uploaded_at: UNIX_EPOCH,
            },
        )?;
        Ok(digest)
    }
}

/// The registry API of Artifact Registry. With Google both are views of one registry: a
/// manifest the registry API stores is an image Artifact Registry lists, and an image Artifact
/// Registry deletes is gone from the registry API.
struct Registry<'w> {
    world: &'w World,
}

impl Registry<'_> {
    /// The Artifact Registry repository and package of a registry path.
    fn package(repo: &OciRepo) -> Option<(zcd_core::ports::RepositoryName, String)> {
        let location = repo.host.strip_suffix("-docker.pkg.dev")?;
        let mut parts = repo.path.splitn(3, '/');
        let (project_id, repository, package) = (parts.next()?, parts.next()?, parts.next()?);
        Some((
            zcd_core::ports::RepositoryName {
                project: project(project_id),
                location: location.into(),
                repository: repository.into(),
            },
            package.into(),
        ))
    }

    /// Whether Artifact Registry lists `digest` in the package of `repo`.
    fn listed(&self, repo: &OciRepo, digest: &str) -> bool {
        let Some((name, package)) = Self::package(repo) else {
            return true;
        };
        block_on(zcd_core::ports::ArApi::list_images(&*self.world.ar, &name))
            .map(|images| {
                images
                    .iter()
                    .any(|image| image.package == package && image.digest == digest)
            })
            .unwrap_or(false)
    }
}

#[async_trait]
impl zcd_core::ports::OciRegistryApi for Registry<'_> {
    async fn head_manifest(
        &self,
        repo: &OciRepo,
        reference: &zcd_core::ports::Reference,
    ) -> Result<Option<String>, PortError> {
        let found = self.world.oci.head_manifest(repo, reference).await?;
        Ok(found.filter(|digest| self.listed(repo, digest)))
    }

    async fn get_manifest(
        &self,
        repo: &OciRepo,
        reference: &zcd_core::ports::Reference,
    ) -> Result<zcd_core::ports::RawManifest, PortError> {
        self.world.oci.get_manifest(repo, reference).await
    }

    async fn put_manifest(
        &self,
        repo: &OciRepo,
        reference: &zcd_core::ports::Reference,
        manifest: &zcd_core::ports::RawManifest,
    ) -> Result<String, PortError> {
        let digest = self
            .world
            .oci
            .put_manifest(repo, reference, manifest)
            .await?;
        if let Some((name, package)) = Self::package(repo) {
            let tags = match reference {
                zcd_core::ports::Reference::Tag(tag) => vec![tag.clone()],
                zcd_core::ports::Reference::Digest(_) => Vec::new(),
            };
            let _ = self.world.ar.push_tagged(
                &name,
                zcd_core::ports::DockerImage {
                    package,
                    digest: digest.clone(),
                    tags,
                    size_bytes: 1024,
                    uploaded_at: UNIX_EPOCH,
                },
            );
        }
        Ok(digest)
    }

    async fn head_blob(&self, repo: &OciRepo, digest: &str) -> Result<bool, PortError> {
        self.world.oci.head_blob(repo, digest).await
    }

    async fn mount_blob(
        &self,
        from: &OciRepo,
        to: &OciRepo,
        digest: &str,
    ) -> Result<zcd_core::ports::MountOutcome, PortError> {
        self.world.oci.mount_blob(from, to, digest).await
    }

    async fn copy_blob(&self, from: &OciRepo, to: &OciRepo, digest: &str) -> Result<(), PortError> {
        self.world.oci.copy_blob(from, to, digest).await
    }
}

/// The state bucket, with an apply that may be cut: the write of the progress object that
/// [`World::cut`] counts down to fails, as if the apply was killed right after the step whose
/// effect that write records.
struct Store<'w> {
    world: &'w World,
}

#[async_trait]
impl zcd_core::ports::StateStore for Store<'_> {
    async fn read(
        &self,
        object: &ObjectName,
    ) -> Result<Option<zcd_core::ports::StoredObject>, PortError> {
        self.world.objects.read(object).await
    }

    async fn write(
        &self,
        object: &ObjectName,
        bytes: &[u8],
        precondition: zcd_core::ports::WritePrecondition,
    ) -> Result<zcd_core::ports::Generation, PortError> {
        if object.object == "graduate/progress.json" {
            let mut cut = self.world.cut.lock().expect("lock");
            match *cut {
                Some(0) => {
                    *cut = None;
                    *self.world.cuts_hit.lock().expect("lock") += 1;
                    return Err(PortError::Unavailable {
                        message: "the apply was interrupted".into(),
                    });
                }
                Some(left) => *cut = Some(left - 1),
                None => {}
            }
        }
        self.world.objects.write(object, bytes, precondition).await
    }

    async fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<ObjectName>, PortError> {
        self.world.objects.list(bucket, prefix).await
    }
}

// ---------------------------------------------------------------------------------------------
// The databases behind the jobs
// ---------------------------------------------------------------------------------------------

/// The state of the maintenance function in one Postgres database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Function {
    Absent,
    On,
    Off,
}

impl Function {
    fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

/// One Postgres database: its rows, its objects (as the object survey prints them) and the
/// maintenance function.
#[derive(Debug, Clone)]
struct Pg {
    rows: u64,
    objects: Vec<String>,
    function: Function,
    server: u32,
}

impl Pg {
    fn with_data() -> Self {
        Self {
            rows: 3,
            objects: vec!["table public.orders".into()],
            function: Function::Absent,
            server: 160_004,
        }
    }

    fn empty() -> Self {
        Self {
            rows: 0,
            objects: Vec::new(),
            function: Function::Absent,
            server: 170_002,
        }
    }
}

/// The external database (Neon or the Postgres VM) and the paid project's Cloud SQL database.
#[derive(Debug, Clone)]
struct Dbs {
    external: Pg,
    cloud_sql: Pg,
}

fn notice(json: &str) -> String {
    format!("psql:/tmp/zcd.sql:12: NOTICE:  zcd-pg {json}")
}

fn succeeded(log: Vec<String>) -> ScriptedExecution {
    ScriptedExecution {
        outcome: ExecutionOutcome::Succeeded,
        log,
        running_polls: 1,
    }
}

/// Standard base64 with padding.
fn unbase64(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut bits = 0u32;
    let mut count = 0;
    for byte in text.bytes().filter(|b| *b != b'=') {
        let value = ALPHABET.iter().position(|c| *c == byte).expect("base64") as u32;
        bits = (bits << 6) | value;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    out
}

fn env_literal(spec: &JobSpec, name: &str) -> Option<String> {
    spec.env
        .iter()
        .find_map(|var| match (var.name == name, &var.value) {
            (true, EnvValue::Literal(text)) => Some(text.clone()),
            _ => None,
        })
}

/// The jobs of every stage, played against the model: each execution's effect and log follow
/// from its job template (the SQL it runs, the database it reaches, the Firestore roles of its
/// account) at the moment it starts.
struct Jobs<'w> {
    world: &'w World,
}

impl Jobs<'_> {
    /// What one execution of `spec` does, and prints.
    fn execute(&self, name: &RunJobName, spec: &JobSpec) -> ScriptedExecution {
        let world = self.world;
        if spec.args.iter().any(|arg| arg == "zcd_killswitch.probe") {
            return self.firestore_probe(name, spec);
        }
        let mut dbs = world.dbs.lock().expect("lock");
        let on_cloud_sql = !spec.cloudsql_instances.is_empty();
        if name.job.ends_with("pg-copy") {
            // The copy runs from the old side: up, the external database into Cloud SQL; down,
            // Cloud SQL into the empty Neon database.
            let up = *world.direction.lock().expect("lock") == Direction::Up;
            let (from, to) = if up {
                (dbs.external.clone(), &mut dbs.cloud_sql)
            } else {
                (dbs.cloud_sql.clone(), &mut dbs.external)
            };
            to.rows = from.rows;
            to.objects = from.objects;
            return succeeded(vec!["zcd-pg copy-done".into()]);
        }
        // The SQL comes in a variable of its own, or as the job's script itself.
        let sql = env_literal(spec, "ZCD_SQL")
            .or_else(|| spec.script.as_ref().map(|script| script.base64.clone()))
            .map(|text| String::from_utf8(unbase64(&text)).expect("utf8"))
            .filter(|sql| sql.starts_with("-- zcd:"));
        let Some(sql) = sql else {
            // The roles of the new instance and the app's database, created with psql (the
            // Cloud SQL Admin API lists it).
            for connection in &spec.cloudsql_instances {
                let mut parts = connection.split(':');
                let (Some(project_id), Some(_), Some(instance)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    panic!("connection name {connection}");
                };
                let created = block_on(zcd_core::ports::CloudSqlApi::create_database(
                    &world.cloudsql,
                    &zcd_core::ports::SqlInstanceName {
                        project: project(project_id),
                        instance: instance.into(),
                    },
                    "app",
                ));
                assert!(
                    matches!(created, Ok(()) | Err(PortError::AlreadyExists { .. })),
                    "{created:?}"
                );
            }
            return succeeded(vec!["zcd-pg roles-done".into()]);
        };
        let db = if on_cloud_sql {
            &mut dbs.cloud_sql
        } else {
            &mut dbs.external
        };
        let header = sql.lines().next().unwrap_or_default();
        let log = if header.contains("the tables maintenance mode covers") {
            vec![
                notice(
                    r#"{"kind":"survey-table","name":"public.orders","partitioned":false,"extension":false,"owned":true,"trigger":true}"#,
                ),
                notice(&format!(
                    r#"{{"kind":"survey-done","tables":1,"schema":{schema},"function":"{f}","foreign_objects":0,"server_version_num":{v},"database_bytes":{b}}}"#,
                    schema = db.function != Function::Absent,
                    f = db.function.as_str(),
                    v = db.server,
                    b = 5u64 << 20
                )),
            ]
        } else if header.contains("write probe") {
            let expect = if header.contains("maintenance mode on") {
                "on"
            } else {
                "off"
            };
            let blocked = u8::from(db.function == Function::On);
            let missing = u8::from(db.function == Function::Absent);
            vec![notice(&format!(
                r#"{{"kind":"probe","expect":"{expect}","tables":1,"blocked":{blocked},"denied":0,"missing_triggers":{missing},"function":"{f}"}}"#,
                f = db.function.as_str()
            ))]
        } else if header.contains("maintenance mode on") {
            db.function = Function::On;
            vec![notice(r#"{"kind":"on-done","tables":1}"#)]
        } else if header.contains("maintenance mode off") {
            let schema = db.function != Function::Absent;
            if schema {
                db.function = Function::Off;
            }
            vec![notice(&format!(
                r#"{{"kind":"off-done","schema":{schema}}}"#
            ))]
        } else if header.contains("drop the maintenance schema") {
            let dropped = db.function != Function::Absent;
            db.function = Function::Absent;
            vec![notice(&format!(
                r#"{{"kind":"drop-done","dropped":{dropped}}}"#
            ))]
        } else if header.contains("what a copy is compared by") {
            vec![
                notice(&format!(
                    r#"{{"kind":"verify-table","name":"public.orders","rows":{rows},"pk_md5":"{md5}","owner":true,"privileges":true}}"#,
                    rows = db.rows,
                    md5 = if db.rows == 3 { "abc" } else { "other" }
                )),
                notice(
                    r#"{"kind":"verify-catalog","constraints":"1 a","indexes":"1 b","functions":"0 c","views":"0 d","triggers":"0 e","defaults":"1 f"}"#,
                ),
                notice(r#"{"kind":"verify-done","tables":1,"maintenance_objects":0}"#),
            ]
        } else if header.contains("the objects of this database") {
            let mut lines: Vec<String> = db
                .objects
                .iter()
                .map(|object| {
                    let (what, name) = object.split_once(' ').expect("kind and name");
                    notice(&format!(
                        r#"{{"kind":"object","what":"{what}","name":"{name}"}}"#
                    ))
                })
                .collect();
            lines.push(notice(&format!(
                r#"{{"kind":"objects-done","objects":{},"server_version_num":{}}}"#,
                db.objects.len(),
                db.server
            )));
            lines
        } else if header.contains("drop what an earlier restore") {
            db.objects.clear();
            db.rows = 0;
            vec![notice(r#"{"kind":"dropped"}"#)]
        } else {
            panic!("a job ran SQL the model does not know: {header}");
        };
        succeeded(log)
    }

    /// The Firestore write probe (`python -m zcd_killswitch.probe`): one JSON line per probe,
    /// `written` while the job's account may write the target project's Firestore, `denied` once
    /// it may only read it; exit 1 unless every probe wrote. The probes take their time: see
    /// [`Timed`].
    fn firestore_probe(&self, name: &RunJobName, spec: &JobSpec) -> ScriptedExecution {
        let target =
            env_literal(spec, "ZCD_TARGET_PROJECT").unwrap_or_else(|| name.project.to_string());
        let policy = block_on(ProjectsApi::get_iam_policy(
            &self.world.projects,
            &project(&target),
        ))
        .expect("policy");
        let member = Principal(format!("serviceAccount:{}", spec.service_account));
        let written = policy.has_member("roles/datastore.user", &member);
        let result = if written { "written" } else { "denied" };
        let count: u32 = env_literal(spec, "ZCD_PROBE_COUNT")
            .and_then(|n| n.parse().ok())
            .unwrap_or(1);
        let mut log: Vec<String> = (1..=count)
            .map(|n| format!(r#"{{"action":"probe","result":"{result}","probe":{n}}}"#))
            .collect();
        log.push(format!(r#"{{"action":"probe-done","probes":{count}}}"#));
        ScriptedExecution {
            outcome: if written {
                ExecutionOutcome::Succeeded
            } else {
                ExecutionOutcome::Failed {
                    message: "exit 1".into(),
                }
            },
            log,
            running_polls: 0,
        }
    }
}

/// An execution of a probe job runs as long as its probes take, one every
/// `ZCD_PROBE_INTERVAL_S` from its start, and its log grows as they come.
#[derive(Debug, Clone)]
struct Timed {
    started: SystemTime,
    interval: Duration,
    lines: usize,
}

impl Timed {
    fn of(spec: &JobSpec, started: SystemTime) -> Option<Self> {
        if !spec.args.iter().any(|arg| arg == "zcd_killswitch.probe") {
            return None;
        }
        let interval = env_literal(spec, "ZCD_PROBE_INTERVAL_S")
            .and_then(|n| n.parse().ok())
            .unwrap_or(15);
        let count: usize = env_literal(spec, "ZCD_PROBE_COUNT")
            .and_then(|n| n.parse().ok())
            .unwrap_or(1);
        Some(Self {
            started,
            interval: Duration::from_secs(interval),
            lines: count,
        })
    }

    /// Probe lines printed by `now` (probe `n` ends a second after it starts).
    fn printed(&self, now: SystemTime) -> usize {
        let Ok(since) = now.duration_since(self.started) else {
            return 0;
        };
        let mut printed = 0;
        while printed < self.lines
            && self.interval * u32::try_from(printed).expect("small") + Duration::from_secs(1)
                <= since
        {
            printed += 1;
        }
        printed
    }

    fn finished(&self, now: SystemTime) -> bool {
        self.printed(now) == self.lines
    }
}

#[async_trait]
impl RunJobsApi for Jobs<'_> {
    async fn upsert_job(&self, name: &RunJobName, spec: &JobSpec) -> Result<(), PortError> {
        self.world.run_jobs.upsert_job(name, spec).await
    }

    async fn run_job(
        &self,
        name: &RunJobName,
        env_overrides: &[EnvVar],
    ) -> Result<ExecutionName, PortError> {
        let spec = self.world.run_jobs.job(name);
        if let Some(spec) = &spec {
            let run = self.execute(name, spec);
            self.world.run_jobs.script_job(name, move |_| run.clone());
        }
        let execution = self.world.run_jobs.run_job(name, env_overrides).await?;
        if let Some(timed) = spec.and_then(|spec| Timed::of(&spec, self.world.clock.now())) {
            self.world
                .timed
                .lock()
                .expect("lock")
                .insert(execution.clone(), timed);
        }
        Ok(execution)
    }

    async fn get_execution(&self, name: &ExecutionName) -> Result<ExecutionOutcome, PortError> {
        let timed = self.world.timed.lock().expect("lock").get(name).cloned();
        if let Some(timed) = timed {
            self.world.run_jobs.get_execution(name).await?;
            if !timed.finished(self.world.clock.now()) {
                return Ok(ExecutionOutcome::Running);
            }
        }
        self.world.run_jobs.get_execution(name).await
    }

    async fn execution_log(&self, name: &ExecutionName) -> Result<Vec<String>, PortError> {
        let mut log = self.world.run_jobs.execution_log(name).await?;
        let timed = self.world.timed.lock().expect("lock").get(name).cloned();
        if let Some(timed) = timed
            && !timed.finished(self.world.clock.now())
        {
            log.truncate(timed.printed(self.world.clock.now()));
        }
        Ok(log)
    }

    async fn cancel_execution(&self, name: &ExecutionName) -> Result<(), PortError> {
        self.world.run_jobs.cancel_execution(name).await
    }

    async fn delete_job(&self, name: &RunJobName) -> Result<(), PortError> {
        self.world.run_jobs.delete_job(name).await
    }
}

// ---------------------------------------------------------------------------------------------
// The world
// ---------------------------------------------------------------------------------------------

/// One app's round trip: its recipe, the `[graduate]` table, and where it starts.
#[derive(Debug, Clone)]
struct Case {
    recipe: &'static str,
    graduate: &'static str,
    /// The zero-cost project is the app's own (`zcd init --isolated`), not the shared host.
    isolated: bool,
    region: &'static str,
}

impl Case {
    fn manifest(&self, home: &ProjectId) -> String {
        let region = if self.region == "europe-west1" {
            String::new()
        } else {
            format!("region = \"{}\"\n", self.region)
        };
        let isolated = if self.isolated {
            "isolated = true\n"
        } else {
            ""
        };
        format!(
            "schema = 1\nname = \"shop\"\nrecipe = \"{}\"\nproject = \"{home}\"\n{isolated}{region}\n\
             [deploy]\nbranch = \"main\"\nschedule = [\"17 2 * * 3\"]\n\n{}",
            self.recipe, self.graduate
        )
    }

    fn cloud_sql(&self) -> bool {
        self.graduate.contains("cloud-sql")
    }

    fn firestore(&self) -> bool {
        self.recipe == "api-firestore"
    }
}

struct World {
    case: Case,
    home: ProjectId,
    projects: FakeProjects,
    billing: FakeBilling,
    budgets: FakeBudgets,
    service_usage: FakeServiceUsage,
    firebase: FakeFirebase,
    logging: FakeLogging,
    iam: FakeIam,
    buckets: FakeBuckets,
    objects: FakeStateStore,
    ar: Arc<FakeAr>,
    builder: FakeImageBuilder,
    run: FakeRun,
    pubsub: FakePubSub,
    alerting: FakeAlerting,
    hosting: FakeHosting,
    compute: FakeCompute,
    secrets: FakeSecrets,
    passwords: FakePasswords,
    registry: FakeRegistry,
    wif: FakeWorkloadIdentity,
    scheduler: FakeScheduler,
    github: FakeGitHub,
    firestore: FakeFirestore,
    monitoring: FakeMonitoring,
    asset: FakeAsset,
    probe: FakeHttpProbe,
    smoke: FakeLocalSmoke,
    cloudsql: FakeCloudSql,
    run_jobs: FakeRunJobs,
    oci: Arc<FakeOci>,
    system_builder: SystemBuilder,
    firestore_data: FakeFirestoreData,
    catalog: FakeCatalog,
    remote: FakeRemoteBranch,
    repo: MemoryRepo,
    sources: KillswitchSources,
    dist: DistBinary,
    clock: SteppingClock,
    routes: Routes,
    plans: MemoryPlanStore,
    dbs: Mutex<Dbs>,
    direction: Mutex<Direction>,
    /// Writes of the progress object before one fails ([`Store`]), and the cuts that happened.
    cut: Mutex<Option<usize>>,
    cuts_hit: Mutex<usize>,
    /// Executions of probe jobs and how long they run.
    timed: Mutex<BTreeMap<ExecutionName, Timed>>,
    /// Test messages the simulated guard has answered.
    guard_seen: Mutex<usize>,
}

/// The pauses of the stages: the time passes, and the guard of the paid project answers a
/// test message of the kill-switch gate by tripping the paid project to 50 and mirroring it.
struct Sim<'w> {
    world: &'w World,
}

#[async_trait]
impl Pause for Sim<'_> {
    async fn pause(&self, duration: Duration, _reason: &str) {
        let world = self.world;
        world.clock.advance(duration);
        world.answer_guard_test();
    }

    async fn time_limit(&self, _duration: Duration) {}
}

impl World {
    fn new(case: Case) -> Self {
        let ar = Arc::new(FakeAr::new());
        let oci = Arc::new(FakeOci::new());
        let world = Self {
            home: project("zcd-home-4f2a1c"),
            projects: FakeProjects::new(),
            billing: FakeBilling::new()
                .with_account(account(OLD_ACCOUNT))
                .with_account(account(PAID_ACCOUNT))
                .with_account_permissions(
                    &BillingAccountId(PAID_ACCOUNT.into()),
                    &zcd_core::reconcile::graduate::create::ACCOUNT_PERMISSIONS,
                )
                .with_account_permissions(
                    &BillingAccountId(OLD_ACCOUNT.into()),
                    &zcd_core::reconcile::graduate::create::ACCOUNT_PERMISSIONS,
                ),
            budgets: FakeBudgets::new(),
            service_usage: FakeServiceUsage::new(),
            firebase: FakeFirebase::new(),
            logging: FakeLogging::new(),
            iam: FakeIam::new(),
            buckets: FakeBuckets::new(),
            objects: FakeStateStore::new(),
            builder: FakeImageBuilder::pushing_to(ar.clone()),
            system_builder: SystemBuilder {
                ar: ar.clone(),
                oci: oci.clone(),
            },
            ar,
            run: FakeRun::new(),
            pubsub: FakePubSub::new(),
            alerting: FakeAlerting::new(),
            hosting: FakeHosting::new().with_site(Site {
                id: SiteId(PAID.into()),
                project: paid(),
                default_url: format!("https://{PAID}.web.app"),
            }),
            compute: FakeCompute::new(),
            secrets: FakeSecrets::new(),
            passwords: FakePasswords::new(),
            registry: FakeRegistry::new().with_tag(
                zcd_core::ports::PublicImage {
                    registry: "docker.io".into(),
                    repository: "library/postgres".into(),
                    tag: "17-alpine".into(),
                },
                &format!("sha256:{}", "b".repeat(64)),
            ),
            wif: FakeWorkloadIdentity::new(),
            scheduler: FakeScheduler::new(),
            github: FakeGitHub::accepting("owner/shop"),
            firestore: FakeFirestore::new(),
            monitoring: FakeMonitoring::new(),
            asset: FakeAsset::new(),
            probe: FakeHttpProbe::new(),
            smoke: FakeLocalSmoke::new(),
            cloudsql: FakeCloudSql::new(),
            run_jobs: FakeRunJobs::new(),
            oci,
            firestore_data: FakeFirestoreData::new()
                .with_database(&project("zcd-home-4f2a1c"), "(default)")
                .with_database(&project("zcd-shop-4f2a1c"), "(default)")
                .with_database(&paid(), "(default)"),
            catalog: catalog(case.region),
            remote: FakeRemoteBranch::new(),
            repo: MemoryRepo::new("memory://shop").with_file("Dockerfile", DOCKERFILE),
            sources: KillswitchSources::embedded().expect("embedded kill switch"),
            dist: dist(),
            clock: SteppingClock::at(at(T0)),
            routes: Routes::default(),
            plans: MemoryPlanStore::new(),
            dbs: Mutex::new(Dbs {
                external: Pg::with_data(),
                cloud_sql: Pg::empty(),
            }),
            direction: Mutex::new(Direction::Up),
            timed: Mutex::new(BTreeMap::new()),
            cut: Mutex::new(None),
            cuts_hit: Mutex::new(0),
            guard_seen: Mutex::new(0),
            case,
        };
        let world = world.init_home();
        world.deploy_home();
        world.old_ci();
        world
    }

    /// `zcd ci --set-github-token` and `zcd ci` in the zero-cost project: the app deploys from
    /// GitHub Actions and rebuilds on a schedule; the person pushes the changes.
    fn old_ci(&self) {
        use zcd_core::reconcile::ci::{CiPlan, CiPorts, CiRequest, GitHubIds, apply_ci, plan_ci};
        use zcd_core::reconcile::schedule;
        self.secrets.insert_secret(
            &schedule::token_secret(&self.home, "shop"),
            schedule::token_labels("shop"),
            schedule::token_annotations("owner/shop", "main", None),
            Some(SecretValue::new("github_pat_test")),
        );
        let ports = CiPorts {
            projects: &self.projects,
            wif: &self.wif,
            run: &self.run,
            iam: &self.iam,
            ar: &*self.ar,
            buckets: &self.buckets,
            objects: &self.objects,
            service_usage: &self.service_usage,
            scheduler: &self.scheduler,
            secrets: &self.secrets,
            pause: &NoPause,
        };
        let text = String::from_utf8(self.repo.file("zcd.toml").expect("zcd.toml")).expect("utf8");
        let request = CiRequest {
            project: self.home.clone(),
            manifest: Manifest::from_toml_str(&text).expect("manifest"),
            github: zcd_core::git_remote::parse("git@github.com:owner/shop.git").expect("remote"),
            github_ids: GitHubIds {
                owner_id: 1001,
                repository_id: 2002,
            },
            default_branch: Some("main".into()),
            zcd_version: self.dist.version.clone(),
        };
        let plan = block_on(plan_ci(
            ports,
            &request,
            &self.repo,
            &self.plans,
            at(T0 - 600),
        ))
        .expect("old ci plan");
        let CiPlan::Planned { stored, .. } = plan else {
            panic!("the old ci had nothing to do");
        };
        block_on(apply_ci(
            ports,
            &self.repo,
            &self.plans,
            &stored.id,
            None,
            at(T0 - 590),
        ))
        .expect("old ci apply");
        self.push();
    }

    fn init_ports(&self) -> InitPorts<'_> {
        InitPorts {
            projects: &self.projects,
            billing: &self.billing,
            budgets: &self.budgets,
            service_usage: &self.service_usage,
            firebase: &self.firebase,
            logging: &self.logging,
            iam: &self.iam,
            buckets: &self.buckets,
            objects: &self.objects,
            ar: &*self.ar,
            builder: &self.builder,
            run: &self.run,
            pubsub: &self.pubsub,
            alerting: &self.alerting,
            pause: &NoPause,
            quota: &FixedQuota,
        }
    }

    /// The zero-cost project as `zcd init` leaves it (shared, or the app's own), and zcd.toml.
    fn init_home(mut self) -> Self {
        let request = InitRequest {
            billing_account: Some(BillingAccountId(OLD_ACCOUNT.into())),
            new_project_suffix: "4f2a1c".into(),
            region: Some(self.case.region.into()),
            isolated: self.case.isolated.then(|| "shop".to_owned()),
            ..InitRequest::default()
        };
        let now = at(T0 - 3600);
        let plan = block_on(plan_init(
            self.init_ports(),
            &request,
            &self.sources,
            &self.dist,
            &self.plans,
            now,
        ))
        .expect("init plan");
        let stored = plan.stored.expect("init stored a plan");
        block_on(apply_init(
            self.init_ports(),
            &self.plans,
            &stored.id,
            None,
            &self.sources,
            &self.dist,
            now,
        ))
        .expect("init apply");
        self.home = project(if self.case.isolated {
            "zcd-shop-4f2a1c"
        } else {
            "zcd-home-4f2a1c"
        });
        assert!(
            self.projects.project(&self.home).is_some(),
            "init made {}",
            self.home
        );
        let text = self.case.manifest(&self.home);
        self.repo = MemoryRepo::new("memory://shop")
            .with_file("Dockerfile", DOCKERFILE)
            .with_file("zcd.toml", text.as_str());
        self.push();
        self
    }

    /// The app running in the zero-cost project with its database.
    fn deploy_home(&self) {
        let region = self.case.region;
        let repo = OciRepo {
            host: format!("{region}-docker.pkg.dev"),
            path: format!("{}/zcd-apps/shop", self.home),
        };
        let digest = self
            .oci
            .put_image(&repo, "r1", &["app-layer-1", "app-layer-2"]);
        self.ar
            .push_tagged(
                &zcd_core::ports::RepositoryName {
                    project: self.home.clone(),
                    location: region.into(),
                    repository: "zcd-apps".into(),
                },
                zcd_core::ports::DockerImage {
                    package: "shop".into(),
                    digest: digest.clone(),
                    tags: vec!["r1".into()],
                    size_bytes: 1024,
                    uploaded_at: UNIX_EPOCH,
                },
            )
            .expect("the app's image");
        let mut template = RevisionTemplate {
            revision: None,
            image: format!("{}/{}@{digest}", repo.host, repo.path),
            port: 8080,
            memory: "512Mi".into(),
            cpu: 1,
            min_instances: 0,
            max_instances: 2,
            concurrency: None,
            request_timeout: None,
            service_account: if self.case.recipe == "static" {
                format!("zcd-run@{}.iam.gserviceaccount.com", self.home)
            } else {
                // `zcd neon link`, `zcd postgres init` or `zcd firestore init` made it.
                let runtime = zcd_core::reconcile::neon::app_runtime_account(&self.home, "shop");
                self.iam
                    .insert_service_account(zcd_core::ports::ServiceAccount {
                        email: runtime.email(),
                        name: runtime.clone(),
                        unique_id: "76".into(),
                        display_name: "shop".into(),
                        disabled: false,
                    });
                runtime.email()
            },
            env: Vec::new(),
            labels: Labels::new(),
            vpc_egress: None,
            cloudsql_instances: Vec::new(),
            sidecars: Vec::new(),
        };
        match self.case.recipe {
            "api-neon" | "api-postgres-micro" => {
                // `zcd neon link` (or the VM recipe) wrote the connection string.
                let url = zcd_core::reconcile::neon::database_secret(&self.home, "shop");
                let annotations = if self.case.recipe == "api-neon" {
                    [(
                        zcd_core::reconcile::neon::ANNOTATION_NEON_PROJECT.to_owned(),
                        "neon-1".to_owned(),
                    )]
                    .into()
                } else {
                    Default::default()
                };
                self.secrets.insert_secret(
                    &url,
                    zcd_core::reconcile::neon::database_labels("shop"),
                    annotations,
                    Some(SecretValue::new(
                        b"postgresql://u:p@ep-1-pooler.neon.tech/db".to_vec(),
                    )),
                );
                template.env.push(EnvVar {
                    name: "DATABASE_URL".into(),
                    value: EnvValue::Secret {
                        secret: url,
                        version: "1".into(),
                    },
                });
            }
            "api-firestore" => {
                self.firestore
                    .insert_database(zcd_core::ports::FirestoreDatabase {
                        project: self.home.clone(),
                        id: "(default)".into(),
                        location: "eur3".into(),
                        database_type: "FIRESTORE_NATIVE".into(),
                        delete_protection: true,
                    });
                let mut documents = vec![
                    ("orders/o1", "{\"n\":1}"),
                    ("orders/o2", "{\"n\":2}"),
                    ("orders/o1/lines/l1", "{\"q\":3}"),
                ];
                if !self.case.isolated {
                    documents.push(("blog/b1", "{\"t\":\"other app\"}"));
                }
                for (path, fields) in documents {
                    self.firestore_data
                        .put_document(&self.home, "(default)", path, fields);
                }
                let old = Principal(format!("serviceAccount:{}", template.service_account));
                let mut policy = block_on(ProjectsApi::get_iam_policy(&self.projects, &self.home))
                    .expect("policy");
                policy.add_member("roles/datastore.user", &old);
                block_on(ProjectsApi::set_iam_policy(
                    &self.projects,
                    &self.home,
                    &policy,
                ))
                .expect("set policy");
            }
            _ => {}
        }
        block_on(self.run.create_service(
            &ServiceName {
                project: self.home.clone(),
                region: region.into(),
                service: "shop".into(),
            },
            &NewService {
                template,
                ingress: Ingress::All,
                labels: [("zcd-project".to_owned(), "shop".to_owned())].into(),
            },
        ))
        .expect("old service");
        for path in ["/", "/health"] {
            for site in [self.home.as_str(), PAID] {
                self.probe.set_response(
                    &format!("https://{site}.web.app{path}"),
                    http_response(200, &[]),
                );
            }
            self.probe.set_bearer_response(
                &format!("https://shop-fake.{region}.run.app{path}"),
                http_response(200, &[]),
            );
        }
    }

    fn guard_topic(&self) -> TopicName {
        TopicName {
            project: self.home.clone(),
            topic: format!("{GUARD_TOPIC_PREFIX}shop"),
        }
    }

    fn published(&self) -> usize {
        [
            self.guard_topic(),
            TopicName {
                project: paid(),
                topic: "zcd-ks-budget".into(),
            },
        ]
        .iter()
        .map(|topic| self.pubsub.published(topic).len())
        .sum()
    }

    /// The guard of the paid project answers a new test message: the paid state trips to 50,
    /// the level is mirrored where the guard mirrors it.
    fn answer_guard_test(&self) {
        let published = self.published();
        if published <= *self.guard_seen.lock().expect("lock") {
            return;
        }
        let Some(found) = self.projects.project(&paid()) else {
            return;
        };
        let inside = self.run.service(&killswitch_service(&paid()));
        let mirrored = match &inside {
            Some(service) => &service.labels,
            None => &found.labels,
        };
        if mirrored.get(LABEL_KS_LEVEL).map(String::as_str) == Some("50") {
            return;
        }
        *self.guard_seen.lock().expect("lock") = published;
        let now = self.clock.now();
        let interval = interval_start(now);
        let at = state_object(found.number);
        let stored = self.objects.object(&at).expect("paid state");
        let mut state: serde_json::Value = serde_json::from_slice(&stored.bytes).expect("json");
        let tripped_at = Timestamp::from_system_time(now);
        state["trip_level"] = 50.into();
        state["tripped_at"] = tripped_at.as_str().into();
        state["trip_interval"] = interval.as_str().into();
        state["last_interval_seen"] = interval.as_str().into();
        state["trip_key"] = format!("{}/50", interval.as_str()).into();
        state["intent"] = serde_json::json!({
            "billing_account": null,
            "services": {},
            "sites": {},
            "vms": [],
            "status": "acting",
            "unlink_requested_at": null,
        });
        let state = KsState::parse(state.to_string().as_bytes()).expect("tripped state");
        self.objects
            .put(&at, &state.to_canonical_bytes().expect("encode"));
        let line = format!(
            "{{\"budget\":\"25\",\"cost\":\"12.5\",\"currency\":\"EUR\",\"interval\":\"{i}\",\
             \"key\":\"{i}|12.5|test\",\"level\":50,\"message_id\":\"1000\",\
             \"publish_time\":\"{t}\",\"recorded_at\":\"{t}\",\"test\":true,\"threshold\":0.5}}\n",
            i = interval.as_str(),
            t = tripped_at.as_str()
        );
        self.objects.put(
            &ObjectName {
                bucket: at.bucket.clone(),
                object: history_object_name(&interval),
            },
            line.as_bytes(),
        );
        if let Some(service) = inside {
            let mut labels = service.labels.clone();
            labels.insert(LABEL_KS_LEVEL.into(), "50".into());
            block_on(self.run.set_labels(&service.name, &labels)).expect("mirror");
            return;
        }
        let mut labels = found.labels.clone();
        labels.insert(LABEL_KS_LEVEL.into(), "50".into());
        block_on(ProjectsApi::set_labels(
            &self.projects,
            &paid(),
            &labels,
            None,
        ))
        .expect("mirror");
    }

    fn ports<'w>(
        &'w self,
        pause: &'w dyn Pause,
        jobs: &'w Jobs<'w>,
        registry: &'w Registry<'w>,
        store: &'w Store<'w>,
    ) -> GraduatePorts<'w> {
        GraduatePorts {
            projects: &self.projects,
            billing: &self.billing,
            budgets: &self.budgets,
            service_usage: &self.service_usage,
            firebase: &self.firebase,
            logging: &self.logging,
            iam: &self.iam,
            buckets: &self.buckets,
            objects: store,
            ar: &*self.ar,
            builder: &self.system_builder,
            app_builder: &self.builder,
            run: &self.run,
            pubsub: &self.pubsub,
            alerting: &self.alerting,
            hosting: &self.hosting,
            compute: &self.compute,
            secrets: &self.secrets,
            passwords: &self.passwords,
            registry: &self.registry,
            wif: &self.wif,
            scheduler: &self.scheduler,
            github: &self.github,
            firestore: &self.firestore,
            monitoring: &self.monitoring,
            asset: &self.asset,
            probe: &self.probe,
            id_tokens: &Tokens,
            smoke: &self.smoke,
            audit: &NoAudit,
            dns: None,
            dns_backups: &NoBackups,
            neon: None,
            cloudsql: &self.cloudsql,
            run_jobs: jobs,
            oci: registry,
            image_copy: &*self.oci,
            firestore_data: &self.firestore_data,
            catalog: &self.catalog,
            remote: &self.remote,
            repo: Some(&self.repo as &dyn RepoFiles),
            killswitch_sources: &self.sources,
            dist: &self.dist,
            pause,
            clock: &self.clock,
            quota: &self.routes,
        }
    }

    /// The request of `zcd graduate` (`up`) or `zcd downgrade` in the app's repository, with
    /// zcd.toml as it is now.
    fn request(&self, direction: Direction) -> GraduateRequest {
        let text = String::from_utf8(self.repo.file("zcd.toml").expect("zcd.toml")).expect("utf8");
        GraduateRequest {
            manifest: Manifest::from_toml_str(&text).expect("manifest"),
            billing: (direction == Direction::Up)
                .then(|| BillingChoice::Own(BillingAccountId(PAID_ACCOUNT.into()))),
            stage: None,
            resume: false,
            abort: false,
            delete_data: None,
            confirm: None,
            accept_downtime: None,
            no_maintenance: None,
            no_maintenance_filter: false,
            accept_hard_stop: None,
            database: None,
            new_project_suffix: "9b8c7d".into(),
        }
    }

    fn plan(
        &self,
        direction: Direction,
        request: &GraduateRequest,
    ) -> Result<GraduatePlan, GraduateError> {
        *self.direction.lock().expect("lock") = direction;
        let sim = Sim { world: self };
        let jobs = Jobs { world: self };
        let registry = Registry { world: self };
        let store = Store { world: self };
        let ports = self.ports(&sim, &jobs, &registry, &store);
        let now = self.clock.now();
        block_on(async {
            match direction {
                Direction::Up => plan_graduate(ports, request, &self.plans, now).await,
                Direction::Down => plan_downgrade(ports, request, &self.plans, now).await,
            }
        })
    }

    fn apply(
        &self,
        direction: Direction,
        plan: &GraduatePlan,
    ) -> Result<Vec<String>, GraduateError> {
        let GraduatePlan::Planned { stored, .. } = plan else {
            panic!("nothing was planned: {plan:?}");
        };
        *self.direction.lock().expect("lock") = direction;
        let sim = Sim { world: self };
        let jobs = Jobs { world: self };
        let registry = Registry { world: self };
        let store = Store { world: self };
        let ports = self.ports(&sim, &jobs, &registry, &store);
        let now = self.clock.now();
        block_on(async {
            match direction {
                Direction::Up => apply_graduate(ports, &self.plans, &stored.id, None, now).await,
                Direction::Down => apply_downgrade(ports, &self.plans, &stored.id, None, now).await,
            }
        })
        .map(|applied| applied.lines)
    }

    /// The person commits and pushes the repository to `origin/main`.
    fn push(&self) {
        for path in self.repo.paths() {
            let bytes = self.repo.file(path.as_str()).expect("file");
            self.remote.push_file("main", path.as_str(), bytes);
        }
    }

    fn paid_number(&self) -> ProjectNumber {
        self.projects.project(&paid()).expect("paid").number
    }

    fn state(&self, id: &ProjectId) -> KsState {
        let number = self.projects.project(id).expect("project").number;
        let stored = self.objects.object(&state_object(number)).expect("state");
        KsState::parse(&stored.bytes).expect("state parses")
    }

    /// Plans and applies one stage to its end: the stage the next plan picks, applied (pushed
    /// when it waits for the push), planned again until a plan of that stage has nothing left.
    /// With `cut`, the first apply is cut at that write of the progress object and the stage
    /// goes on with `--resume`. Returns the stage.
    fn stage(
        &self,
        direction: Direction,
        flags: &dyn Fn(&mut GraduateRequest),
        cut: Option<usize>,
    ) -> Stage {
        let mut request = self.request(direction);
        flags(&mut request);
        let plan = match self.plan(direction, &request) {
            // A stage an earlier apply stopped in goes on with `--resume`, as the refusal says.
            Err(err) if err.to_string().contains("--resume") => {
                request.resume = true;
                self.plan(direction, &request)
            }
            other => other,
        }
        .unwrap_or_else(|err| panic!("{direction:?}: plan of the next stage: {err}"));
        let GraduatePlan::Planned { spec, .. } = &plan else {
            panic!("{direction:?}: nothing to do: {plan:?}");
        };
        let stage = spec.stage;
        *self.cut.lock().expect("lock") = cut;
        let applied = self.apply(direction, &plan);
        let cut_hit = self.cut.lock().expect("lock").take().is_none() && cut.is_some();
        let mut lines = match applied {
            Ok(lines) => {
                assert!(
                    !cut_hit,
                    "{direction:?} {stage:?}: the cut apply went through"
                );
                lines
            }
            Err(err) => {
                assert!(cut_hit, "{direction:?} {stage:?}: apply: {err}");
                vec![err.to_string()]
            }
        };
        let resume = cut_hit;
        for _ in 0..5 {
            let mut again = self.request(direction);
            flags(&mut again);
            again.stage = Some(stage);
            again.resume = resume;
            match self.plan(direction, &again) {
                Ok(GraduatePlan::Nothing { stage: done, .. }) => {
                    assert_eq!(done, stage);
                    return stage;
                }
                Ok(plan) => {
                    lines = self
                        .apply(direction, &plan)
                        .unwrap_or_else(|err| panic!("{direction:?} {stage:?}: apply: {err}"));
                }
                Err(err) if stage == Stage::Ci && err.to_string().contains("does not have") => {
                    self.push();
                }
                Err(err) => panic!("{direction:?} {stage:?}: plan again: {err}\n{lines:#?}"),
            }
        }
        panic!("{direction:?} {stage:?} did not finish: {lines:#?}");
    }

    /// All five stages of one direction; `cut` says where the first apply of a stage is cut.
    fn all_stages(
        &self,
        direction: Direction,
        flags: &Flags,
        cut: &dyn Fn(Stage) -> Option<usize>,
    ) {
        for expected in Stage::ALL {
            let for_stage = |request: &mut GraduateRequest| flags(expected, request);
            let stage = self.stage(direction, &for_stage, cut(expected));
            assert_eq!(stage, expected, "{direction:?}");
        }
    }
}

/// The flags of a stage's command line.
type Flags = dyn Fn(Stage, &mut GraduateRequest);

// ---------------------------------------------------------------------------------------------
// The round trips
// ---------------------------------------------------------------------------------------------

/// What is left once the app is back: the paid project is a zero-cost project again.
fn assert_zero_cost_again(world: &World) {
    // The budget of the paid project is the zero-cost amount, notifying its own topic.
    let budgets = block_on(
        world
            .budgets
            .list_budgets(&BillingAccountId(PAID_ACCOUNT.into())),
    )
    .expect("budgets");
    let paid_number = world.paid_number();
    let mine: Vec<_> = budgets
        .iter()
        .filter(|budget| budget.projects.contains(&paid_number))
        .collect();
    assert_eq!(mine.len(), 1, "one budget, no spend cap: {mine:#?}");
    assert_eq!(mine[0].display_name, budget_display_name(&paid()));
    assert_eq!(
        mine[0].amount.as_ref().map(|m| (m.units, m.nanos)),
        Some((1, 0)),
        "{mine:#?}"
    );
    // The kill-switch state has no ceiling.
    let state = world.state(&paid());
    assert!(state.graduate.is_none());
    assert_eq!(state.schema, KsState::schema_for(false));
    // Nothing paid: no Cloud SQL instance, no minimum instances, no paid service.
    assert!(
        world
            .cloudsql
            .instance(&zcd_core::ports::SqlInstanceName {
                project: paid(),
                instance: "zcd-shop".into(),
            })
            .is_none()
    );
    let services = [world.home.clone(), paid()]
        .iter()
        .flat_map(|id| block_on(world.run.list_services(id)).expect("services"))
        .collect::<Vec<_>>();
    for service in services {
        assert_eq!(
            service.scaling.min_instances, 0,
            "{}: no minimum instances",
            service.name.service
        );
        assert!(
            !(service.name.project == paid() && service.name.service == "shop"),
            "the paid service is gone"
        );
    }
    // The month's spend so far does not close the project at once.
    let spend: Amount = "3.2".parse().expect("amount");
    let interval = interval_start(world.clock.now());
    let threshold = trip_threshold(TripLevel::L50, Amount::ONE, state.ack.as_ref(), &interval)
        .expect("threshold");
    assert!(threshold > spend, "{threshold} <= {spend}");
    // The app serves from the zero-cost project again.
    let back = world
        .run
        .service(&ServiceName {
            project: world.home.clone(),
            region: world.case.region.into(),
            service: "shop".into(),
        })
        .expect("the app's service");
    assert!(!back.labels.contains_key("zcd-graduated-to"));
    // Its CI and scheduled rebuild are the zero-cost project's again, and zcd.toml says so.
    use zcd_core::reconcile::schedule::job_name;
    assert_eq!(
        world
            .scheduler
            .job(&job_name(&world.home, "shop", 1))
            .map(|job| job.state),
        Some(zcd_core::ports::JobState::Enabled)
    );
    assert!(world.scheduler.job(&job_name(&paid(), "shop", 1)).is_none());
    let provider = |id: &ProjectId| {
        world
            .wif
            .provider(&zcd_core::ports::WorkloadIdentityProviderName {
                pool: zcd_core::ports::WorkloadIdentityPoolName {
                    project: id.clone(),
                    pool_id: "zcd-github".into(),
                },
                provider_id: "gh-shop".into(),
            })
            .map(|found| found.state)
    };
    assert_eq!(
        provider(&world.home),
        Some(zcd_core::ports::WifState::Active)
    );
    assert_ne!(provider(&paid()), Some(zcd_core::ports::WifState::Active));
    let text = String::from_utf8(world.repo.file("zcd.toml").expect("zcd.toml")).expect("utf8");
    let manifest = Manifest::from_toml_str(&text).expect("manifest");
    assert_eq!(manifest.project.as_deref(), Some(world.home.as_str()));
    assert!(manifest.graduate.is_none(), "{text}");
    let workflow = String::from_utf8(
        world
            .repo
            .file(zcd_core::workflow::WORKFLOW_PATH)
            .expect("workflow"),
    )
    .expect("utf8");
    assert!(workflow.contains(world.home.as_str()) && !workflow.contains(PAID));
    // The account of the Cloud SQL jobs went with them.
    let job_account = zcd_core::reconcile::graduate::create::job_account(&paid(), "shop");
    assert!(
        block_on(zcd_core::ports::IamApi::get_service_account(
            &world.iam,
            &job_account
        ))
        .expect("read")
        .is_none()
    );
    // The pointer in the zero-cost project says the app is back: `zcd ls` lists no move.
    use zcd_core::reconcile::graduate::progress::{Pointer, PointerStage, pointer_location};
    let home_number = world.projects.project(&world.home).expect("home").number;
    let stored = world
        .objects
        .object(&pointer_location(home_number, "shop"))
        .expect("pointer");
    let pointer: Pointer = serde_json::from_slice(&stored.bytes).expect("pointer parses");
    assert_eq!(pointer.stage, PointerStage::Back);
}

/// The paid project's spend this month so far, as its kill switch recorded it.
fn spend(world: &World, cost: &str) {
    let interval = interval_start(world.clock.now());
    let line = format!(
        "{{\"key\":\"k1\",\"interval\":\"{}\",\"cost\":\"{cost}\",\"budget\":\"25\",\"level\":0}}\n",
        interval.as_str()
    );
    world.objects.put(
        &ObjectName {
            bucket: format!("zcd-state-{}", world.paid_number().0),
            object: history_object_name(&interval),
        },
        line.as_bytes(),
    );
}

/// `--confirm` (and `--delete-data`) on the cleanup stage, `--database` on every stage of a
/// downgrade.
fn flags(
    delete_data: bool,
    database: Option<DowngradeDatabase>,
) -> impl Fn(Stage, &mut GraduateRequest) {
    move |stage: Stage, request: &mut GraduateRequest| {
        request.database = database;
        if stage == Stage::Cleanup {
            request.confirm = Some("shop".into());
            if delete_data {
                request.delete_data = Some("shop".into());
            }
        }
    }
}

/// The round trip of `case`, each stage's first apply cut at `cut(direction, stage)`.
fn round_trip_cut(
    case: Case,
    prepare_down: impl Fn(&World),
    downgrade: Option<DowngradeDatabase>,
    cut: impl Fn(Direction, Stage) -> Option<usize>,
) -> World {
    let world = World::new(case.clone());
    // The old copy of a Firestore app (its groups must be empty for the way back) and the VM go.
    let delete_old = case.firestore() || case.recipe == "api-postgres-micro";
    world.all_stages(Direction::Up, &flags(delete_old, None), &|stage| {
        cut(Direction::Up, stage)
    });
    spend(&world, "3.2");
    prepare_down(&world);
    world.all_stages(
        Direction::Down,
        &flags(case.cloud_sql(), downgrade),
        &|stage| cut(Direction::Down, stage),
    );
    assert_zero_cost_again(&world);
    world
}

fn round_trip(
    case: Case,
    prepare_down: impl Fn(&World),
    downgrade: Option<DowngradeDatabase>,
) -> World {
    round_trip_cut(case, prepare_down, downgrade, |_, _| None)
}

#[test]
fn a_static_app_goes_to_its_paid_project_and_back() {
    round_trip(
        Case {
            recipe: "static",
            graduate: "[graduate]\nceiling = 25\n",
            isolated: false,
            region: "europe-west1",
        },
        |_| {},
        None,
    );
}

#[test]
fn an_api_neon_app_keeps_its_neon_database_both_ways() {
    round_trip(
        Case {
            recipe: "api-neon",
            graduate: "[graduate]\nceiling = 25\ndatabase = \"neon\"\n",
            isolated: false,
            region: "europe-west1",
        },
        |_| {},
        None,
    );
}

/// The person empties the Neon database after the graduate (zcd restores only into an empty one).
fn empty_neon(world: &World) {
    world.dbs.lock().expect("lock").external = Pg::empty();
    neon_link(world);
}

#[test]
fn an_api_neon_app_moves_into_cloud_sql_and_back_into_neon() {
    let world = round_trip(
        Case {
            recipe: "api-neon",
            graduate: "[graduate]\nceiling = 35\ndatabase = \"cloud-sql\"\n",
            isolated: false,
            region: "europe-west1",
        },
        empty_neon,
        None,
    );
    let dbs = world.dbs.lock().expect("lock").clone();
    assert_eq!(dbs.external.rows, 3, "the rows are back in Neon");
    assert_eq!(dbs.external.function, Function::Absent);
}

/// A Neon database on an older Postgres than the Cloud SQL instance: the create stage of the
/// downgrade refuses it, and one re-linked on an older Postgres after that stage stops the restore
/// before it runs (the messages name `zcd downgrade`). On the instance's version the downgrade
/// goes on.
#[test]
fn a_downgrade_restores_only_into_a_neon_postgres_not_older_than_cloud_sql() {
    let world = World::new(Case {
        recipe: "api-neon",
        graduate: "[graduate]\nceiling = 35\ndatabase = \"cloud-sql\"\n",
        isolated: false,
        region: "europe-west1",
    });
    world.all_stages(Direction::Up, &flags(false, None), &|_| None);
    spend(&world, "3.2");
    empty_neon(&world);
    let down = flags(true, None);
    world.dbs.lock().expect("lock").external.server = 160_004;
    let err = world
        .plan(Direction::Down, &world.request(Direction::Down))
        .expect_err("older Neon");
    assert!(
        err.to_string().contains("runs Postgres 16, older than"),
        "{err}"
    );

    world.dbs.lock().expect("lock").external.server = 170_002;
    for stage in [Stage::Create, Stage::Ci] {
        let for_stage = |request: &mut GraduateRequest| down(stage, request);
        assert_eq!(world.stage(Direction::Down, &for_stage, None), stage);
    }
    world.dbs.lock().expect("lock").external.server = 160_004;
    let mut request = world.request(Direction::Down);
    down(Stage::Data, &mut request);
    let plan = world.plan(Direction::Down, &request).expect("data plan");
    let GraduatePlan::Planned { spec, .. } = &plan else {
        panic!("planned");
    };
    // A downgrade names its own command and offers no abort once its data stage started.
    assert!(
        spec.warnings
            .iter()
            .any(|warning| warning.contains("`zcd downgrade --resume`")),
        "{:#?}",
        spec.warnings
    );
    assert!(
        spec.warnings
            .iter()
            .all(|warning| !warning.contains("zcd graduate")),
        "{:#?}",
        spec.warnings
    );
    let err = world
        .apply(Direction::Down, &plan)
        .expect_err("older Neon at the restore");
    let text = err.to_string();
    assert!(text.contains("older than"), "{text}");
    assert!(text.contains("`zcd downgrade --resume`"), "{text}");
    assert!(!text.contains("zcd graduate"), "{text}");
    assert_eq!(
        world.dbs.lock().expect("lock").external.rows,
        0,
        "nothing restored"
    );

    world.dbs.lock().expect("lock").external.server = 170_002;
    for stage in [Stage::Data, Stage::Switch, Stage::Cleanup] {
        let for_stage = |request: &mut GraduateRequest| down(stage, request);
        assert_eq!(world.stage(Direction::Down, &for_stage, None), stage);
    }
    assert_zero_cost_again(&world);
    assert_eq!(world.dbs.lock().expect("lock").external.rows, 3);
}

#[test]
fn a_firestore_app_of_the_shared_project_moves_and_comes_back() {
    let world = round_trip(
        Case {
            recipe: "api-firestore",
            graduate: "[graduate]\nceiling = 25\nfirestore_collections = [\"orders\"]\n",
            isolated: false,
            region: "europe-west1",
        },
        |_| {},
        None,
    );
    let mut home = world.firestore_data.documents(&world.home, "(default)");
    home.sort();
    assert_eq!(
        home,
        ["blog/b1", "orders/o1", "orders/o1/lines/l1", "orders/o2"]
    );
}

#[test]
fn a_firestore_app_of_its_own_project_moves_and_comes_back() {
    let world = round_trip(
        Case {
            recipe: "api-firestore",
            graduate: "[graduate]\nceiling = 25\nfirestore_collections = [\"orders\"]\n",
            isolated: true,
            region: "europe-west1",
        },
        |_| {},
        None,
    );
    let mut home = world.firestore_data.documents(&world.home, "(default)");
    home.sort();
    assert_eq!(home, ["orders/o1", "orders/o1/lines/l1", "orders/o2"]);
}

#[test]
fn a_postgres_vm_app_moves_into_cloud_sql_and_back_into_neon() {
    let world = round_trip(
        Case {
            recipe: "api-postgres-micro",
            graduate: "[graduate]\nceiling = 35\ndatabase = \"cloud-sql\"\n",
            isolated: false,
            region: "us-central1",
        },
        |world| {
            // The VM does not come back: the person links an empty Neon database and turns the
            // recipe to api-neon.
            empty_neon(world);
            let text = String::from_utf8(world.repo.file("zcd.toml").expect("zcd.toml"))
                .expect("utf8")
                .replace("api-postgres-micro", "api-neon");
            RepoFiles::write(
                &world.repo,
                &zcd_core::changes::RepoPath::parse("zcd.toml").expect("path"),
                text.as_bytes(),
            )
            .expect("write");
            world.push();
        },
        None,
    );
    let dbs = world.dbs.lock().expect("lock").clone();
    assert_eq!(dbs.external.rows, 3, "the rows are in Neon");
}

/// `zcd neon link` in the zero-cost project: the app's runtime account and its connection
/// string to an empty Neon database.
fn neon_link(world: &World) {
    use zcd_core::reconcile::neon::{
        ANNOTATION_NEON_PROJECT, app_runtime_account, database_secret,
    };
    let runtime = app_runtime_account(&world.home, "shop");
    if block_on(zcd_core::ports::IamApi::get_service_account(
        &world.iam, &runtime,
    ))
    .expect("read")
    .is_none()
    {
        world
            .iam
            .insert_service_account(zcd_core::ports::ServiceAccount {
                email: runtime.email(),
                name: runtime,
                unique_id: "77".into(),
                display_name: "shop".into(),
                disabled: false,
            });
    }
    world.secrets.insert_secret(
        &database_secret(&world.home, "shop"),
        zcd_core::reconcile::neon::database_labels("shop"),
        [(ANNOTATION_NEON_PROJECT.to_owned(), "neon-2".to_owned())].into(),
        Some(SecretValue::new(
            b"postgresql://u:p@ep-2-pooler.neon.tech/db".to_vec(),
        )),
    );
}

fn cloud_sql_case() -> Case {
    Case {
        recipe: "api-neon",
        graduate: "[graduate]\nceiling = 35\ndatabase = \"cloud-sql\"\n",
        isolated: false,
        region: "europe-west1",
    }
}

/// Every stage of both directions is killed once in the middle of its first apply (right after
/// a step took effect, before its record): `--resume` plans only what is left, and the round trip
/// ends as without the interruptions.
#[test]
fn an_apply_killed_in_every_stage_goes_on_with_resume() {
    for at in 0..4 {
        let world = round_trip_cut(cloud_sql_case(), empty_neon, None, |_, _| Some(at));
        let cuts = *world.cuts_hit.lock().expect("lock");
        // Every first apply writes the progress object at least twice; a shorter one is not cut
        // at a later write.
        assert!(cuts == 10 || at >= 2, "cut at write {at}: {cuts} cuts");
        let dbs = world.dbs.lock().expect("lock").clone();
        assert_eq!(dbs.external.rows, 3, "cut at write {at}");
    }
    // A Firestore app's stages too.
    for at in 0..2 {
        let world = round_trip_cut(firestore_case(false), |_| {}, None, |_, _| Some(at));
        assert_eq!(
            *world.cuts_hit.lock().expect("lock"),
            10,
            "cut at write {at}"
        );
    }
}

fn firestore_case(isolated: bool) -> Case {
    Case {
        recipe: "api-firestore",
        graduate: "[graduate]\nceiling = 25\nfirestore_collections = [\"orders\"]\n",
        isolated,
        region: "europe-west1",
    }
}

// ---------------------------------------------------------------------------------------------
// --abort from every point
// ---------------------------------------------------------------------------------------------

impl World {
    /// Runs the stages of `direction` with the progress write number `n` (counted over the whole
    /// direction) cut; returns the stage the cut stopped, `None` when the direction finished
    /// first.
    fn run_to_cut(&self, direction: Direction, flags: &Flags, n: usize) -> Option<Stage> {
        *self.cut.lock().expect("lock") = Some(n);
        for expected in Stage::ALL {
            for _ in 0..6 {
                let mut request = self.request(direction);
                flags(expected, &mut request);
                request.stage = Some(expected);
                let plan = match self.plan(direction, &request) {
                    Ok(GraduatePlan::Nothing { .. }) => break,
                    Ok(plan) => plan,
                    Err(err)
                        if expected == Stage::Ci && err.to_string().contains("does not have") =>
                    {
                        self.push();
                        continue;
                    }
                    Err(err) => panic!("{direction:?} {expected:?}: plan: {err}"),
                };
                if let Err(err) = self.apply(direction, &plan) {
                    assert!(
                        self.cut.lock().expect("lock").is_none(),
                        "{direction:?} {expected:?}: apply: {err}"
                    );
                    return Some(expected);
                }
            }
        }
        *self.cut.lock().expect("lock") = None;
        None
    }

    fn abort(&self, direction: Direction) -> Result<Vec<String>, GraduateError> {
        let mut request = self.request(direction);
        request.abort = true;
        let plan = self.plan(direction, &request)?;
        let lines = self.apply(direction, &plan)?;
        // A repeated abort has nothing left.
        let again = self.plan(direction, &request);
        assert!(
            matches!(again, Ok(GraduatePlan::Nothing { .. }) | Err(_)),
            "{again:?}"
        );
        Ok(lines)
    }

    fn repo_files(&self) -> Vec<(zcd_core::changes::RepoPath, Vec<u8>)> {
        self.repo
            .paths()
            .into_iter()
            .map(|path| {
                let bytes = self.repo.file(path.as_str()).expect("file");
                (path, bytes)
            })
            .collect()
    }

    /// The repository as it was (a revert of later commits), pushed.
    fn restore_repo(&self, files: &[(zcd_core::changes::RepoPath, Vec<u8>)]) {
        for path in self.repo.paths() {
            if !files.iter().any(|(kept, _)| *kept == path) {
                RepoFiles::remove(&self.repo, &path).expect("remove");
            }
        }
        for (path, bytes) in files {
            RepoFiles::write(&self.repo, path, bytes).expect("write");
        }
        self.push();
    }

    /// The progress object, if one is stored.
    fn recorded(&self) -> Option<Progress> {
        let number = self.projects.project(&paid())?.number;
        let stored = self.objects.object(&progress_location(number))?;
        Some(serde_json::from_slice(&stored.bytes).expect("progress"))
    }

    fn service_of(&self, id: &ProjectId) -> Option<zcd_core::ports::Service> {
        self.run.service(&ServiceName {
            project: id.clone(),
            region: self.case.region.into(),
            service: "shop".into(),
        })
    }
}

/// The abort's answer when the first record of the move failed: nothing to take back.
fn nothing_recorded(err: &GraduateError) -> bool {
    let text = err.to_string();
    text.contains("nothing to take back")
        || (text.contains("is recorded") && text.starts_with("no "))
}

/// The side an abort keeps serves as before the move: no move labels, no filter, writable.
fn assert_serves_as_before(world: &World, id: &ProjectId, label: &str) {
    let service = world.service_of(id).expect("the serving service");
    for key in [
        "zcd-graduated-to",
        "zcd-maintenance",
        "zcd-graduate-private",
    ] {
        assert!(!service.labels.contains_key(key), "{label}: {key}");
    }
    let template = world
        .run
        .template(&service.name)
        .expect("template of the serving service");
    assert!(template.sidecars.is_empty(), "{label}: the filter is gone");
    assert!(
        !template.env.iter().any(|var| var.name == "ZCD_MAINTENANCE"),
        "{label}"
    );
    let dbs = world.dbs.lock().expect("lock").clone();
    assert_ne!(
        dbs.external.function,
        Function::On,
        "{label}: Neon writable"
    );
}

/// `--abort` at every point of a graduate of a Cloud SQL app: each apply cut after each of its
/// steps, then the abort. Until the new database was made writable it takes the move back, and
/// a new graduate and downgrade afterwards go through to a zero-cost project; after that point it
/// is refused with `--resume`.
#[test]
fn an_abort_from_every_point_of_a_graduate_takes_it_back_until_the_new_database_is_writable() {
    let mut taken_back = 0;
    let mut refused = 0;
    let mut retired = 0;
    for n in 0.. {
        let world = World::new(cloud_sql_case());
        let Some(stage) = world.run_to_cut(Direction::Up, &flags(false, None), n) else {
            break;
        };
        let label = format!("cut at write {n} in {stage:?}");
        let instance = zcd_core::reconcile::graduate::create::sql_instance_name(&paid(), "shop");
        let had_instance = world.cloudsql.instance(&instance).is_some();
        let lifted = world.recorded().is_some_and(|progress| {
            progress.done_or_started(
                zcd_core::reconcile::graduate::progress::STEP_NEW_DB_READ_ONLY_LIFTED,
            )
        });
        match world.abort(Direction::Up) {
            // The first record failed: there is nothing to take back, the move starts again.
            Err(err) if nothing_recorded(&err) => {
                world.all_stages(Direction::Up, &flags(false, None), &|_| None);
            }
            Ok(_) => {
                assert!(!lifted, "{label}: an abort after the lift");
                taken_back += 1;
                world.push();
                assert_serves_as_before(&world, &world.home, &label);
                let text =
                    String::from_utf8(world.repo.file("zcd.toml").expect("file")).expect("utf8");
                assert!(text.contains(world.home.as_str()), "{label}: {text}");
                // A new move from here goes through, and back; after an abort that deleted the
                // Cloud SQL instance its name stays taken for a week, and the create stage says
                // so.
                if had_instance && world.cloudsql.instance(&instance).is_none() {
                    let mut request = world.request(Direction::Up);
                    request.resume = false;
                    let plan = world.plan(Direction::Up, &request).expect("plan");
                    let err = world.apply(Direction::Up, &plan).expect_err("name taken");
                    assert!(
                        err.to_string().contains("for up to a week"),
                        "{label}: {err}"
                    );
                    retired += 1;
                    continue;
                }
                world.all_stages(Direction::Up, &flags(false, None), &|_| None);
                spend(&world, "3.2");
                empty_neon(&world);
                world.all_stages(Direction::Down, &flags(true, None), &|_| None);
                assert_zero_cost_again(&world);
            }
            Err(err) => {
                assert!(lifted || stage == Stage::Cleanup, "{label}: {err}");
                assert!(err.to_string().contains("--resume"), "{label}: {err}");
                refused += 1;
            }
        }
    }
    assert!(
        taken_back >= 20 && refused >= 2 && retired >= 1,
        "{taken_back} {refused} {retired}"
    );
}

/// `--abort` of a downgrade of a Cloud SQL app at every point before its data stage: the app
/// serves on from the paid project, and the downgrade can start again and finish.
#[test]
fn an_abort_from_every_point_of_a_downgrade_before_its_data_stage_takes_it_back() {
    let mut taken_back = 0;
    for n in 0.. {
        let world = World::new(cloud_sql_case());
        world.all_stages(Direction::Up, &flags(false, None), &|_| None);
        spend(&world, "3.2");
        empty_neon(&world);
        let before = world.repo_files();
        let stage = world.run_to_cut(Direction::Down, &flags(true, None), n);
        let Some(stage) = stage.filter(|stage| *stage < Stage::Data) else {
            break;
        };
        let label = format!("cut at write {n} in {stage:?}");
        let mut aborted = world.abort(Direction::Down);
        if let Err(err) = &aborted
            && err.to_string().contains("revert the commit")
        {
            // The person reverts the ci stage's repository changes and pushes, as asked.
            world.restore_repo(&before);
            aborted = world.abort(Direction::Down);
        }
        match aborted {
            Ok(_) => taken_back += 1,
            Err(err) if nothing_recorded(&err) => {}
            Err(err) => panic!("{label}: {err}"),
        }
        world.push();
        let paid_service = world.service_of(&paid()).expect("the paid service");
        assert!(
            !paid_service.labels.contains_key("zcd-graduated-to"),
            "{label}"
        );
        assert!(world.service_of(&world.home).is_none(), "{label}");
        let text = String::from_utf8(world.repo.file("zcd.toml").expect("file")).expect("utf8");
        assert!(text.contains(PAID), "{label}: {text}");
        world.all_stages(Direction::Down, &flags(true, None), &|_| None);
        assert_zero_cost_again(&world);
    }
    assert!(taken_back >= 5, "{taken_back}");
}

// ---------------------------------------------------------------------------------------------
// A paid project closed at its ceiling
// ---------------------------------------------------------------------------------------------

/// The kill switch of the paid project closes the app's service at 50 with `cost` spent this
/// month: the state records the trip and the service's prior ingress, the level is mirrored on
/// the project, the service is internal.
fn trip_paid(world: &World, cost: &str) {
    // Later than the trip of the create stage's kill-switch test, archived by its revive.
    world.clock.advance(Duration::from_secs(60));
    let now = world.clock.now();
    let interval = interval_start(now);
    let at = state_object(world.paid_number());
    let stored = world.objects.object(&at).expect("paid state");
    let mut state: serde_json::Value = serde_json::from_slice(&stored.bytes).expect("json");
    let tripped_at = Timestamp::from_system_time(now);
    let service = ServiceName {
        project: paid(),
        region: world.case.region.into(),
        service: "shop".into(),
    };
    let key = format!(
        "projects/{PAID}/locations/{}/services/shop",
        world.case.region
    );
    state["trip_level"] = 50.into();
    state["tripped_at"] = tripped_at.as_str().into();
    state["trip_interval"] = interval.as_str().into();
    state["last_interval_seen"] = interval.as_str().into();
    state["trip_key"] = format!("{}/50", interval.as_str()).into();
    state["intent"] = serde_json::json!({
        "billing_account": null,
        "services": {key: "INGRESS_TRAFFIC_ALL"},
        "sites": {},
        "vms": [],
        "status": "done",
        "unlink_requested_at": null,
    });
    let state = KsState::parse(state.to_string().as_bytes()).expect("tripped state");
    world
        .objects
        .put(&at, &state.to_canonical_bytes().expect("encode"));
    let line = format!(
        "{{\"key\":\"k2\",\"interval\":\"{i}\",\"cost\":\"{cost}\",\"budget\":\"25\",\"level\":50,\
         \"recorded_at\":\"{t}\"}}\n",
        i = interval.as_str(),
        t = tripped_at.as_str()
    );
    world.objects.put(
        &ObjectName {
            bucket: at.bucket.clone(),
            object: history_object_name(&interval),
        },
        line.as_bytes(),
    );
    world
        .run
        .simulate_ingress_change(&service, Ingress::Internal);
    let mut labels = world.projects.project(&paid()).expect("paid").labels;
    labels.insert(LABEL_KS_LEVEL.into(), "50".into());
    block_on(ProjectsApi::set_labels(
        &world.projects,
        &paid(),
        &labels,
        None,
    ))
    .expect("mirror");
}

fn revive_ports(world: &World) -> zcd_core::reconcile::revive::RevivePorts<'_> {
    zcd_core::reconcile::revive::RevivePorts {
        projects: &world.projects,
        billing: &world.billing,
        budgets: &world.budgets,
        objects: &world.objects,
        run: &world.run,
        hosting: &world.hosting,
        compute: &world.compute,
        quota: &FixedQuota,
        pause: &NoPause,
    }
}

fn plan_revive(
    world: &World,
) -> Result<zcd_core::reconcile::revive::RevivePlan, zcd_core::reconcile::revive::ReviveError> {
    let request = zcd_core::reconcile::revive::ReviveRequest {
        project: paid(),
        billing_account: None,
        raise_budget: None,
        resume: false,
        restore_earlier: false,
        lift_spend_cap: false,
    };
    block_on(zcd_core::reconcile::revive::plan_revive(
        revive_ports(world),
        &request,
        &world.plans,
        world.clock.now(),
    ))
}

/// A paid project the kill switch closed at its ceiling comes back the way the refusals say:
/// raise `ceiling` in zcd.toml, `zcd graduate --stage create` (it only writes the new ceiling,
/// the budget and the state's settings: nothing opens), then `zcd revive` opens the app again.
/// The create stage needs no billing flag once the paid project exists.
#[test]
fn a_tripped_paid_project_comes_back_after_its_ceiling_is_raised() {
    let world = World::new(Case {
        recipe: "static",
        graduate: "[graduate]\nceiling = 25\n",
        isolated: false,
        region: "europe-west1",
    });
    world.all_stages(Direction::Up, &flags(false, None), &|_| None);
    trip_paid(&world, "26");
    let service = ServiceName {
        project: paid(),
        region: world.case.region.into(),
        service: "shop".into(),
    };
    let ingress = |world: &World| world.run.service(&service).expect("paid service").ingress;

    // The month's spend reaches the ceiling: revive refuses and names the create stage.
    let err = plan_revive(&world).expect_err("ceiling reached");
    assert!(
        err.to_string().contains("zcd graduate --stage create"),
        "{err}"
    );

    // The person raises the ceiling and runs the create stage, without a billing flag.
    let text = String::from_utf8(world.repo.file("zcd.toml").expect("zcd.toml")).expect("utf8");
    assert!(text.contains("ceiling = 25"), "{text}");
    let raised = text.replace("ceiling = 25", "ceiling = 100");
    RepoFiles::write(
        &world.repo,
        &zcd_core::changes::RepoPath::parse("zcd.toml").expect("path"),
        raised.as_bytes(),
    )
    .expect("write zcd.toml");
    world.push();
    let mut request = world.request(Direction::Up);
    request.billing = None;
    request.stage = Some(Stage::Create);
    let plan = world
        .plan(Direction::Up, &request)
        .unwrap_or_else(|err| panic!("create plan of a tripped paid project: {err}"));
    let GraduatePlan::Planned { spec, .. } = &plan else {
        panic!("the raised ceiling is planned: {plan:?}");
    };
    let zcd_core::reconcile::graduate::StageSteps::Create(steps) = &spec.steps else {
        panic!("create steps: {spec:?}");
    };
    use zcd_core::reconcile::graduate::create::Step;
    for step in steps {
        assert!(
            matches!(
                step,
                Step::Prices { .. }
                    | Step::Budget { .. }
                    | Step::State { .. }
                    | Step::Mirrors
                    | Step::SpendCap { .. }
                    | Step::RemoveSpendCap { .. }
            ),
            "only the ceiling changes while the project is closed: {}",
            step.describe()
        );
    }
    assert!(steps.iter().any(|step| matches!(step, Step::State { .. })));
    world.apply(Direction::Up, &plan).expect("create apply");
    assert_eq!(ingress(&world), Ingress::Internal, "create opens nothing");
    let state = world.state(&paid());
    assert_eq!(state.trip_level, TripLevel::L50, "still tripped");
    assert_eq!(
        state.graduate.as_ref().map(|g| g.ceiling),
        Some("100".parse().expect("amount"))
    );

    // Now revive opens the app again.
    let plan = plan_revive(&world).expect("revive below the raised ceiling");
    let zcd_core::reconcile::revive::RevivePlan::Planned { stored, .. } = &plan else {
        panic!("revive planned: {plan:?}");
    };
    block_on(zcd_core::reconcile::revive::apply_revive(
        revive_ports(&world),
        &world.plans,
        &stored.id,
        None,
        world.clock.now(),
    ))
    .expect("revive apply");
    assert_eq!(ingress(&world), Ingress::All);
    assert_eq!(world.state(&paid()).trip_level, TripLevel::L0);
}

/// The create plan of a closed paid project still refuses a kill-switch state it cannot read.
#[test]
fn a_closed_paid_project_with_an_unreadable_state_refuses_the_create_plan() {
    let world = World::new(Case {
        recipe: "static",
        graduate: "[graduate]\nceiling = 25\n",
        isolated: false,
        region: "europe-west1",
    });
    world.all_stages(Direction::Up, &flags(false, None), &|_| None);
    trip_paid(&world, "26");
    world
        .objects
        .put(&state_object(world.paid_number()), b"{\"schema\": 1");
    let mut request = world.request(Direction::Up);
    request.billing = None;
    request.stage = Some(Stage::Create);
    let err = world
        .plan(Direction::Up, &request)
        .expect_err("an unreadable state refuses");
    assert!(
        matches!(err, GraduateError::Guard(ref verdict) if verdict.exit_code() == Some(21)),
        "{err:?}"
    );
}

/// The cleanup of a Firestore app's downgrade refuses while a Cloud SQL instance of the app lives
/// in the paid project, and says where the data went: Firestore, not Neon.
#[test]
fn a_firestore_downgrade_refuses_a_live_cloud_sql_instance_naming_firestore() {
    let world = World::new(firestore_case(false));
    world.all_stages(Direction::Up, &flags(true, None), &|_| None);
    spend(&world, "3.2");
    for expected in [Stage::Create, Stage::Ci, Stage::Data, Stage::Switch] {
        let for_stage = |request: &mut GraduateRequest| flags(false, None)(expected, request);
        assert_eq!(world.stage(Direction::Down, &for_stage, None), expected);
    }
    let name = zcd_core::reconcile::graduate::create::sql_instance_name(&paid(), "shop");
    block_on(zcd_core::ports::CloudSqlApi::create_instance(
        &world.cloudsql,
        &zcd_core::ports::NewSqlInstance {
            name,
            region: "europe-west1".into(),
            tier: "db-f1-micro".into(),
            edition: zcd_core::ports::SqlEdition::Enterprise,
            zonal: true,
            disk_kind: zcd_core::ports::SqlDiskKind::Hdd,
            disk_gb: 10,
            backups: false,
            deletion_protection: true,
            storage_auto_resize: false,
            pitr: false,
            version: "POSTGRES_17".into(),
            labels: Labels::new(),
        },
    ))
    .expect("an instance left in the paid project");
    let mut request = world.request(Direction::Down);
    request.stage = Some(Stage::Cleanup);
    request.confirm = Some("shop".into());
    let err = world
        .plan(Direction::Down, &request)
        .expect_err("refused while the instance lives");
    let text = err.to_string();
    assert!(text.contains("went back to Firestore"), "{text}");
    assert!(!text.contains("Neon"), "{text}");
}
