//! The app's resources in its paid project, the last part of the create stage: its own runtime
//! account, the database, copies of its images and secrets, its service (closed until the
//! switch stage), its preview, the routes on the paid project's sites, the new custom domain,
//! the pointer in the old project, and a request to the closed service with an ID token.
//!
//! **Images** are copied byte for byte ([`super::super::image_copy`]) and the service runs the
//! **source digest**: the app image the old service runs (`zcd-apps`), the preview's overlay
//! (`zcd-apps-preview`), and the maintenance filter, which zcd builds into the paid project's
//! `zcd-system` and copies to the old project's (both services get it in the data stage). The
//! Firestore probe runs the kill-switch image, which the paid project's `zcd init` steps build
//! already.
//!
//! **Secrets**: every secret of the app in the old project (label `zcd-project=<app>`) with an
//! enabled version gets its newest enabled version copied under the same ID, never printed; a
//! secret without one is not copied and the plan says so. Not copied: the schedule's GitHub
//! token (the ci stage copies it), the VM password of `api-postgres-micro`, and the old
//! database secret when the app moves to Cloud SQL (zcd writes the new one). The copy is marked
//! with the version it came from, so a repeated plan copies nothing.
//!
//! **The service** gets no `allUsers` and carries `zcd-graduate-private` until the switch
//! stage; its minimum instances are set at the service level. With Cloud SQL it is created in
//! the data stage (after the restore), and so is its route. The stage ends with a GET of the
//! recipe's path (`/` or the route prefix for `static`, `/health` for the API recipes) on the
//! service's run.app URL with the person's ID token: anything but 200 stops the stage.

use std::collections::BTreeMap;
use std::io;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::database::{self, SqlPlan};
use super::guard::{PolicyOf, grant, guard_account};
use super::{Database, GuardPlacement, Step, refused};
use crate::killswitch_image::{KILLSWITCH_REGION, SYSTEM_REPOSITORY};
use crate::ks_state::Amount;
use crate::manifest::{Graduate, LABEL_PROJECT, Manifest, Recipe};
use crate::plan::{PlanId, PlanStore};
use crate::ports::{
    EnvVar, Ingress, Labels, NewService, NewServiceAccount, OciRepo, PortError, Principal, Project,
    ProjectId, PublicImage, RepositoryName, RevisionTemplate, RunJobName, Secret, SecretName,
    SecretValue, SecretVersionState, ServiceAccountName, ServiceName, ServiceScaling, SiteId,
};
use crate::preview::{PreviewSpec, preview_secret_id, preview_service_name};
use crate::reconcile::app_account::{
    app_runtime_account, app_runtime_spec, needs_own_account, production_account_id,
};
use crate::reconcile::app_secrets::{ANNOTATION_KEYS_VERSION, check_app_secrets};
use crate::reconcile::domain::{
    DomainAction, DomainPlan, DomainPorts, DomainRequest, apply_domain, plan_domain,
};
use crate::reconcile::firestore::firestore_env;
use crate::reconcile::graduate::GraduateError;
use crate::reconcile::graduate::GraduatePorts;
use crate::reconcile::graduate::filter::{FilterSources, ensure_filter_image, filter_image};
use crate::reconcile::graduate::image_copy::{copy_image, copy_needed, oci_repo, pinned};
use crate::reconcile::graduate::labels::LABEL_GRADUATE_PRIVATE;
use crate::reconcile::graduate::progress::{
    Pointer, PointerStage, StepId, pointer_location, progress_location, write_pointer,
};
use crate::reconcile::init::{
    APP_REPOSITORY, LABEL_PURPOSE, PREVIEW_REPOSITORY, ROLE_SA_USER, SA_KILLSWITCH, SA_RUN_PREVIEW,
    names_new_account,
};
use crate::reconcile::neon::{PURPOSE_DATABASE, database_env, database_labels, database_secret};
use crate::reconcile::postgres::{
    POSTGRES_REGISTRY, POSTGRES_REPOSITORY, PURPOSE_DATA, PURPOSE_PASSWORD, PURPOSE_VM,
};
use crate::reconcile::route::{
    RouteAction, RoutePlan, RoutePorts, RouteRequest, apply_route, plan_route,
};
use crate::reconcile::schedule::{PURPOSE_DISPATCH, PURPOSE_TOKEN};

/// Tag of the image copies in the paid project.
pub const COPY_TAG: &str = "zcd-graduate";
/// Value of the `zcd-graduate-private` label.
pub const PRIVATE_VALUE: &str = "true";
/// Annotation of a copied secret: the version it was copied from.
pub const ANNOTATION_COPIED_FROM: &str = "zcd-copied-from";
/// ID of the end check in `done_steps`.
pub const STEP_CHECK: &str = "create-check";

/// Tries and pause of the end check (a new service and its IAM take a few seconds).
const CHECK_ATTEMPTS: u32 = 6;
const CHECK_PAUSE: Duration = Duration::from_secs(10);
/// Tries and pause while a new service account becomes visible.
const ACCOUNT_ATTEMPTS: u32 = 17;
const ACCOUNT_PAUSE: Duration = Duration::from_secs(10);

/// Which image a copy step copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CopiedImage {
    /// The app image the old production service runs.
    App,
    /// The overlay image the old preview service runs.
    Preview,
}

/// One secret copy: the old project's version to copy, and who reads the copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretCopy {
    /// Secret ID, the same in both projects.
    pub secret: String,
    /// The version of the old project's secret.
    pub version: String,
    /// The runtime account ID that reads it in the paid project.
    pub reader: String,
}

impl SecretCopy {
    pub(crate) fn source(&self, from: &ProjectId) -> String {
        format!(
            "projects/{from}/secrets/{}/versions/{}",
            self.secret, self.version
        )
    }
}

/// What the create stage needs to plan the app's part.
pub(super) struct AppContext<'c> {
    pub from: &'c ProjectId,
    pub to: &'c ProjectId,
    pub paid: Option<&'c Project>,
    pub manifest: &'c Manifest,
    pub graduate: &'c Graduate,
    pub region: &'c str,
    pub placement: GuardPlacement,
    pub database: &'c Database,
    /// M, F of the database, and the currency, for the steps' monthly prices.
    pub idle_monthly: Amount,
    pub database_monthly: Amount,
    pub currency: &'c str,
}

/// The app's steps, with the lines the plan adds.
pub(super) struct AppPlan {
    pub steps: Vec<Step>,
    pub warnings: Vec<String>,
}

/// A plan store that keeps plans in memory: the create stage plans route and domain changes to
/// see whether there is anything to do, and keeps no such plan.
#[derive(Default)]
pub(super) struct Scratch(Mutex<BTreeMap<String, Vec<u8>>>);

impl PlanStore for Scratch {
    fn save(&self, id: &PlanId, canonical_json: &[u8]) -> io::Result<()> {
        self.lock().insert(id.to_string(), canonical_json.to_vec());
        Ok(())
    }

    fn load(&self, id: &PlanId) -> io::Result<Option<Vec<u8>>> {
        Ok(self.lock().get(&id.to_string()).cloned())
    }

    fn remove(&self, id: &PlanId) -> io::Result<()> {
        self.lock().remove(&id.to_string());
        Ok(())
    }
}

impl Scratch {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<u8>>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// `host/path@sha256:…` as the registry repository and the digest.
pub fn parse_pinned(image: &str) -> Option<(OciRepo, String)> {
    let (name, digest) = image.split_once('@')?;
    let (host, path) = name.split_once('/')?;
    super::super::image_copy::is_digest(digest).then(|| {
        (
            OciRepo {
                host: host.to_owned(),
                path: path.to_owned(),
            },
            digest.to_owned(),
        )
    })
}

/// The paid project's repository `repository` in `region`.
pub(crate) fn repository(project: &ProjectId, region: &str, repository: &str) -> RepositoryName {
    RepositoryName {
        project: project.clone(),
        location: region.to_owned(),
        repository: repository.to_owned(),
    }
}

/// The app's service (or its preview) in `project`, wherever it runs.
async fn find_service(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    service: &str,
) -> Result<Option<crate::ports::Service>, PortError> {
    Ok(ports
        .run
        .list_services(project)
        .await?
        .into_iter()
        .find(|found| found.name.service == service))
}

/// The service's name in the paid project.
pub fn paid_service(to: &ProjectId, region: &str, service: &str) -> ServiceName {
    ServiceName {
        project: to.clone(),
        region: region.to_owned(),
        service: service.to_owned(),
    }
}

/// The account ID the production service runs as, and its e-mail in `project`.
fn production_account(project: &ProjectId, manifest: &Manifest) -> ServiceAccountName {
    ServiceAccountName {
        project: project.clone(),
        account_id: production_account_id(manifest),
    }
}

/// Who may act as the app's own account: the guard (it closes the service) and the paid
/// project's kill-switch account (the deploy check asks for it).
fn actors(ctx: &AppContext<'_>) -> Vec<String> {
    let killswitch = ServiceAccountName {
        project: ctx.to.clone(),
        account_id: SA_KILLSWITCH.to_owned(),
    }
    .member()
    .0;
    match ctx.placement {
        GuardPlacement::OldProject => {
            vec![
                guard_account(ctx.from, &ctx.manifest.name).member().0,
                killswitch,
            ]
        }
        GuardPlacement::PaidProject => vec![killswitch],
    }
}

/// The path the end check requests.
pub fn check_path(manifest: &Manifest) -> String {
    match manifest.recipe {
        Recipe::Static => match &manifest.route {
            Some(route) if route.path != "/" => format!("{}/", route.path),
            _ => "/".to_owned(),
        },
        _ => "/health".to_owned(),
    }
}

fn free() -> String {
    "no monthly cost".to_owned()
}

/// A secret the copy leaves out: the ci stage copies the GitHub token, a VM's password stays
/// with the VM, and a Cloud SQL move writes its own database secret.
pub(crate) fn left_out(secret: &Secret, cloud_sql: bool) -> bool {
    let purpose = secret.labels.get(LABEL_PURPOSE).map(String::as_str);
    matches!(
        purpose,
        Some(p) if [PURPOSE_TOKEN, PURPOSE_DISPATCH, PURPOSE_PASSWORD, PURPOSE_VM, PURPOSE_DATA]
            .contains(&p)
    ) || (cloud_sql && purpose == Some(PURPOSE_DATABASE))
}

/// The newest enabled version of `secret`, by number.
pub(crate) async fn newest_enabled(
    ports: GraduatePorts<'_>,
    secret: &SecretName,
) -> Result<Option<String>, PortError> {
    Ok(ports
        .secrets
        .list_versions(secret)
        .await?
        .into_iter()
        .filter(|version| version.state == SecretVersionState::Enabled)
        .filter_map(|version| {
            let number: u64 = version.name.version.parse().ok()?;
            Some((number, version.name.version))
        })
        .max()
        .map(|(_, version)| version))
}

/// Plans the app's part of the create stage from the live resources.
pub(super) async fn plan_app(
    ports: GraduatePorts<'_>,
    ctx: &AppContext<'_>,
) -> Result<AppPlan, GraduateError> {
    let manifest = ctx.manifest;
    let app = manifest.name.as_str();
    let to = ctx.to;
    let exists = ctx.paid.is_some();
    let mut steps = Vec::new();
    let mut warnings = Vec::new();
    let cloud_sql = matches!(ctx.database, Database::CloudSql(_));
    let money = |amount: Amount| super::super::ceiling::format_money(amount, ctx.currency);

    // The old service and its image: what moves.
    let Some(old) = find_service(ports, ctx.from, app).await? else {
        return Err(refused(format!(
            "{app} has no Cloud Run service in {}: deploy it there first (`zcd deploy`), then \
             graduate it",
            ctx.from
        )));
    };
    let Some((source, digest)) = old.image.as_deref().and_then(parse_pinned) else {
        return Err(refused(format!(
            "service {app} in {} does not run an image by digest: deploy it with zcd first",
            ctx.from
        )));
    };

    // The app's own account.
    let own = needs_own_account(manifest);
    if own {
        let account = app_runtime_account(to, app);
        let (create, policy) = if exists {
            match ports.iam.get_service_account(&account).await? {
                Some(_) => (false, ports.iam.get_service_account_policy(&account).await?),
                None => (true, Default::default()),
            }
        } else {
            (true, Default::default())
        };
        let missing: Vec<String> = actors(ctx)
            .into_iter()
            .filter(|actor| !policy.has_member(ROLE_SA_USER, &Principal(actor.clone())))
            .collect();
        if create || !missing.is_empty() {
            steps.push(Step::RuntimeAccount {
                app: app.to_owned(),
                create,
                actors: missing,
                price: free(),
            });
        }
    }
    let runtime = production_account(to, manifest);

    // The database.
    match ctx.database {
        Database::None => {}
        Database::CloudSql(sql) => {
            let name = super::sql_instance_name(to, app);
            let found = if exists {
                ports.cloudsql.get_instance(&name).await?
            } else {
                None
            };
            let version = match &found {
                Some(found) => found.database_version.clone(),
                None => database::newest_version(ports, ctx.from).await?,
            };
            let plan = SqlPlan {
                region: ctx.region.to_owned(),
                tier: sql.tier.as_str().to_owned(),
                disk: sql.disk,
                disk_gb: sql.disk_gb,
                backups: sql.backups,
                deletion_protection: sql.deletion_protection,
                version,
            };
            match &found {
                None => steps.push(Step::SqlInstance {
                    plan: plan.clone(),
                    price: money(ctx.database_monthly),
                }),
                Some(found) => {
                    let differences = database::instance_differences(found, &plan);
                    if !differences.is_empty() {
                        warnings.push(format!(
                            "Cloud SQL instance {} differs from zcd.toml ({}); zcd does not \
                             change an existing instance, the ceiling is priced for zcd.toml",
                            name.instance,
                            differences.join(", ")
                        ));
                    }
                }
            }
            let roles_done = if exists && found.is_some() {
                let secret = ports.secrets.get_secret(&database_secret(to, app)).await?;
                let annotated = secret.is_some_and(|s| {
                    s.annotations.get(database::ANNOTATION_ROLES) == Some(&name.instance)
                });
                annotated
                    && database::has_project_role(
                        ports,
                        to,
                        database::ROLE_SQL_CLIENT,
                        &runtime.member(),
                    )
                    .await?
            } else {
                false
            };
            if !roles_done {
                let major = plan.major().ok_or_else(|| {
                    refused(format!(
                        "Cloud SQL version {} is not POSTGRES_<major>",
                        plan.version
                    ))
                })?;
                let image = PublicImage {
                    registry: POSTGRES_REGISTRY.to_owned(),
                    repository: POSTGRES_REPOSITORY.to_owned(),
                    tag: format!("{major}-alpine"),
                };
                let digest = ports.registry.tag_digest(&image).await?;
                steps.push(Step::SqlRoles {
                    region: ctx.region.to_owned(),
                    image: format!("{image}@{digest}"),
                    account: runtime.account_id.clone(),
                    price: free(),
                });
            }
        }
        Database::Firestore { location } => {
            let found = if exists {
                ports
                    .firestore
                    .get_database(to, crate::reconcile::firestore::DEFAULT_DATABASE)
                    .await?
            } else {
                None
            };
            let viewer = exists
                && database::has_project_role(
                    ports,
                    to,
                    database::ROLE_DATASTORE_VIEWER,
                    &runtime.member(),
                )
                .await?;
            if found.is_none() || !viewer {
                steps.push(Step::Firestore {
                    location: location.clone(),
                    account: runtime.account_id.clone(),
                    price: money(ctx.database_monthly),
                });
            }
        }
    }

    // The app image.
    let app_target = oci_repo(&repository(to, ctx.region, APP_REPOSITORY), app);
    if !exists || copy_needed(ports.oci, &app_target, &digest).await? {
        steps.push(Step::CopyImage {
            which: CopiedImage::App,
            source: pinned(&source, &digest),
            target: format!("{}/{}", app_target.host, app_target.path),
            price: free(),
        });
    }

    // The maintenance filter: built in the paid project, copied to the old one.
    let sources = FilterSources::embedded()?;
    let paid_system = repository(to, KILLSWITCH_REGION, SYSTEM_REPOSITORY);
    let old_system = repository(ctx.from, KILLSWITCH_REGION, SYSTEM_REPOSITORY);
    let filter = filter_image(&paid_system, &sources);
    let built = if exists {
        ports
            .ar
            .tag_digest(&filter.repository, &filter.package, &filter.tag)
            .await?
    } else {
        None
    };
    let copied = match &built {
        Some(digest) => {
            !copy_needed(ports.oci, &oci_repo(&old_system, &filter.package), digest).await?
        }
        None => false,
    };
    if built.is_none() || !copied {
        steps.push(Step::FilterImage {
            tag: sources.tag(),
            price: free(),
        });
    }

    // Secrets.
    let mut copies = Vec::new();
    for secret in ports.secrets.list_secrets(ctx.from).await? {
        if secret.labels.get(LABEL_PROJECT).map(String::as_str) != Some(app)
            || left_out(&secret, cloud_sql)
        {
            continue;
        }
        let id = secret.name.secret.clone();
        let Some(version) = newest_enabled(ports, &secret.name).await? else {
            warnings.push(format!(
                "secret {id} of {} has no enabled version: it is not copied",
                ctx.from
            ));
            continue;
        };
        let reader = if id == preview_secret_id(app) {
            SA_RUN_PREVIEW.to_owned()
        } else {
            production_account_id(manifest)
        };
        let copy = SecretCopy {
            secret: id.clone(),
            version,
            reader,
        };
        let target = SecretName {
            project: to.clone(),
            secret: id.clone(),
        };
        let existing = if exists {
            ports.secrets.get_secret(&target).await?
        } else {
            None
        };
        match existing {
            None => copies.push(copy),
            Some(found) => match found.annotations.get(ANNOTATION_COPIED_FROM) {
                Some(from) if from == &copy.source(ctx.from) => {}
                Some(_) => copies.push(copy),
                None => {
                    return Err(refused(format!(
                        "secret {id} exists in {to} but zcd did not copy it there: delete it or \
                         rename it, then plan again"
                    )));
                }
            },
        }
    }
    if !copies.is_empty() {
        steps.push(Step::CopySecrets {
            copies,
            price: free(),
        });
    }

    // The service, closed.
    let service_name = paid_service(to, ctx.region, app);
    let service = if exists {
        ports.run.get_service(&service_name).await?
    } else {
        None
    };
    if cloud_sql {
        warnings.push(format!(
            "with Cloud SQL the service {app} and its route are created in the data stage, after \
             the data is restored into the new database"
        ));
    } else if service.is_none() {
        steps.push(Step::Service {
            region: ctx.region.to_owned(),
            manifest: Box::new(manifest.clone()),
            price: money(ctx.idle_monthly),
        });
    }

    // The preview.
    let old_preview = match &manifest.preview {
        Some(_) => find_service(ports, ctx.from, &preview_service_name(app)).await?,
        None => None,
    };
    let mut paid_preview = false;
    if let Some(old_preview) = &old_preview {
        let Some((preview_source, preview_digest)) =
            old_preview.image.as_deref().and_then(parse_pinned)
        else {
            return Err(refused(format!(
                "the preview of {app} in {} does not run an image by digest",
                ctx.from
            )));
        };
        let target = oci_repo(
            &repository(to, ctx.region, PREVIEW_REPOSITORY),
            &preview_service_name(app),
        );
        if !exists || copy_needed(ports.oci, &target, &preview_digest).await? {
            steps.push(Step::CopyImage {
                which: CopiedImage::Preview,
                source: pinned(&preview_source, &preview_digest),
                target: format!("{}/{}", target.host, target.path),
                price: free(),
            });
        }
        let preview = if exists {
            ports
                .run
                .get_service(&paid_service(to, ctx.region, &preview_service_name(app)))
                .await?
        } else {
            None
        };
        paid_preview = preview.is_some();
        if preview.is_none() {
            steps.push(Step::Preview {
                region: ctx.region.to_owned(),
                manifest: Box::new(manifest.clone()),
                price: free(),
            });
        }
    } else if manifest.preview.is_some() {
        warnings.push(format!(
            "{app} has [preview] but no preview service in {}: the paid project gets none; deploy \
             one there later with `zcd deploy --preview`",
            ctx.from
        ));
    }

    // Routes on the paid project's sites.
    if !cloud_sql {
        for preview in [false, true] {
            if preview && old_preview.is_none() {
                continue;
            }
            // `zcd route` needs the service; one still to be created gets its route after it.
            let routed_exists = if preview {
                paid_preview
            } else {
                service.is_some()
            };
            let needed = !routed_exists || route_pending(ports, ctx, preview).await?;
            if needed {
                steps.push(Step::Route {
                    preview,
                    region: ctx.region.to_owned(),
                    path: route_path(manifest),
                    price: free(),
                });
            }
        }
    }

    // The new custom domain: created now, so Google can issue its certificate before the switch.
    if let Some(domain) = &ctx.graduate.domain {
        let pending = if exists {
            domain_pending(ports, to, domain).await?
        } else {
            true
        };
        if pending {
            steps.push(Step::Domain {
                domain: domain.clone(),
                price: free(),
            });
        }
    }

    // The pointer in the old project, and the end check.
    let old_number = ports
        .projects
        .get_project(ctx.from)
        .await?
        .ok_or_else(|| refused(format!("project {} is gone", ctx.from)))?
        .number;
    // Any stage of this move counts: the pointer never goes back (`write_pointer`).
    let pointer = ports
        .objects
        .read(&pointer_location(old_number, app))
        .await?
        .and_then(|stored| serde_json::from_slice::<Pointer>(&stored.bytes).ok());
    if pointer.is_none_or(|pointer| {
        &pointer.to_project != to || pointer.stage == super::super::progress::PointerStage::Back
    }) {
        steps.push(Step::Pointer { price: free() });
    }
    if !cloud_sql {
        let checked = match ctx.paid {
            Some(project) => ports
                .objects
                .read(&progress_location(project.number))
                .await?
                .and_then(|stored| {
                    serde_json::from_slice::<crate::reconcile::graduate::progress::Progress>(
                        &stored.bytes,
                    )
                    .ok()
                })
                .is_some_and(|progress| progress.done_steps.contains(&StepId::known(STEP_CHECK))),
            None => false,
        };
        if !checked || !steps.is_empty() {
            steps.push(Step::Check {
                path: check_path(manifest),
                region: ctx.region.to_owned(),
                price: free(),
            });
        }
    }
    Ok(AppPlan { steps, warnings })
}

fn route_ports(ports: GraduatePorts<'_>) -> RoutePorts<'_> {
    RoutePorts {
        projects: ports.projects,
        objects: ports.objects,
        run: ports.run,
        hosting: ports.hosting,
    }
}

/// The route path of `manifest`: `[route].path`, else `/`.
pub fn route_path(manifest: &Manifest) -> String {
    manifest
        .route
        .as_ref()
        .map_or_else(|| "/".to_owned(), |route| route.path.clone())
}

/// Where a route of the move goes: the project, an explicit site (`None`: the role's default),
/// and whether the project is the app's own (`isolated`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct RouteTarget<'r> {
    pub project: &'r ProjectId,
    pub site: Option<&'r SiteId>,
    pub isolated: bool,
}

impl<'r> RouteTarget<'r> {
    /// The paid project: the app's own, on its default (or preview) site.
    pub fn paid(project: &'r ProjectId) -> Self {
        Self {
            project,
            site: None,
            isolated: true,
        }
    }
}

fn route_request(
    target: RouteTarget<'_>,
    app: &str,
    path: &str,
    region: &str,
    preview: bool,
) -> RouteRequest {
    RouteRequest {
        project: target.project.clone(),
        site: if preview { None } else { target.site.cloned() },
        domain: None,
        preview,
        action: RouteAction::Set {
            app: app.to_owned(),
            region: Some(region.to_owned()),
            path: path.to_owned(),
            isolated: target.isolated,
        },
    }
}

/// Whether `zcd route` would still change the paid project's site for the app (or its preview).
async fn route_pending(
    ports: GraduatePorts<'_>,
    ctx: &AppContext<'_>,
    preview: bool,
) -> Result<bool, GraduateError> {
    route_pending_on(
        ports,
        RouteTarget::paid(ctx.to),
        ctx.manifest,
        ctx.region,
        preview,
    )
    .await
}

/// Whether `zcd route` would still change the site of `target` for the app (or its preview).
pub(crate) async fn route_pending_on(
    ports: GraduatePorts<'_>,
    target: RouteTarget<'_>,
    manifest: &Manifest,
    region: &str,
    preview: bool,
) -> Result<bool, GraduateError> {
    let scratch = Scratch::default();
    let request = route_request(
        target,
        &manifest.name,
        &route_path(manifest),
        region,
        preview,
    );
    let now = ports.clock.now();
    match plan_route(route_ports(ports), &request, &scratch, now).await {
        Ok(RoutePlan::Nothing { .. }) => Ok(false),
        Ok(RoutePlan::Planned { .. }) => Ok(true),
        Err(err) => Err(refused(format!("the route in {}: {err}", target.project))),
    }
}

fn domain_ports(ports: GraduatePorts<'_>) -> DomainPorts<'_> {
    DomainPorts {
        projects: ports.projects,
        objects: ports.objects,
        run: ports.run,
        hosting: ports.hosting,
        dns: None,
        backups: ports.dns_backups,
        pause: ports.pause,
    }
}

fn domain_request(to: &ProjectId, site: Option<&SiteId>, domain: &str) -> DomainRequest {
    DomainRequest {
        project: to.clone(),
        domain: domain.to_owned(),
        site: site.cloned(),
        preview: false,
        action: DomainAction::Print,
    }
}

/// Whether the custom domain is still to be created on the paid project's site.
async fn domain_pending(
    ports: GraduatePorts<'_>,
    to: &ProjectId,
    domain: &str,
) -> Result<bool, GraduateError> {
    domain_pending_on(ports, to, None, domain).await
}

/// Whether the custom domain is still to be created on `site` of `project` (`None`: the
/// project's default site).
pub(crate) async fn domain_pending_on(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    site: Option<&SiteId>,
    domain: &str,
) -> Result<bool, GraduateError> {
    let scratch = Scratch::default();
    match plan_domain(
        domain_ports(ports),
        &domain_request(project, site, domain),
        &scratch,
        ports.clock.now(),
    )
    .await
    {
        Ok(DomainPlan::Nothing { .. }) => Ok(false),
        Ok(DomainPlan::Planned { .. }) => Ok(true),
        Err(err) => Err(refused(format!("domain {domain} in {project}: {err}"))),
    }
}

// ---------------------------------------------------------------------------------------------
// Applying
// ---------------------------------------------------------------------------------------------

/// What the app's steps need while they run.
pub(crate) struct AppTarget<'t> {
    pub from: &'t ProjectId,
    pub to: &'t ProjectId,
    pub app: &'t str,
    pub store: &'t dyn PlanStore,
}

/// Retries `run` while a service account created moments ago is not visible yet.
async fn with_new_account<T, F, Fut>(
    ports: GraduatePorts<'_>,
    created: &[String],
    mut run: F,
) -> Result<T, PortError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, PortError>>,
{
    let mut attempt = 1;
    loop {
        match run().await {
            Err(err) if names_new_account(&err, created) && attempt < ACCOUNT_ATTEMPTS => {
                attempt += 1;
                ports
                    .pause
                    .pause(
                        ACCOUNT_PAUSE,
                        &format!(
                            "a new service account is not visible yet: waiting {} s \
                             ({attempt}/{ACCOUNT_ATTEMPTS})",
                            ACCOUNT_PAUSE.as_secs()
                        ),
                    )
                    .await;
            }
            other => return other,
        }
    }
}

/// Grants `role` on the project to `member` (read-modify-write).
async fn grant_project(
    ports: GraduatePorts<'_>,
    project: &ProjectId,
    role: &str,
    member: &Principal,
) -> Result<(), PortError> {
    let created = [member.0.trim_start_matches("serviceAccount:").to_owned()];
    with_new_account(ports, &created, || {
        grant(ports, PolicyOf::Project(project), role, member)
    })
    .await
}

pub(crate) async fn run_runtime_account(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    create: bool,
    actors: &[String],
) -> Result<(), PortError> {
    let app = target.app;
    let account = app_runtime_account(target.to, app);
    if create && ports.iam.get_service_account(&account).await?.is_none() {
        let spec: NewServiceAccount = app_runtime_spec(
            app,
            "the only account that may read the app's secrets and database in its paid project",
        );
        match ports.iam.create_service_account(&account, &spec).await {
            Ok(_) | Err(PortError::AlreadyExists { .. }) => {}
            Err(err) => return Err(err),
        }
    }
    let created = [account.email()];
    for actor in actors {
        let member = Principal(actor.clone());
        with_new_account(ports, &created, || {
            grant(ports, PolicyOf::Account(&account), ROLE_SA_USER, &member)
        })
        .await?;
    }
    Ok(())
}

/// Creates the instance, then draws and stores the passwords, runs the roles job and writes the
/// app's connection string.
pub(super) async fn run_sql_instance(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    plan: &SqlPlan,
) -> Result<(), PortError> {
    let app = target.app;
    let labels: Labels = [(LABEL_PROJECT.to_owned(), app.to_owned())].into();
    database::create_instance(
        ports,
        &super::sql_instance_name(target.to, app),
        plan,
        &labels,
    )
    .await?;
    Ok(())
}

/// A secret of the paid project with a fresh password from `ports.passwords` as its only
/// version, unless it has an enabled version already. Returns the password when it drew one.
async fn password_secret(
    ports: GraduatePorts<'_>,
    name: &SecretName,
    labels: &Labels,
    reader: &Principal,
) -> Result<Option<SecretValue>, PortError> {
    if ports.secrets.get_secret(name).await?.is_none() {
        ports.secrets.create_secret(name, labels).await?;
    }
    with_new_account(
        ports,
        &[reader.0.trim_start_matches("serviceAccount:").to_owned()],
        || ports.secrets.grant_accessor(name, reader),
    )
    .await?;
    if newest_enabled(ports, name).await?.is_some() {
        return Ok(None);
    }
    let (password, _) = ports.passwords.fresh()?;
    ports.secrets.add_version(name, &password).await?;
    Ok(Some(password))
}

pub(super) async fn run_sql_roles(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    region: &str,
    image: &str,
    account: &str,
) -> Result<(), PortError> {
    let app = target.app;
    let to = target.to;
    let name = super::sql_instance_name(to, app);
    let instance =
        ports
            .cloudsql
            .get_instance(&name)
            .await?
            .ok_or_else(|| PortError::NotFound {
                resource: format!("Cloud SQL instance {}", name.instance),
            })?;
    let runtime = ServiceAccountName {
        project: to.clone(),
        account_id: account.to_owned(),
    };
    let member = runtime.member();
    // The job runs as an account of its own: only it reads the admin's password, the app's
    // account never does.
    let job_account = database::job_account(to, app);
    if ports.iam.get_service_account(&job_account).await?.is_none() {
        let spec = NewServiceAccount {
            display_name: format!("zcd jobs of {app}"),
            description: format!(
                "Runs the Cloud SQL jobs of the zcd move of {app}; deleted with them"
            ),
        };
        match ports.iam.create_service_account(&job_account, &spec).await {
            Ok(_) | Err(PortError::AlreadyExists { .. }) => {}
            Err(err) => return Err(err),
        }
    }
    let job_member = job_account.member();
    let labels: Labels = [(LABEL_PROJECT.to_owned(), app.to_owned())].into();
    // The admin's password: drawn once, then set on the instance (the same value again on a
    // repeat, which is harmless).
    let admin = database::admin_secret(to, app);
    let drawn = password_secret(ports, &admin, &labels, &job_member).await?;
    if let Some(password) = &drawn {
        ports
            .cloudsql
            .set_user_password(&name, database::SQL_ADMIN, password)
            .await?;
    }
    // The app role's password: the job sets it, the app's account reads it (it is in the
    // connection string anyway, and the switch stage's job runs as that account).
    let app_password = database::app_password_secret(to, app);
    let app_drawn = password_secret(ports, &app_password, &labels, &job_member).await?;
    with_new_account(ports, &[runtime.email()], || {
        ports.secrets.grant_accessor(&app_password, &member)
    })
    .await?;
    grant_project(ports, to, database::ROLE_SQL_CLIENT, &job_member).await?;
    grant_project(ports, to, database::ROLE_SQL_CLIENT, &member).await?;
    let job = RunJobName {
        project: to.clone(),
        region: region.to_owned(),
        job: format!("zcd-{app}-sql-roles"),
    };
    let spec = database::roles_job(
        image,
        &instance,
        &job_account.email(),
        &admin,
        &app_password,
    );
    with_new_account(ports, &[job_account.email()], || {
        database::run_roles_job(ports, &job, &spec)
    })
    .await?;
    // The connection string: written with the app's password the job just set. A repeat that
    // drew no new password keeps the string it wrote before.
    let url_secret = database_secret(to, app);
    let found = ports.secrets.get_secret(&url_secret).await?;
    if found.is_none() {
        ports
            .secrets
            .create_secret(&url_secret, &database_labels(app))
            .await?;
    }
    ports.secrets.grant_accessor(&url_secret, &member).await?;
    let has_url = newest_enabled(ports, &url_secret).await?.is_some();
    match (&app_drawn, has_url) {
        (Some(password), _) => {
            let url = database::connection_string(&instance.connection_name, password);
            ports.secrets.add_version(&url_secret, &url).await?;
        }
        (None, true) => {}
        (None, false) => {
            return Err(PortError::FailedPrecondition {
                message: format!(
                    "secret {} has a password but {} no connection string: delete both secrets \
                     and run the create stage again",
                    app_password.secret, url_secret.secret
                ),
            });
        }
    }
    let annotations = [(database::ANNOTATION_ROLES.to_owned(), name.instance.clone())].into();
    ports
        .secrets
        .merge_annotations(&url_secret, &annotations)
        .await?;
    let _ = ports.run_jobs.delete_job(&job).await;
    Ok(())
}

pub(crate) async fn run_firestore(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    location: &str,
    account: &str,
) -> Result<(), PortError> {
    database::create_firestore(ports, target.to, location).await?;
    let member = ServiceAccountName {
        project: target.to.clone(),
        account_id: account.to_owned(),
    }
    .member();
    grant_project(ports, target.to, database::ROLE_DATASTORE_VIEWER, &member).await
}

pub(crate) async fn run_copy_image(
    ports: GraduatePorts<'_>,
    source: &str,
    target: &str,
) -> Result<Vec<String>, GraduateError> {
    let Some((source, digest)) = parse_pinned(source) else {
        return Err(refused(format!("`{source}` is not an image by digest")));
    };
    let (host, path) = target
        .split_once('/')
        .ok_or_else(|| refused(format!("`{target}` is not a registry repository")))?;
    let target = OciRepo {
        host: host.to_owned(),
        path: path.to_owned(),
    };
    let copied = copy_image(
        ports.oci,
        ports.image_copy,
        &source,
        &digest,
        &target,
        COPY_TAG,
    )
    .await
    .map_err(|err| refused(err.to_string()))?;
    Ok(copied.warnings)
}

pub(crate) async fn run_filter_image(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    tag: &str,
) -> Result<Vec<String>, GraduateError> {
    let sources = FilterSources::embedded()?;
    if sources.tag() != tag {
        return Err(refused(format!(
            "the plan wants filter image {tag}, this zcd builds {}: plan again",
            sources.tag()
        )));
    }
    let paid = repository(target.to, KILLSWITCH_REGION, SYSTEM_REPOSITORY);
    let old = repository(target.from, KILLSWITCH_REGION, SYSTEM_REPOSITORY);
    let ensured = ensure_filter_image(ports.ar, ports.builder, &paid, &sources).await?;
    let package = &ensured.image.package;
    let copied = copy_image(
        ports.oci,
        ports.image_copy,
        &oci_repo(&paid, package),
        &ensured.digest,
        &oci_repo(&old, package),
        &sources.tag(),
    )
    .await
    .map_err(|err| refused(err.to_string()))?;
    Ok(copied.warnings)
}

pub(crate) async fn run_copy_secrets(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    copies: &[SecretCopy],
) -> Result<(), PortError> {
    for copy in copies {
        let source = SecretName {
            project: target.from.clone(),
            secret: copy.secret.clone(),
        };
        let into = SecretName {
            project: target.to.clone(),
            secret: copy.secret.clone(),
        };
        let found =
            ports
                .secrets
                .get_secret(&source)
                .await?
                .ok_or_else(|| PortError::NotFound {
                    resource: format!("secret {} of {}", copy.secret, target.from),
                })?;
        if ports.secrets.get_secret(&into).await?.is_none() {
            ports.secrets.create_secret(&into, &found.labels).await?;
        }
        // The value passes through memory only; it is never printed or logged.
        let value = ports
            .secrets
            .access_version(&crate::ports::SecretVersionName {
                secret: source.clone(),
                version: copy.version.clone(),
            })
            .await?;
        // A copy an interrupted apply already added is used again: never a second enabled
        // version of the same value.
        let mut added = None;
        for kept in ports.secrets.list_versions(&into).await? {
            if kept.state == SecretVersionState::Enabled
                && ports.secrets.access_version(&kept.name).await? == value
            {
                added = Some(kept.name);
                break;
            }
        }
        let added = match added {
            Some(kept) => kept,
            None => ports.secrets.add_version(&into, &value).await?,
        };
        let mut annotations = found.annotations.clone();
        if annotations.get(ANNOTATION_KEYS_VERSION) == Some(&copy.version) {
            annotations.insert(ANNOTATION_KEYS_VERSION.to_owned(), added.version.clone());
        }
        annotations.insert(ANNOTATION_COPIED_FROM.to_owned(), copy.source(target.from));
        ports.secrets.merge_annotations(&into, &annotations).await?;
        let reader = ServiceAccountName {
            project: target.to.clone(),
            account_id: copy.reader.clone(),
        };
        let member = reader.member();
        with_new_account(ports, &[reader.email()], || {
            ports.secrets.grant_accessor(&into, &member)
        })
        .await?;
    }
    Ok(())
}

/// The production service's revision: the copied image by its source digest, sized by
/// `[graduate]` (no instance in the template; the minimum is set at the service level), as
/// the app's account, with its database and secret variables of the paid project.
pub(crate) async fn production_template(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    manifest: &Manifest,
    graduate: &Graduate,
    region: &str,
) -> Result<RevisionTemplate, GraduateError> {
    let size = Size {
        cpu: graduate.cpu,
        memory: graduate.memory.clone(),
        max_instances: graduate.max_instances,
    };
    sized_template(ports, target, manifest, &size, region).await
}

/// CPU, memory and the most instances of a revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Size {
    pub cpu: u8,
    pub memory: String,
    pub max_instances: u32,
}

impl Size {
    /// `[run]` of zcd.toml: the zero-cost size.
    pub fn run(manifest: &Manifest) -> Self {
        Self {
            cpu: manifest.run.cpu,
            memory: manifest.run.memory.clone(),
            max_instances: manifest.run.max_instances,
        }
    }
}

/// The production revision in `target.to`: the copy of the image `target.from`'s service runs,
/// by its digest, sized `size`, as the app's account there, with its database and secret
/// variables of `target.to`.
pub(crate) async fn sized_template(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    manifest: &Manifest,
    size: &Size,
    region: &str,
) -> Result<RevisionTemplate, GraduateError> {
    let app = &manifest.name;
    let to = target.to;
    // The copy of the old service's image, by the old service's digest.
    let old = find_service(ports, target.from, app)
        .await?
        .ok_or_else(|| refused(format!("service {app} of {} is gone", target.from)))?;
    let (_, digest) = old.image.as_deref().and_then(parse_pinned).ok_or_else(|| {
        refused(format!(
            "service {app} of {} runs no image by digest",
            target.from
        ))
    })?;
    let pinned_image = pinned(
        &oci_repo(&repository(to, region, APP_REPOSITORY), app),
        &digest,
    );
    let secret_env = check_app_secrets(ports.secrets, ports.iam, to, manifest)
        .await
        .map_err(|(name, problem)| {
            refused(format!("app secret {name} in {to}: {}", problem.text()))
        })?;
    let env: Vec<EnvVar> = database_env(manifest, to)
        .into_iter()
        .chain(firestore_env(manifest, to))
        .chain(secret_env)
        .collect();
    Ok(RevisionTemplate {
        revision: None,
        image: pinned_image,
        port: manifest.port(),
        memory: size.memory.clone(),
        cpu: size.cpu,
        min_instances: 0,
        max_instances: size.max_instances,
        concurrency: None,
        request_timeout: None,
        service_account: production_account(to, manifest).email(),
        env,
        labels: Labels::new(),
        vpc_egress: None,
        cloudsql_instances: Vec::new(),
        sidecars: Vec::new(),
    })
}

pub(super) async fn run_service(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    manifest: &Manifest,
    region: &str,
) -> Result<(), GraduateError> {
    let graduate = manifest
        .graduate
        .as_ref()
        .ok_or_else(|| refused("zcd.toml has no [graduate] table"))?;
    let name = paid_service(target.to, region, &manifest.name);
    if ports.run.get_service(&name).await?.is_none() {
        let template = production_template(ports, target, manifest, graduate, region).await?;
        let labels: Labels = [
            (LABEL_PROJECT.to_owned(), manifest.name.clone()),
            (LABEL_GRADUATE_PRIVATE.to_owned(), PRIVATE_VALUE.to_owned()),
        ]
        .into();
        ports
            .run
            .create_service(
                &name,
                &NewService {
                    template,
                    ingress: Ingress::All,
                    labels,
                },
            )
            .await?;
    }
    ports
        .run
        .set_scaling(
            &name,
            &ServiceScaling {
                manual: false,
                min_instances: graduate.min_instances,
                max_instances: Some(graduate.max_instances),
                manual_instances: None,
            },
        )
        .await?;
    Ok(())
}

/// The app's service in the zero-cost project `target.to` (a downgrade), sized by `[run]` with
/// no minimum, closed until the switch stage like the paid service of a graduate.
pub(crate) async fn run_zero_cost_service(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    manifest: &Manifest,
    region: &str,
) -> Result<(), GraduateError> {
    let name = paid_service(target.to, region, &manifest.name);
    if ports.run.get_service(&name).await?.is_none() {
        let size = Size::run(manifest);
        let template = sized_template(ports, target, manifest, &size, region).await?;
        let labels: Labels = [
            (LABEL_PROJECT.to_owned(), manifest.name.clone()),
            (LABEL_GRADUATE_PRIVATE.to_owned(), PRIVATE_VALUE.to_owned()),
        ]
        .into();
        ports
            .run
            .create_service(
                &name,
                &NewService {
                    template,
                    ingress: Ingress::All,
                    labels,
                },
            )
            .await?;
    }
    ports
        .run
        .set_scaling(
            &name,
            &ServiceScaling {
                manual: false,
                min_instances: 0,
                max_instances: Some(manifest.run.max_instances),
                manual_instances: None,
            },
        )
        .await?;
    Ok(())
}

pub(crate) async fn run_preview(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    manifest: &Manifest,
    region: &str,
) -> Result<(), GraduateError> {
    let app = &manifest.name;
    let to = target.to;
    let Some(preview) =
        PreviewSpec::from_manifest(manifest, to, region).map_err(|err| refused(err.to_string()))?
    else {
        return Err(refused("zcd.toml has no [preview] table"));
    };
    let service = preview_service_name(app);
    let old = find_service(ports, target.from, &service)
        .await?
        .ok_or_else(|| refused(format!("the preview of {app} in {} is gone", target.from)))?;
    let (_, digest) = old
        .image
        .as_deref()
        .and_then(parse_pinned)
        .ok_or_else(|| refused(format!("the preview of {app} runs no image by digest")))?;
    let image = pinned(
        &oci_repo(&repository(to, region, PREVIEW_REPOSITORY), &service),
        &digest,
    );
    let account = ServiceAccountName {
        project: to.clone(),
        account_id: SA_RUN_PREVIEW.to_owned(),
    };
    let name = paid_service(to, region, &service);
    if ports.run.get_service(&name).await?.is_none() {
        ports
            .run
            .create_service(
                &name,
                &NewService {
                    template: preview.template(manifest, &image, &account.email()),
                    ingress: Ingress::All,
                    labels: preview.labels(),
                },
            )
            .await?;
    }
    // The preview asks for its password, as a preview of the old project does.
    ports
        .run
        .add_iam_binding(
            &name,
            crate::reconcile::init::ROLE_RUN_INVOKER,
            &Principal("allUsers".to_owned()),
        )
        .await?;
    Ok(())
}

pub(crate) async fn run_route(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    path: &str,
    region: &str,
    preview: bool,
) -> Result<Vec<String>, GraduateError> {
    run_route_on(
        ports,
        target,
        RouteTarget::paid(target.to),
        path,
        region,
        preview,
    )
    .await
}

/// `zcd route` of the app (or its preview) on the site of `site` (its project is `target.to`).
pub(crate) async fn run_route_on(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    site: RouteTarget<'_>,
    path: &str,
    region: &str,
    preview: bool,
) -> Result<Vec<String>, GraduateError> {
    let request = route_request(site, target.app, path, region, preview);
    let now = ports.clock.now();
    let planned = plan_route(route_ports(ports), &request, target.store, now)
        .await
        .map_err(|err| refused(err.to_string()))?;
    let RoutePlan::Planned { stored, url, .. } = planned else {
        return Ok(Vec::new());
    };
    apply_route(
        route_ports(ports),
        target.store,
        &stored.id,
        Some(target.to),
        now,
    )
    .await
    .map_err(|err| refused(err.to_string()))?;
    Ok(url
        .into_iter()
        .map(|url| format!("routed at {url}"))
        .collect())
}

pub(super) async fn run_domain(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    domain: &str,
) -> Result<Vec<String>, GraduateError> {
    run_domain_on(ports, target, None, domain).await
}

/// `zcd domain` (no DNS writes) for `domain` on `site` of `target.to` (`None`: its default
/// site).
pub(crate) async fn run_domain_on(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    site: Option<&SiteId>,
    domain: &str,
) -> Result<Vec<String>, GraduateError> {
    let now = ports.clock.now();
    let planned = plan_domain(
        domain_ports(ports),
        &domain_request(target.to, site, domain),
        target.store,
        now,
    )
    .await
    .map_err(|err| refused(err.to_string()))?;
    let DomainPlan::Planned { stored, .. } = planned else {
        return Ok(Vec::new());
    };
    let applied = apply_domain(
        domain_ports(ports),
        target.store,
        &stored.id,
        Some(target.to),
        now,
    )
    .await
    .map_err(|err| refused(err.to_string()))?;
    let mut lines = applied.warnings;
    lines.extend(applied.pending);
    lines.push(format!(
        "the DNS records of {domain} are written in the switch stage; until then the new site \
         does not answer on it"
    ));
    Ok(lines)
}

pub(super) async fn run_pointer(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
) -> Result<(), PortError> {
    let number = ports
        .projects
        .get_project(target.from)
        .await?
        .ok_or_else(|| PortError::NotFound {
            resource: format!("projects/{}", target.from),
        })?
        .number;
    let at = pointer_location(number, target.app);
    write_pointer(ports.objects, &at, target.to, PointerStage::Create, true).await
}

pub(crate) async fn run_check(
    ports: GraduatePorts<'_>,
    target: &AppTarget<'_>,
    region: &str,
    path: &str,
    command: &str,
) -> Result<String, GraduateError> {
    let app = target.app;
    let name = paid_service(target.to, region, app);
    let uri = ports
        .run
        .get_service(&name)
        .await?
        .and_then(|service| service.uri)
        .ok_or_else(|| refused(format!("service {app} in {} has no URL yet", target.to)))?;
    let url = format!("{}{path}", uri.trim_end_matches('/'));
    let mut last = String::new();
    for attempt in 1..=CHECK_ATTEMPTS {
        let token = ports.id_tokens.id_token(&uri).await?;
        match ports.probe.get_with_bearer(&url, &token).await {
            Ok(answer) if answer.status == 200 => {
                return Ok(format!("{url} answered 200 with an ID token"));
            }
            Ok(answer) => last = format!("HTTP {}", answer.status),
            Err(err) => last = err.to_string(),
        }
        if attempt < CHECK_ATTEMPTS {
            ports
                .pause
                .pause(
                    CHECK_PAUSE,
                    &format!("{url} answered {last}: asking again ({attempt}/{CHECK_ATTEMPTS})"),
                )
                .await;
        }
    }
    Err(refused(format!(
        "{url} did not answer 200 with an ID token (last: {last}); the service stays closed. Check \
         its logs (`gcloud run services logs read {app} --project={} --region={region}`), then \
         run `zcd {command} --resume`",
        target.to
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pinned_image_splits_into_repository_and_digest() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let (repo, found) = parse_pinned(&format!(
            "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/shop@{digest}"
        ))
        .expect("pinned");
        assert_eq!(repo.host, "europe-west1-docker.pkg.dev");
        assert_eq!(repo.path, "zcd-home-4f2a1c/zcd-apps/shop");
        assert_eq!(found, digest);
        assert!(parse_pinned("europe-west1-docker.pkg.dev/p/r/shop:latest").is_none());
        assert!(parse_pinned("shop@sha256:1").is_none());
    }

    #[test]
    fn the_end_check_requests_the_recipe_path() {
        let manifest = |recipe: &str, route: &str| {
            Manifest::from_toml_str(&format!(
                "schema = 1\nname = \"shop\"\nrecipe = \"{recipe}\"\nproject = \
                 \"zcd-home-4f2a1c\"\n{route}"
            ))
            .expect("manifest")
        };
        assert_eq!(check_path(&manifest("static", "")), "/");
        assert_eq!(
            check_path(&manifest(
                "static",
                "[route]\npath = \"/shop\"\ndomain = \"example.com\"\n"
            )),
            "/shop/"
        );
        assert_eq!(check_path(&manifest("api-neon", "")), "/health");
    }
}
