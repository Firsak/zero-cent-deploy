//! `zcd down <name>` and the down branch of `zcd apply`.
//!
//! `zcd down <name>` only reads Google Cloud and the app's repository: it prints the plan with
//! its id (and the workflow diff), or "nothing to delete". `zcd apply <plan-id>` executes it.
//! `--confirm=<name>` plans and applies in one go; it must repeat the app name. The
//! PreToolUse hook asks the human before `zcd apply` and `--confirm` run; planning alone is not
//! asked. Without `--project` the target is the `project` of the app's own zcd.toml, else the
//! shared host project. The reconciler lives in `zcd_core::reconcile::down`; this module wires
//! the real adapters and renders the text.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use zcd_core::changes::RepoFiles;
use zcd_core::manifest::LABEL_PROJECT;
use zcd_core::plan::{PLAN_TTL_SECS, Plan, PlanBody, PlanId, PlanStore};
use zcd_core::ports::{
    ArApi, AssetApi, BucketsApi, CloudSqlApi, ComputeApi, FirestoreApi, HostingApi, IamApi,
    PortError, ProjectId, ProjectState, ProjectsApi, RunApi, SchedulerApi, SecretsApi,
    ServiceUsageApi, StateStore, WorkloadIdentityApi,
};
use zcd_core::reconcile::Pause;
use zcd_core::reconcile::down::{
    DownApplied, DownChange, DownError, DownPlan, DownPorts, DownRequest, MANIFEST_PATH,
    apply_down, check_app, manifest_project, network_in_use_text, plan_down, subnet_later_text,
};
use zcd_core::reconcile::init::{HOST_SHARED, LABEL_HOST};
use zcd_core::store::DirRepo;
use zcd_gcp::{
    ArRest, AssetRest, CloudSqlRest, ComputeRest, CredentialsEnv, FirestoreRest, GcpClient,
    HostingRest, IamRest, NetworkPolicy, ProjectsRest, RunRest, SchedulerRest, SecretsRest,
    ServiceUsageRest, StorageRest, TokenChain, WifRest,
};

use crate::commands::init::bootstrap_client;
use crate::pause::TokioPause;

/// Every adapter `zcd down` needs, owned.
pub struct DownApis {
    pub projects: Arc<dyn ProjectsApi>,
    pub run: Arc<dyn RunApi>,
    pub ar: Arc<dyn ArApi>,
    pub hosting: Arc<dyn HostingApi>,
    pub secrets: Arc<dyn SecretsApi>,
    pub iam: Arc<dyn IamApi>,
    pub buckets: Arc<dyn BucketsApi>,
    pub wif: Arc<dyn WorkloadIdentityApi>,
    pub asset: Arc<dyn AssetApi>,
    pub scheduler: Arc<dyn SchedulerApi>,
    pub firestore: Arc<dyn FirestoreApi>,
    pub compute: Arc<dyn ComputeApi>,
    pub service_usage: Arc<dyn ServiceUsageApi>,
    pub cloudsql: Arc<dyn CloudSqlApi>,
    pub objects: Arc<dyn StateStore>,
    pub pause: Arc<dyn Pause>,
    /// zcd's config directory, where `zcd deploy --preview` saves the preview password; `None`
    /// leaves local files alone.
    pub config_dir: Option<PathBuf>,
}

impl DownApis {
    /// Borrowed view for the reconciler, with the app's repository if one is open.
    pub fn ports<'a>(&'a self, repo: Option<&'a dyn RepoFiles>) -> DownPorts<'a> {
        DownPorts {
            projects: &*self.projects,
            run: &*self.run,
            ar: &*self.ar,
            hosting: &*self.hosting,
            secrets: &*self.secrets,
            iam: &*self.iam,
            buckets: &*self.buckets,
            wif: &*self.wif,
            asset: &*self.asset,
            scheduler: &*self.scheduler,
            firestore: &*self.firestore,
            compute: &*self.compute,
            service_usage: &*self.service_usage,
            cloudsql: &*self.cloudsql,
            objects: &*self.objects,
            pause: &*self.pause,
            repo,
        }
    }
}

/// Real adapters for `project`, which is also the quota project.
pub fn google_apis(network: NetworkPolicy, project: &ProjectId) -> Result<DownApis, PortError> {
    let tokens = Arc::new(TokenChain::default_chain(
        network,
        CredentialsEnv::from_env(),
    ));
    let client = Arc::new(
        GcpClient::builder(tokens, project.clone())
            .network(network)
            .build()?,
    );
    let storage = Arc::new(StorageRest::new(client.clone()));
    Ok(DownApis {
        projects: Arc::new(ProjectsRest::new(client.clone())),
        run: Arc::new(RunRest::new(client.clone())),
        ar: Arc::new(ArRest::new(client.clone())),
        hosting: Arc::new(HostingRest::new(client.clone(), project.clone())),
        secrets: Arc::new(SecretsRest::new(client.clone())),
        iam: Arc::new(IamRest::new(client.clone())),
        buckets: storage.clone(),
        objects: storage,
        wif: Arc::new(WifRest::new(client.clone())),
        asset: Arc::new(AssetRest::new(client.clone())),
        scheduler: Arc::new(SchedulerRest::new(client.clone())),
        firestore: Arc::new(FirestoreRest::new(client.clone())),
        compute: Arc::new(ComputeRest::new(client.clone())?),
        service_usage: Arc::new(ServiceUsageRest::new(client.clone())),
        cloudsql: Arc::new(CloudSqlRest::new(client)),
        pause: Arc::new(TokioPause),
        config_dir: crate::commands::deploy::config_dir(),
    })
}

/// Deletes the preview password `zcd deploy --preview` saved at `path`; the line that says so,
/// empty when there was none.
fn forget_preview_password(path: &Path) -> String {
    match std::fs::remove_file(path) {
        Ok(()) => format!("deleted the saved preview password {}\n", path.display()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => format!(
            "note: cannot delete the saved preview password {}: {err}; delete it yourself\n",
            path.display()
        ),
    }
}

/// The single active project labelled `zcd-host=shared` (no quota project while searching).
async fn shared_host(projects: &dyn ProjectsApi) -> Result<ProjectId, String> {
    let mut hosts: Vec<ProjectId> = projects
        .search_by_label(LABEL_HOST, Some(HOST_SHARED))
        .await
        .map_err(|err| format!("cannot search for the shared host project: {err}"))?
        .into_iter()
        .filter(|project| project.state == ProjectState::Active)
        .map(|project| project.id)
        .collect();
    match hosts.len() {
        0 => Err(format!(
            "no shared zcd host project ({LABEL_HOST}={HOST_SHARED}); pass --project"
        )),
        1 => Ok(hosts.remove(0)),
        _ => Err(format!(
            "several shared zcd host projects: {}; pass --project",
            hosts
                .iter()
                .map(ProjectId::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// The app's repository: `--repo`, else the current directory when it has a `zcd.toml` (the
/// reconciler checks that it names the app), else none.
pub fn open_repository(explicit: Option<&Path>) -> Result<Option<DirRepo>, String> {
    let root = match explicit {
        Some(dir) => dir.to_path_buf(),
        None => {
            let cwd = std::env::current_dir()
                .map_err(|err| format!("cannot read the current directory: {err}"))?;
            if !cwd.join(MANIFEST_PATH).is_file() {
                return Ok(None);
            }
            cwd
        }
    };
    DirRepo::open(&root)
        .map(Some)
        .map_err(|err| err.to_string())
}

/// The warning under every down plan (and its `zcd plan show` summary).
pub const CANNOT_RESTORE: &str =
    "Deleted services, images and secrets (every version) cannot be restored.";

/// Text of a down plan, or of "nothing to delete".
pub fn render_plan(plan: &DownPlan) -> String {
    let mut out = String::new();
    // Writing to a String cannot fail.
    match plan {
        DownPlan::Nothing {
            project,
            app,
            notes,
        } => {
            let _ = writeln!(
                out,
                "zcd down {app}: nothing to delete in {project}: nothing labelled \
                 {LABEL_PROJECT}={app} is left."
            );
            for note in notes {
                let _ = writeln!(out, "note: {note}");
            }
        }
        DownPlan::Planned {
            spec,
            notes,
            stored,
        } => {
            let _ = writeln!(out, "zcd down {}: project {}\n", spec.app, spec.project);
            for note in notes {
                let _ = writeln!(out, "note: {note}");
            }
            if !notes.is_empty() {
                out.push('\n');
            }
            let _ = writeln!(out, "{} changes:", spec.changes.len());
            for (index, change) in spec.changes.iter().enumerate() {
                let _ = writeln!(out, "{:>4}. {}", index + 1, spec.describe(change));
            }
            for change in &spec.changes {
                if let DownChange::RemoveSchedule { change } = change {
                    let _ = write!(out, "\nchange of {}:\n{}", change.path, change.diff);
                }
            }
            let _ = write!(
                out,
                "\n{CANNOT_RESTORE}\nplan {} (valid {} min)\napply it with: zcd apply {}\n",
                stored.id,
                PLAN_TTL_SECS / 60,
                stored.id
            );
        }
    }
    out
}

/// Text after a successful, verified apply.
pub fn render_applied(applied: &DownApplied) -> String {
    let mut out = String::new();
    for (index, line) in applied.done.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. done: {line}", index + 1);
    }
    for line in &applied.unchanged {
        let _ = writeln!(out, "      already gone: {line}");
    }
    for line in &applied.checks {
        let _ = writeln!(out, "      checked: {line}");
    }
    for line in &applied.later {
        let _ = writeln!(out, "      later: {line}");
    }
    let _ = write!(
        out,
        "\nzcd down {} applied to {}: {} step(s). Asset Search finds nothing labelled \
         {LABEL_PROJECT}={} ({} search(es)).\n",
        applied.app,
        applied.project,
        applied.done.len(),
        applied.app,
        applied.asset_searches
    );
    if !applied.later.is_empty() {
        let text = if applied.subnet_held {
            subnet_later_text(&applied.app)
        } else {
            network_in_use_text(&applied.app)
        };
        let _ = writeln!(out, "{text}.");
    }
    out
}

/// `zcd down`: plans and prints. Read-only towards Google Cloud and the repository.
pub async fn plan(
    apis: &DownApis,
    request: &DownRequest,
    repo: Option<&dyn RepoFiles>,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, DownError> {
    let plan = plan_down(apis.ports(repo), request, store, now).await?;
    Ok(render_plan(&plan))
}

/// `zcd down --confirm=<name>`: plans, prints the plan, and applies it at once.
pub async fn plan_and_apply(
    apis: &DownApis,
    request: &DownRequest,
    repo: Option<&dyn RepoFiles>,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, DownError> {
    let plan = plan_down(apis.ports(repo), request, store, now).await?;
    let mut out = render_plan(&plan);
    if let DownPlan::Planned { stored, .. } = &plan {
        // The plan is applied right here: no `apply it with` line that invites a second apply.
        let invitation = format!("apply it with: zcd apply {}\n", stored.id);
        out = out.replace(
            &invitation,
            &format!("applied at once (--confirm={}):\n", request.app),
        );
        out.push('\n');
        out.push_str(&apply(apis, store, &stored.id, Some(&request.project), repo, now).await?);
    }
    Ok(out)
}

/// The down branch of `zcd apply <plan-id>` with the given adapters.
pub async fn apply(
    apis: &DownApis,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    repo: Option<&dyn RepoFiles>,
    now: SystemTime,
) -> Result<String, DownError> {
    let applied = apply_down(apis.ports(repo), store, id, target, now).await?;
    let mut out = render_applied(&applied);
    if let Some(dir) = &apis.config_dir {
        let path = crate::commands::deploy::password_file_in(dir, &applied.project, &applied.app);
        out.push_str(&forget_preview_password(&path));
    }
    Ok(out)
}

/// The project the app's own `zcd.toml` names (the repository of `--repo`, else the current
/// directory), for `zcd down` without `--project`. `None` when there is no such manifest, it
/// names another app, or it names no project.
pub fn manifest_target(
    repo: Option<&dyn RepoFiles>,
    app: &str,
) -> Result<Option<ProjectId>, String> {
    let Some(repo) = repo else {
        return Ok(None);
    };
    match manifest_project(repo, app).map_err(|err| err.to_string())? {
        Some(id) => ProjectId::parse(&id)
            .map(Some)
            .map_err(|err| format!("{MANIFEST_PATH} of `{app}` in {}: {err}", repo.id())),
        None => Ok(None),
    }
}

/// `zcd down <name>` with real adapters; `Err` carries the message for stderr.
// One argument per flag of `zcd down`, as `main` parsed them.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    network: NetworkPolicy,
    app: &str,
    project: Option<&ProjectId>,
    repo_dir: Option<&Path>,
    confirm: bool,
    delete_data: bool,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, String> {
    check_app(app).map_err(|err| err.to_string())?;
    let repo = open_repository(repo_dir)?;
    let manifest = manifest_target(repo.as_ref().map(|repo| repo as &dyn RepoFiles), app)?;
    let project = match (project, manifest) {
        (Some(project), _) => project.clone(),
        (None, Some(project)) => project,
        (None, None) => {
            let (_, client) = bootstrap_client(network).map_err(|err| err.to_string())?;
            shared_host(&ProjectsRest::new(client)).await?
        }
    };
    let apis = google_apis(network, &project).map_err(|err| err.to_string())?;
    let request = DownRequest {
        project,
        app: app.to_owned(),
        repo_required: repo_dir.is_some(),
        delete_data,
    };
    let repo = repo.as_ref().map(|repo| repo as &dyn RepoFiles);
    let result = if confirm {
        plan_and_apply(&apis, &request, repo, store, now).await
    } else {
        plan(&apis, &request, repo, store, now).await
    };
    result.map_err(|err| err.to_string())
}

/// `zcd apply <plan-id>` for a stored down plan: real adapters for the plan's project, and the
/// repository the plan edits, opened from the path it recorded.
pub async fn apply_plan(
    plan: &Plan,
    network: NetworkPolicy,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
) -> Result<String, String> {
    let PlanBody::Down(spec) = &plan.body else {
        return Err(format!("plan {id} is not a down plan"));
    };
    let apis = google_apis(network, &plan.project).map_err(|err| err.to_string())?;
    let repo = match &spec.repository {
        Some(root) => Some(DirRepo::open(root).map_err(|err| err.to_string())?),
        None => None,
    };
    apply(
        &apis,
        store,
        id,
        target,
        repo.as_ref().map(|repo| repo as &dyn RepoFiles),
        SystemTime::now(),
    )
    .await
    .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use zcd_core::ports::{
        GITHUB_OIDC_ISSUER, HostingConfig, Ingress, Labels, OidcProviderSpec, Principal, Project,
        ProjectNumber, Rewrite, RewriteTarget, SecretName, SecretValue, Service, ServiceName, Site,
        SiteId, UrlPattern, WifState, WorkloadIdentityPoolName, WorkloadIdentityProvider,
        WorkloadIdentityProviderName,
    };
    use zcd_core::reconcile::NoPause;
    use zcd_core::workflow::WORKFLOW_PATH;
    use zcd_testkit::{
        FakeAr, FakeAsset, FakeBuckets, FakeHosting, FakeIam, FakeProjects, FakeRun, FakeSecrets,
        FakeWorkloadIdentity, MemoryPlanStore, MemoryRepo, block_on,
    };

    use super::*;

    const PROJECT: &str = "zcd-home-4f2a1c";
    const T0: u64 = 1_800_000_000;
    const CI: &str = "principalSet://iam.googleapis.com/projects/123456789012/locations/global/\
                      workloadIdentityPools/zcd-github/attribute.repo_target/Firsak/blog:prod";

    fn project() -> ProjectId {
        ProjectId::parse(PROJECT).expect("project")
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn app_labels(app: &str) -> Labels {
        [("zcd-project".to_owned(), app.to_owned())].into()
    }

    fn fakes() -> DownApis {
        let run = FakeRun::new();
        for (name, app) in [("blog", "blog"), ("notes", "notes")] {
            run.insert_service(Service {
                name: ServiceName {
                    project: project(),
                    region: "europe-west1".into(),
                    service: name.into(),
                },
                ingress: Ingress::All,
                labels: app_labels(app),
                uri: None,
                latest_ready_revision: None,
                scaling: Default::default(),
                traffic: Vec::new(),
                image: Some(format!(
                    "europe-west1-docker.pkg.dev/{PROJECT}/zcd-apps/{name}:v1"
                )),
                sidecars: Vec::new(),
                unexpected_containers: Vec::new(),
            });
        }
        block_on(run.add_iam_binding(
            &ServiceName {
                project: project(),
                region: "europe-west1".into(),
                service: "blog".into(),
            },
            "roles/run.developer",
            &Principal(CI.into()),
        ))
        .expect("binding");
        let ar = FakeAr::new();
        for name in ["blog", "notes"] {
            ar.push_image(
                &zcd_core::ports::RepositoryName {
                    project: project(),
                    location: "europe-west1".into(),
                    repository: "zcd-apps".into(),
                },
                zcd_core::ports::DockerImage {
                    package: name.into(),
                    digest: format!("sha256:{name}"),
                    tags: vec!["v1".into()],
                    size_bytes: 1,
                    uploaded_at: at(T0),
                },
            );
        }
        let secrets = FakeSecrets::new();
        let secret = SecretName {
            project: project(),
            secret: "blog-preview-htpasswd".into(),
        };
        block_on(secrets.create_secret(&secret, &app_labels("blog"))).expect("secret");
        block_on(secrets.add_version(&secret, &SecretValue::new("x"))).expect("version");
        let route = |path: &str, service: &str| Rewrite {
            pattern: UrlPattern::Glob(path.into()),
            target: RewriteTarget::Run {
                service_id: service.into(),
                region: "europe-west1".into(),
            },
        };
        let site = SiteId("zcd-home".into());
        let hosting = FakeHosting::new()
            .with_site(Site {
                id: site.clone(),
                project: project(),
                default_url: "https://zcd-home.web.app".into(),
            })
            .with_live_config(
                &site,
                HostingConfig {
                    rewrites: vec![route("/blog{,/**}", "blog"), route("/notes{,/**}", "notes")],
                    ..HostingConfig::default()
                },
            );
        // The provider `zcd ci` made for blog.
        let wif = FakeWorkloadIdentity::new();
        wif.insert_provider(WorkloadIdentityProvider {
            name: WorkloadIdentityProviderName {
                pool: WorkloadIdentityPoolName {
                    project: project(),
                    pool_id: "zcd-github".into(),
                },
                provider_id: "gh-blog".into(),
            },
            spec: OidcProviderSpec {
                display_name: "zcd blog".into(),
                description: String::new(),
                disabled: false,
                issuer_uri: GITHUB_OIDC_ISSUER.into(),
                allowed_audiences: Vec::new(),
                attribute_mapping: Default::default(),
                attribute_condition: Some("assertion.repository_id == '1'".into()),
            },
            state: WifState::Active,
        });
        DownApis {
            projects: Arc::new(FakeProjects::new().with_project(Project {
                id: project(),
                number: ProjectNumber(123_456_789_012),
                display_name: "zcd shared host".into(),
                labels: Labels::new(),
                state: ProjectState::Active,
                parent: None,
                etag: None,
            })),
            run: Arc::new(run),
            ar: Arc::new(ar),
            hosting: Arc::new(hosting),
            secrets: Arc::new(secrets),
            iam: Arc::new(FakeIam::new()),
            buckets: Arc::new(FakeBuckets::new()),
            wif: Arc::new(wif),
            asset: Arc::new(FakeAsset::new()),
            scheduler: Arc::new(zcd_testkit::FakeScheduler::new()),
            firestore: Arc::new(zcd_testkit::FakeFirestore::new()),
            compute: Arc::new(zcd_testkit::FakeCompute::new()),
            service_usage: Arc::new(zcd_testkit::FakeServiceUsage::new()),
            cloudsql: Arc::new(zcd_testkit::FakeCloudSql::new()),
            objects: Arc::new(zcd_testkit::FakeStateStore::new()),
            pause: Arc::new(NoPause),
            config_dir: None,
        }
    }

    fn repo() -> MemoryRepo {
        MemoryRepo::new("/work/blog")
            .with_file("zcd.toml", "name = \"blog\"\n")
            .with_file(
                WORKFLOW_PATH,
                "on:\n  push:\n    branches: [production]\n  # zcd:schedule:begin\n  \
                 schedule:\n    - cron: \"17 2 * * 3\"\n  # zcd:schedule:end\n",
            )
    }

    fn request() -> DownRequest {
        DownRequest {
            project: project(),
            app: "blog".into(),
            repo_required: false,
            delete_data: false,
        }
    }

    #[test]
    fn down_prints_the_plan_and_apply_reports_the_verified_result() {
        let apis = fakes();
        let repo = repo();
        let store = MemoryPlanStore::new();
        let out = block_on(plan(&apis, &request(), Some(&repo), &store, at(T0))).expect("plan");
        insta::assert_snapshot!("down_plan", out);
        assert_eq!(store.len(), 1);
        assert_eq!(repo.mutations(), 0);

        let id = out
            .lines()
            .find_map(|line| line.strip_prefix("apply it with: zcd apply "))
            .expect("plan id printed");
        let id = PlanId::parse(id).expect("plan id");
        let applied =
            block_on(apply(&apis, &store, &id, None, Some(&repo), at(T0 + 30))).expect("applied");
        insta::assert_snapshot!("down_applied", applied);
        assert!(store.is_empty());

        let again = block_on(plan(&apis, &request(), Some(&repo), &store, at(T0 + 60)))
            .expect("nothing left");
        insta::assert_snapshot!("down_nothing", again);
    }

    #[test]
    fn confirm_plans_and_applies_in_one_go() {
        let apis = fakes();
        let repo = repo();
        let store = MemoryPlanStore::new();
        let out = block_on(plan_and_apply(
            &apis,
            &request(),
            Some(&repo),
            &store,
            at(T0),
        ))
        .expect("applied");
        // Already applied: no invitation to apply it again (e2e/run.sh applies printed plans).
        assert!(!out.contains("apply it with: zcd apply "), "{out}");
        assert!(out.contains("applied at once (--confirm=blog)"), "{out}");
        assert!(
            out.contains("zcd down blog applied to zcd-home-4f2a1c: 7 step(s)"),
            "{out}"
        );
        assert!(store.is_empty());
    }

    #[test]
    fn down_deletes_the_saved_preview_password_of_that_app_and_project_only() {
        let config = tempfile::tempdir().expect("tempdir");
        let file = |project: &str, app: &str| {
            config
                .path()
                .join(format!("preview-{project}-{app}.password"))
        };
        for (project, app) in [
            (PROJECT, "blog"),
            (PROJECT, "notes"),
            ("zcd-other-1a2b3c", "blog"),
        ] {
            std::fs::write(file(project, app), "PWMARKER0123\n").expect("write");
        }
        let apis = DownApis {
            config_dir: Some(config.path().to_path_buf()),
            ..fakes()
        };
        let store = MemoryPlanStore::new();
        let out = block_on(plan_and_apply(
            &apis,
            &request(),
            Some(&repo()),
            &store,
            at(T0),
        ))
        .expect("applied");
        let deleted = file(PROJECT, "blog");
        assert!(
            out.contains(&format!(
                "deleted the saved preview password {}",
                deleted.display()
            )),
            "{out}"
        );
        assert!(!deleted.exists());
        assert!(
            file(PROJECT, "notes").exists(),
            "another app keeps its password"
        );
        assert!(
            file("zcd-other-1a2b3c", "blog").exists(),
            "another project keeps its password"
        );
        assert!(!out.contains("PWMARKER"), "{out}");

        // Nothing saved: nothing said.
        let apis = DownApis {
            config_dir: Some(config.path().to_path_buf()),
            ..fakes()
        };
        let out = block_on(plan_and_apply(
            &apis,
            &request(),
            Some(&repo()),
            &store,
            at(T0),
        ))
        .expect("applied again");
        assert!(!out.contains("saved preview password"), "{out}");
    }

    #[test]
    fn a_missing_repository_is_a_note_not_an_error() {
        let apis = fakes();
        let store = MemoryPlanStore::new();
        let out = block_on(plan(&apis, &request(), None, &store, at(T0))).expect("plan");
        assert!(
            out.contains("note: no repository of `blog` was given"),
            "{out}"
        );
        assert!(!out.contains("schedule block"), "{out}");
    }

    #[test]
    fn the_app_manifest_names_the_target_project() {
        let repo = MemoryRepo::new("/work/blog").with_file(
            "zcd.toml",
            "name = \"blog\"\nproject = \"zcd-e2e-0a1b2c\"\n",
        );
        let target = |app: &str| manifest_target(Some(&repo), app);
        assert_eq!(
            target("blog"),
            Ok(Some(ProjectId::parse("zcd-e2e-0a1b2c").expect("project")))
        );
        // Another app's manifest, or none: the shared host project is searched instead.
        assert_eq!(target("notes"), Ok(None));
        assert_eq!(manifest_target(None, "blog"), Ok(None));

        let bad = MemoryRepo::new("/work/blog")
            .with_file("zcd.toml", "name = \"blog\"\nproject = \"Not_A_Project\"\n");
        let err = manifest_target(Some(&bad), "blog").expect_err("invalid project");
        assert!(
            err.starts_with("zcd.toml of `blog` in /work/blog: "),
            "{err}"
        );
    }
}
