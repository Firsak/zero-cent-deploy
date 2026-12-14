//! `zcd route` and the route branch of
//! `zcd apply`.
//!
//! `zcd route` reads `zcd.toml` (`name`, `region`, `isolated`, `[route]`; with `--preview` also
//! `[preview]`) and only reads Google Cloud: it prints the plan with its id, or "0 changes".
//! `zcd apply <plan-id>` executes it.
//! `--rebuild` only plans too; `zcd apply` is asked about by the PreToolUse hook. The
//! reconciler lives in `zcd_core::reconcile::route`; this module wires the real adapters, the
//! manifest and the text.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use zcd_core::manifest::Manifest;
use zcd_core::plan::{PLAN_TTL_SECS, PlanId, PlanStore};
use zcd_core::ports::{HostingApi, PortError, ProjectId, ProjectsApi, RunApi, SiteId, StateStore};
use zcd_core::preview::PREVIEW_USER;
use zcd_core::reconcile::route::{
    RouteAction, RouteApplied, RouteError, RoutePlan, RoutePorts, RouteRequest, apply_route,
    plan_route,
};
use zcd_gcp::{
    CredentialsEnv, GcpClient, HostingRest, NetworkPolicy, ProjectsRest, RunRest, StorageRest,
    TokenChain,
};

/// Every adapter `zcd route` needs, owned.
pub struct RouteApis {
    pub projects: Arc<dyn ProjectsApi>,
    pub objects: Arc<dyn StateStore>,
    pub run: Arc<dyn RunApi>,
    pub hosting: Arc<dyn HostingApi>,
}

impl RouteApis {
    /// Borrowed view for the reconciler.
    pub fn ports(&self) -> RoutePorts<'_> {
        RoutePorts {
            projects: &*self.projects,
            objects: &*self.objects,
            run: &*self.run,
            hosting: &*self.hosting,
        }
    }
}

/// A client over the token chain that bills `project`.
pub fn project_client(
    network: NetworkPolicy,
    project: &ProjectId,
) -> Result<Arc<GcpClient>, PortError> {
    let tokens = Arc::new(TokenChain::default_chain(
        network,
        CredentialsEnv::from_env(),
    ));
    Ok(Arc::new(
        GcpClient::builder(tokens, project.clone())
            .network(network)
            .build()?,
    ))
}

/// Real adapters for `project`.
pub fn google_apis(network: NetworkPolicy, project: &ProjectId) -> Result<RouteApis, PortError> {
    let client = project_client(network, project)?;
    Ok(RouteApis {
        projects: Arc::new(ProjectsRest::new(client.clone())),
        objects: Arc::new(StorageRest::new(client.clone())),
        run: Arc::new(RunRest::new(client.clone())),
        hosting: Arc::new(HostingRest::new(client, project.clone())),
    })
}

/// Reads and validates `zcd.toml`.
pub fn load_manifest(path: &Path) -> Result<Manifest, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    Manifest::from_toml_str(&text).map_err(|err| format!("{}: {err}", path.display()))
}

/// The project: `--project`, else `project` of `zcd.toml`.
pub fn project_of(
    explicit: Option<ProjectId>,
    manifest: Option<&Manifest>,
) -> Result<ProjectId, String> {
    if let Some(project) = explicit {
        return Ok(project);
    }
    match manifest.and_then(|m| m.project.as_deref()) {
        Some(id) => ProjectId::parse(id).map_err(|err| err.to_string()),
        None => Err(
            "no project: pass --project or set `project` in zcd.toml (zcd init prints it)".into(),
        ),
    }
}

/// Command-line options of `zcd route`.
#[derive(Debug, Clone, Default)]
pub struct RouteOptions {
    pub project: Option<ProjectId>,
    pub site: Option<String>,
    pub remove: bool,
    pub rebuild: bool,
    /// `--preview`: the rule of `<name>-preview` on the preview site.
    pub preview: bool,
}

/// The request for `options` and the manifest (`--rebuild` needs no manifest).
pub fn request(
    manifest: Result<Manifest, String>,
    options: RouteOptions,
) -> Result<RouteRequest, String> {
    let site = options.site.map(SiteId);
    if options.rebuild {
        let project = project_of(options.project, manifest.as_ref().ok())?;
        return Ok(RouteRequest {
            project,
            site,
            domain: None,
            preview: false,
            action: RouteAction::Rebuild,
        });
    }
    let manifest = manifest?;
    let route = manifest
        .route
        .clone()
        .ok_or_else(|| "zcd.toml has no [route] section (domain and path)".to_owned())?;
    // The preview takes the path of [route] and the domain of [preview].
    let domain = if options.preview {
        let preview = manifest.preview.as_ref().ok_or_else(|| {
            format!(
                "zcd.toml has no [preview] table: `zcd route --preview` routes {}-preview, the \
                 preview service `zcd deploy --preview` deploys from [preview].branch",
                manifest.name
            )
        })?;
        preview.domain.clone()
    } else {
        Some(route.domain)
    };
    let project = project_of(options.project, Some(&manifest))?;
    let action = if options.remove {
        RouteAction::Remove { app: manifest.name }
    } else {
        RouteAction::Set {
            app: manifest.name.clone(),
            region: manifest.region.clone(),
            path: route.path,
            isolated: manifest.isolated,
        }
    };
    Ok(RouteRequest {
        project,
        site,
        domain,
        preview: options.preview,
        action,
    })
}

/// Text of a route plan, or of "0 changes".
pub fn render_plan(plan: &RoutePlan) -> String {
    let mut out = String::new();
    match plan {
        RoutePlan::Nothing {
            project,
            site,
            reason,
        } => {
            let _ = writeln!(
                out,
                "zcd route: 0 changes: {reason} (project {project}, site {}).",
                site.id.0
            );
        }
        RoutePlan::Planned {
            spec,
            site,
            rewrites,
            url,
            notes,
            stored,
        } => {
            // Writing to a String cannot fail.
            let _ = writeln!(
                out,
                "zcd route: project {}, site {} ({}; {})\n",
                spec.project, site.id.0, site.default_url, site.how
            );
            let steps = spec.steps();
            let _ = writeln!(out, "{} changes:", steps.len());
            for (index, step) in steps.iter().enumerate() {
                let _ = writeln!(out, "{:>4}. {step}", index + 1);
            }
            let _ = writeln!(out, "\nrewrites after the change (first match wins):");
            if rewrites.is_empty() {
                let _ = writeln!(out, "      (none)");
            }
            for (index, rule) in rewrites.iter().enumerate() {
                let _ = writeln!(out, "{:>4}. {rule}", index + 1);
            }
            for note in notes {
                let _ = writeln!(out, "\nnote: {note}");
            }
            match url {
                Some(url) if spec.preview => {
                    let _ = writeln!(
                        out,
                        "\nonce applied, the preview answers at {url} (basic auth, user \
                         {PREVIEW_USER})"
                    );
                }
                Some(url) => {
                    let _ = writeln!(out, "\nonce applied, the app answers at {url}");
                }
                None => {}
            }
            let _ = write!(
                out,
                "\nplan {} (valid {} min)\napply it with: zcd apply {}\n",
                stored.id,
                PLAN_TTL_SECS / 60,
                stored.id
            );
        }
    }
    out
}

/// Text after a successful apply.
pub fn render_applied(applied: &RouteApplied) -> String {
    let mut out = String::new();
    for (index, line) in applied.done.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. done: {line}", index + 1);
    }
    for line in &applied.warnings {
        let _ = writeln!(out, "      warning: {line}");
    }
    let _ = write!(
        out,
        "\nzcd route applied to site {} of {}",
        applied.site.0, applied.project
    );
    match &applied.url {
        Some(url) => {
            let _ = writeln!(out, ": {url}");
        }
        None => {
            let _ = writeln!(out, ".");
        }
    }
    out
}

/// `zcd route`: plans and prints. Read-only towards Google Cloud.
pub async fn plan(
    apis: &RouteApis,
    request: &RouteRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, RouteError> {
    let plan = plan_route(apis.ports(), request, store, now).await?;
    Ok(render_plan(&plan))
}

/// The route branch of `zcd apply <plan-id>`.
pub async fn apply(
    apis: &RouteApis,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<String, RouteError> {
    let applied = apply_route(apis.ports(), store, id, target, now).await?;
    Ok(render_applied(&applied))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use zcd_core::ks_guard::EXIT_TRIPPED;
    use zcd_core::ks_state::state_object;
    use zcd_core::ports::{
        HostingConfig, Ingress, Labels, Project, ProjectNumber, ProjectState, Rewrite,
        RewriteTarget, Service, ServiceName, Site, UrlPattern,
    };
    use zcd_testkit::{
        FakeHosting, FakeProjects, FakeRun, FakeStateStore, MemoryPlanStore, block_on,
    };

    use super::*;

    const PROJECT: &str = "zcd-home-4f2a1c";
    const NUMBER: u64 = 123_456_789_012;
    const T0: u64 = 1_795_199_400;
    const FRESH: &[u8] = include_bytes!("../../../../killswitch/tests/fixtures/state/fresh.json");
    const TRIPPED50: &[u8] =
        include_bytes!("../../../../killswitch/tests/fixtures/state/tripped50.json");

    const MANIFEST: &str = r#"
schema = 1
name = "blog"
recipe = "static"
project = "zcd-home-4f2a1c"
region = "europe-west1"

[route]
domain = "example.com"
path = "/blog"
"#;

    fn project() -> ProjectId {
        ProjectId::parse(PROJECT).expect("project")
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn fakes(state: &[u8]) -> RouteApis {
        let objects = FakeStateStore::new();
        objects.put(&state_object(ProjectNumber(NUMBER)), state);
        let site = SiteId(PROJECT.into());
        let hosting = FakeHosting::new()
            .with_site(Site {
                id: site.clone(),
                project: project(),
                default_url: format!("https://{PROJECT}.web.app"),
            })
            .with_live_config(
                &site,
                HostingConfig {
                    rewrites: vec![Rewrite {
                        pattern: UrlPattern::Glob("/my-blog{,/**}".into()),
                        target: RewriteTarget::Run {
                            service_id: "my-blog".into(),
                            region: "europe-west1".into(),
                        },
                    }],
                    ..HostingConfig::default()
                },
            );
        RouteApis {
            projects: Arc::new(FakeProjects::new().with_project(Project {
                id: project(),
                number: ProjectNumber(NUMBER),
                display_name: "zcd shared host".into(),
                labels: Labels::new(),
                state: ProjectState::Active,
                parent: None,
                etag: None,
            })),
            objects: Arc::new(objects),
            run: Arc::new(FakeRun::new().with_service(Service {
                name: ServiceName {
                    project: project(),
                    region: "europe-west1".into(),
                    service: "blog".into(),
                },
                ingress: Ingress::All,
                labels: Labels::new(),
                uri: None,
                latest_ready_revision: None,
                scaling: Default::default(),
                traffic: Vec::new(),
                image: None,
                sidecars: Vec::new(),
                unexpected_containers: Vec::new(),
            })),
            hosting: Arc::new(hosting),
        }
    }

    fn manifest() -> Result<Manifest, String> {
        Manifest::from_toml_str(MANIFEST).map_err(|err| err.to_string())
    }

    #[test]
    fn route_prints_the_plan_then_apply_releases_it() {
        let apis = fakes(FRESH);
        let store = MemoryPlanStore::new();
        let request = request(manifest(), RouteOptions::default()).expect("request");
        let out = block_on(plan(&apis, &request, &store, at(T0))).expect("plan");
        insta::assert_snapshot!("route_plan", out);
        let id = out
            .lines()
            .find_map(|line| line.strip_prefix("apply it with: zcd apply "))
            .expect("plan id printed");
        let id = PlanId::parse(id).expect("plan id");
        let applied = block_on(apply(&apis, &store, &id, None, at(T0 + 30))).expect("apply");
        insta::assert_snapshot!("route_applied", applied);
        let again = block_on(plan(&apis, &request, &store, at(T0 + 60))).expect("plan");
        assert!(again.starts_with("zcd route: 0 changes"), "{again}");
    }

    #[test]
    fn a_tripped_kill_switch_exits_20() {
        let apis = fakes(TRIPPED50);
        let store = MemoryPlanStore::new();
        let request = request(manifest(), RouteOptions::default()).expect("request");
        let err = block_on(plan(&apis, &request, &store, at(T0))).expect_err("refused");
        assert_eq!(err.exit_code(), EXIT_TRIPPED);
        assert!(store.is_empty());
    }

    #[test]
    fn requests_come_from_the_manifest() {
        let rebuild = request(
            Err("no zcd.toml".into()),
            RouteOptions {
                project: Some(project()),
                rebuild: true,
                ..RouteOptions::default()
            },
        )
        .expect("rebuild needs no manifest");
        assert_eq!(rebuild.action, RouteAction::Rebuild);

        let remove = request(
            manifest(),
            RouteOptions {
                remove: true,
                ..RouteOptions::default()
            },
        )
        .expect("remove");
        assert_eq!(remove.action, RouteAction::Remove { app: "blog".into() });
        assert_eq!(remove.domain.as_deref(), Some("example.com"));

        let no_route = Manifest::from_toml_str(
            "schema = 1\nname = \"blog\"\nrecipe = \"static\"\nproject = \"zcd-home-4f2a1c\"\n",
        )
        .map_err(|err| err.to_string());
        let err = request(no_route, RouteOptions::default()).expect_err("no [route]");
        assert!(err.contains("[route]"), "{err}");
    }

    #[test]
    fn without_a_project_the_error_says_where_to_set_it() {
        // `zcd init` never writes zcd.toml: the fix is the manifest's `project` or `--project`.
        let manifest = Manifest::from_toml_str(
            "schema = 1\nname = \"blog\"\nrecipe = \"static\"\n\n[route]\ndomain = \"example.com\"\npath = \"/blog\"\n",
        )
        .expect("manifest without project");
        let err = project_of(None, Some(&manifest)).expect_err("no project");
        assert_eq!(
            err,
            "no project: pass --project or set `project` in zcd.toml (zcd init prints it)"
        );
        let err = request(Ok(manifest), RouteOptions::default()).expect_err("no project");
        assert!(err.contains("set `project` in zcd.toml"), "{err}");
        assert_eq!(
            project_of(Some(project()), None).expect("--project alone"),
            project()
        );
    }

    const PREVIEW_MANIFEST: &str = r#"
schema = 1
name = "blog"
recipe = "static"
project = "zcd-home-4f2a1c"
region = "europe-west1"

[route]
domain = "example.com"
path = "/blog"

[preview]
branch = "main"
"#;

    fn preview_options() -> RouteOptions {
        RouteOptions {
            preview: true,
            ..RouteOptions::default()
        }
    }

    #[test]
    fn preview_requests_need_a_preview_table_and_take_its_domain() {
        // No [preview]: refused before reading anything, with the command that deploys it.
        let err = request(manifest(), preview_options()).expect_err("no [preview]");
        assert!(err.contains("no [preview] table"), "{err}");
        assert!(err.contains("`zcd deploy --preview`"), "{err}");

        let preview = Manifest::from_toml_str(PREVIEW_MANIFEST).map_err(|err| err.to_string());
        let set = request(preview.clone(), preview_options()).expect("request");
        assert!(set.preview);
        // The path of [route], never the production domain.
        assert_eq!(set.domain, None);
        assert_eq!(
            set.action,
            RouteAction::Set {
                app: "blog".into(),
                region: Some("europe-west1".into()),
                path: "/blog".into(),
                isolated: false,
            }
        );
        let with_domain = Manifest::from_toml_str(&format!(
            "{PREVIEW_MANIFEST}domain = \"preview.example.com\"\n"
        ))
        .map_err(|err| err.to_string());
        let set = request(with_domain, preview_options()).expect("request");
        assert_eq!(set.domain.as_deref(), Some("preview.example.com"));

        let remove = request(
            preview,
            RouteOptions {
                remove: true,
                ..preview_options()
            },
        )
        .expect("remove");
        assert!(remove.preview);
        assert_eq!(remove.action, RouteAction::Remove { app: "blog".into() });
    }

    #[test]
    fn route_preview_prints_the_plan_for_the_preview_site() {
        let apis = fakes(FRESH);
        let store = MemoryPlanStore::new();
        // `zcd deploy --preview` ran: blog-preview exists next to blog.
        let run = FakeRun::new()
            .with_service(Service {
                name: ServiceName {
                    project: project(),
                    region: "europe-west1".into(),
                    service: "blog".into(),
                },
                ingress: Ingress::All,
                labels: Labels::new(),
                uri: None,
                latest_ready_revision: None,
                scaling: Default::default(),
                traffic: Vec::new(),
                image: None,
                sidecars: Vec::new(),
                unexpected_containers: Vec::new(),
            })
            .with_service(Service {
                name: ServiceName {
                    project: project(),
                    region: "europe-west1".into(),
                    service: "blog-preview".into(),
                },
                ingress: Ingress::All,
                labels: Labels::new(),
                uri: None,
                latest_ready_revision: None,
                scaling: Default::default(),
                traffic: Vec::new(),
                image: None,
                sidecars: Vec::new(),
                unexpected_containers: Vec::new(),
            });
        let apis = RouteApis {
            run: Arc::new(run),
            ..apis
        };
        let manifest = Manifest::from_toml_str(PREVIEW_MANIFEST).map_err(|err| err.to_string());
        let request = request(manifest, preview_options()).expect("request");
        let out = block_on(plan(&apis, &request, &store, at(T0))).expect("plan");
        insta::assert_snapshot!("route_preview_plan", out);
        let id = out
            .lines()
            .find_map(|line| line.strip_prefix("apply it with: zcd apply "))
            .expect("plan id printed");
        let id = PlanId::parse(id).expect("plan id");
        let applied = block_on(apply(&apis, &store, &id, None, at(T0 + 30))).expect("apply");
        assert!(
            applied.contains("done: created site zcd-home-4f2a1c-preview"),
            "{applied}"
        );
        assert!(
            applied.ends_with(
                "zcd route applied to site zcd-home-4f2a1c-preview of zcd-home-4f2a1c: \
                 https://zcd-home-4f2a1c-preview.web.app/blog/\n"
            ),
            "{applied}"
        );
        let again = block_on(plan(&apis, &request, &store, at(T0 + 60))).expect("plan");
        assert!(again.starts_with("zcd route: 0 changes"), "{again}");
    }
}
