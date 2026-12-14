//! Cloud Run rules: scaling and CPU, region, runtime service account, the kill-switch service,
//! direct run.app egress and cache headers of static apps.

use crate::inventory::{ServiceRole, service_role};
use crate::killswitch_image::KILLSWITCH_REGION;
use crate::ks_guard::KILLSWITCH_SERVICE;
use crate::manifest::{LABEL_PROJECT, Manifest, Recipe};
use crate::ports::{EnvValue, Ingress, ServiceAccountName, ServiceName, ServiceScaling};
use crate::preview::preview_service_name;
use crate::reconcile::init::ROLE_SA_USER;
use crate::reconcile::init::{DEFAULT_REGION, LABEL_REGION, SA_RUN, SA_RUN_PREVIEW};
use crate::reconcile::neon::{app_runtime_account, killswitch_member};
use crate::reconcile::postgres;
use crate::reconcile::schedule::is_dispatch;

use super::graduate::{guard_elsewhere, is_paid_app};
use super::snapshot::{Observed, ServiceView, Snapshot, StateObject};
use super::{Checked, Finding, MAX_INSTANCES, RuleId, Severity};

/// `service blog (europe-west1)`.
pub(super) fn resource(name: &ServiceName) -> String {
    format!("service {} ({})", name.service, name.region)
}

/// A finding about service `name`, tagged with it so a deploy of another service is not
/// stopped by it; the kill switch stays project-wide.
fn service_finding(
    rule: RuleId,
    name: &ServiceName,
    message: impl Into<String>,
    fix: impl Into<String>,
) -> Finding {
    let finding = Finding::new(rule, resource(name), message, fix);
    if is_killswitch(name) {
        finding
    } else {
        finding.about(&name.service)
    }
}

/// The kill-switch service: by name **and** region, so a look-alike elsewhere is an app.
pub(super) fn is_killswitch(name: &ServiceName) -> bool {
    name.service == KILLSWITCH_SERVICE && name.region == KILLSWITCH_REGION
}

/// A service of zcd itself, not an app: the kill switch, or `zcd-dispatch` of the scheduled
/// rebuilds (internal, its own runtime account, in the kill switch's region; `public-dispatch`
/// checks it).
pub(crate) fn is_system(name: &ServiceName) -> bool {
    is_killswitch(name) || is_dispatch(name)
}

/// The kill-switch service of the snapshot, if listed.
pub(super) fn killswitch(services: &[ServiceView]) -> Option<&ServiceView> {
    services
        .iter()
        .find(|view| is_killswitch(&view.service.name))
}

/// How to fix a setting of the template: `zcd init` owns the kill switch, `zcd ci` the dispatch
/// service, `zcd deploy` an app.
fn template_fix(name: &ServiceName, setting: &str) -> String {
    if is_killswitch(name) {
        format!("run `zcd init --project {}`", name.project)
    } else if is_dispatch(name) {
        dispatch_fix()
    } else {
        format!("set {setting} in [run] of zcd.toml, then run `zcd deploy`")
    }
}

/// `zcd ci` writes the dispatch service's template.
fn dispatch_fix() -> String {
    "run `zcd ci` in the repository of an app with scheduled rebuilds".to_owned()
}

/// The manifest when it describes `service` (the app itself or its `-preview`).
fn manifest_for<'a>(manifest: Option<&'a Manifest>, service: &str) -> Option<&'a Manifest> {
    manifest.filter(|manifest| {
        manifest.name == service || format!("{}-preview", manifest.name) == service
    })
}

/// [`RuleId::MinInstances`] for one template: any warm instance is billed around the clock.
fn min_instances_finding(name: &ServiceName, min: u32) -> Option<Finding> {
    (min > 0).then(|| {
        service_finding(
            RuleId::MinInstances,
            name,
            format!(
                "min-instances is {min}: {min} instance(s) stay warm and are billed around the \
                 clock"
            ),
            template_fix(name, "`min_instances = 0`"),
        )
    })
}

/// [`RuleId::MinInstances`] for the service-level scaling: the instances it keeps are billed
/// around the clock, whatever the revision template says.
fn service_scaling_finding(name: &ServiceName, scaling: &ServiceScaling) -> Option<Finding> {
    let kept = scaling.always_on();
    if kept == 0 {
        return None;
    }
    let message = if scaling.manual {
        format!(
            "service-level manual scaling runs {kept} instance(s) whatever the traffic: they are \
             billed around the clock"
        )
    } else {
        format!(
            "service-level min-instances is {kept}: {kept} instance(s) stay warm and are billed \
             around the clock, whatever the revision template says"
        )
    };
    let fix = if is_killswitch(name) {
        format!("run `zcd init --project {}`", name.project)
    } else if is_dispatch(name) {
        dispatch_fix()
    } else {
        "run `zcd deploy`: every deploy sets the service-level scaling back to automatic with no \
         instance kept"
            .to_owned()
    };
    Some(service_finding(RuleId::MinInstances, name, message, fix))
}

/// [`RuleId::MaxInstances`] for one template (`None`: not set, Cloud Run's 100).
fn max_instances_finding(name: &ServiceName, max: Option<u32>) -> Option<Finding> {
    let message = match max {
        Some(max) if max <= MAX_INSTANCES => return None,
        Some(max) => format!(
            "max-instances is {max}: a traffic spike can run {max} instances at once (zcd allows \
             {MAX_INSTANCES})"
        ),
        None => "max-instances is not set: Cloud Run then allows up to 100 instances".to_owned(),
    };
    Some(service_finding(
        RuleId::MaxInstances,
        name,
        message,
        template_fix(name, "`max_instances = 2` (or 1)"),
    ))
}

/// [`RuleId::Region`] for one service: outside the project region `home` only when a recipe of
/// `manifest` (when it describes the service) requires that region, or when `database_vm` (the
/// service's app has its database VM next to it, which only that recipe makes).
fn region_finding(
    name: &ServiceName,
    home: &str,
    manifest: Option<&Manifest>,
    database_vm: bool,
) -> Option<Finding> {
    if is_system(name) || name.region == home {
        return None;
    }
    let required = manifest_for(manifest, &name.service)
        .and_then(|manifest| manifest.recipe.required_region());
    if required == Some(name.region.as_str()) || database_vm {
        return None;
    }
    Some(service_finding(
        RuleId::Region,
        name,
        format!(
            "runs in {}, not in the project region {home}, and no recipe requires {}",
            name.region, name.region
        ),
        format!(
            "deploy it to {home} (`region = \"{home}\"` in zcd.toml, then `zcd deploy`) and \
             remove the old service with `zcd down`"
        ),
    ))
}

/// The money rules (min instances, max instances, region) for a revision `zcd deploy` is
/// about to create in service `name`, before anything is built or changed. `home` is the project
/// region (`zcd-region`, else the default). The same checks as the audit rules, on the planned
/// values instead of the live service.
pub fn planned_service_findings(
    name: &ServiceName,
    min_instances: u32,
    max_instances: u32,
    home: &str,
    manifest: &Manifest,
) -> Vec<Finding> {
    [
        min_instances_finding(name, min_instances),
        max_instances_finding(name, Some(max_instances)),
        region_finding(name, home, Some(manifest), false),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Instances kept by the revision template or by the service-level scaling. The app's service
/// in its paid project keeps its planned minimum there: `graduate-template-always-on` checks it.
pub(super) fn min_instances(snapshot: &Snapshot) -> Checked {
    let services = snapshot.services.get()?;
    Ok(services
        .iter()
        .filter(|view| !is_paid_app(snapshot, view))
        .flat_map(|view| {
            let name = &view.service.name;
            let template = view
                .template
                .as_ref()
                .and_then(|template| template.min_instances)
                .and_then(|min| min_instances_finding(name, min));
            [
                template,
                service_scaling_finding(name, &view.service.scaling),
            ]
        })
        .flatten()
        .collect())
}

/// The maximum of the app's service in its paid project is `[graduate]`'s, which its ceiling
/// bounds (`graduate-invariant`), not the zero-cost limit.
pub(super) fn max_instances(snapshot: &Snapshot) -> Checked {
    let services = snapshot.services.get()?;
    Ok(services
        .iter()
        .filter(|view| !is_paid_app(snapshot, view))
        .filter_map(|view| {
            let template = view.template.as_ref()?;
            max_instances_finding(&view.service.name, template.max_instances)
        })
        .collect())
}

pub(super) fn cpu_always_allocated(snapshot: &Snapshot) -> Checked {
    let services = snapshot.services.get()?;
    Ok(services
        .iter()
        .filter(|view| !is_paid_app(snapshot, view))
        .filter(|view| view.template.as_ref().and_then(|t| t.cpu_idle) == Some(false))
        .map(|view| {
            let name = &view.service.name;
            service_finding(
                RuleId::CpuAlwaysAllocated,
                name,
                "CPU is always allocated: instances are billed for CPU while idle",
                if is_killswitch(name) {
                    format!("run `zcd init --project {}`", name.project)
                } else if is_dispatch(name) {
                    dispatch_fix()
                } else {
                    format!(
                        "run `zcd deploy` (it always deploys request-based CPU), or `gcloud run \
                         services update {} --region {} --project {} --cpu-throttling`",
                        name.service, name.region, name.project
                    )
                },
            )
        })
        .collect())
}

pub(super) fn region(snapshot: &Snapshot) -> Checked {
    let services = snapshot.services.get()?;
    let project = snapshot.project_meta.get()?;
    let home = project
        .labels
        .get(LABEL_REGION)
        .map_or(DEFAULT_REGION, String::as_str);
    let manifest = snapshot.local.manifest.as_ref();
    // Without zcd.toml (an audit from elsewhere, the dashboard): an api-postgres-micro service
    // is recognised by its app's database VM in the VM's region.
    let database_vm = |view: &ServiceView| {
        let (Some(app), Observed::Ok(instances)) =
            (view.service.labels.get(LABEL_PROJECT), &snapshot.instances)
        else {
            return false;
        };
        view.service.name.region == postgres::POSTGRES_REGION
            && instances
                .iter()
                .any(|instance| postgres::vm_app(instance) == Some(app.as_str()))
    };
    let mut findings: Vec<Finding> = services
        .iter()
        .filter_map(|view| region_finding(&view.service.name, home, manifest, database_vm(view)))
        .collect();
    if let Some(manifest) = manifest
        && manifest
            .project
            .as_deref()
            .is_none_or(|id| id == snapshot.project.as_str())
        && let Some(region) = manifest.region.as_deref()
        && region != home
        && manifest.recipe.required_region() != Some(region)
    {
        findings.push(Finding::new(
            RuleId::Region,
            "zcd.toml",
            format!(
                "region = \"{region}\" differs from the project region {home}, and recipe {} \
                 does not require it",
                manifest.recipe
            ),
            format!("set `region = \"{home}\"` in zcd.toml (or remove the key)"),
        ));
    }
    Ok(findings)
}

/// A service that runs as its app's own account: the kill switch must be able to act as that
/// account (else a trip cannot close the service), and the account must be zcd's. Only read
/// with the full profile; without it nothing is said here.
fn own_account_finding(snapshot: &Snapshot, view: &ServiceView, own: &str) -> Option<Finding> {
    let Observed::Ok(accounts) = &snapshot.own_accounts else {
        return None;
    };
    let app = view.service.labels.get(LABEL_PROJECT)?;
    let entry = accounts.iter().find(|entry| entry.app == *app)?;
    let killswitch = killswitch_member(&snapshot.project);
    let problem = match &entry.account {
        None => "that account does not exist".to_owned(),
        Some(account) if !account.zcd => format!(
            "that account is not the one zcd made for {app} (display name \"{}\")",
            account.display_name
        ),
        Some(account) if !account.policy.has_member(ROLE_SA_USER, &killswitch) => {
            "the kill switch may not act as it".to_owned()
        }
        Some(_) => return None,
    };
    Some(service_finding(
        RuleId::RuntimeSa,
        &view.service.name,
        format!(
            "runs as its app's own account {own}, but {problem}: when the budget trips the kill \
             switch cannot close this service, which keeps serving and costing"
        ),
        format!(
            "run `zcd init` (it lets the kill switch act as {own} again), or `{}` in the \
             repository of {app}",
            own_account_command(snapshot, view, app)
        ),
    ))
}

/// The command that creates or repairs the own account of `app`: `zcd firestore init` for an
/// api-firestore app (its revision carries the Firestore database variable, or zcd.toml says
/// so), `zcd neon link` for an api-neon app, `zcd secret set` for any other app with app secrets
/// (its revision reads one, or zcd.toml lists `[secrets]`), else `zcd neon link`.
fn own_account_command(snapshot: &Snapshot, view: &ServiceView, app: &str) -> String {
    let env = view
        .template
        .as_ref()
        .map(|template| template.env.as_slice())
        .unwrap_or(&[]);
    let manifest = snapshot
        .local
        .manifest
        .as_ref()
        .filter(|manifest| manifest.name == app);
    let recipe = manifest.map(|manifest| manifest.recipe);
    let firestore = env
        .iter()
        .any(|var| var.name == crate::reconcile::firestore::ENV_DATABASE)
        || recipe == Some(crate::manifest::Recipe::ApiFirestore);
    if firestore {
        return "zcd firestore init".to_owned();
    }
    let reads_app_secret = env.iter().any(|var| {
        matches!(&var.value, EnvValue::Secret { secret, .. }
            if secret.secret.starts_with(&format!("zcd-{app}-"))
                && (var.name == crate::reconcile::app_secrets::BUNDLE_ENV
                    || secret.secret == format!("zcd-{app}-{}", var.name)))
    });
    let lists_secrets = manifest.is_some_and(|manifest| !manifest.secrets.is_empty());
    if recipe != Some(crate::manifest::Recipe::ApiNeon) && (reads_app_secret || lists_secrets) {
        return format!("zcd secret set {app} <NAME>");
    }
    "zcd neon link <neon-project-id>".to_owned()
}

pub(super) fn runtime_sa(snapshot: &Snapshot) -> Checked {
    let services = snapshot.services.get()?;
    let email = |account_id: &str| {
        ServiceAccountName {
            project: snapshot.project.clone(),
            account_id: account_id.to_owned(),
        }
        .email()
    };
    let (app, preview) = (email(SA_RUN), email(SA_RUN_PREVIEW));
    Ok(services
        .iter()
        .filter(|view| !is_system(&view.service.name))
        .filter_map(|view| {
            let template = view.template.as_ref()?;
            let actual = template.service_account.as_deref();
            let is_preview = service_role(&view.service) == ServiceRole::Preview;
            let expected = if is_preview { &preview } else { &app };
            if actual.is_some_and(|actual| actual.eq_ignore_ascii_case(expected)) {
                return None;
            }
            // The production service of an api-neon or api-firestore app runs as the app's own
            // account (only it holds the app's data access); that account is named after the
            // service's own app.
            let own = (!is_preview)
                .then(|| view.service.labels.get(LABEL_PROJECT))
                .flatten()
                .map(|owner| app_runtime_account(&snapshot.project, owner).email());
            if let (Some(actual), Some(own)) = (actual, own.as_deref())
                && actual.eq_ignore_ascii_case(own)
            {
                return own_account_finding(snapshot, view, own);
            }
            let name = &view.service.name;
            // A preview an older zcd deployed as `zcd-run`: the kill switch can still close it,
            // but preview code runs with production's identity until a person's deploy moves it.
            if is_preview && actual.is_some_and(|actual| actual.eq_ignore_ascii_case(&app)) {
                let mut finding = service_finding(
                    RuleId::RuntimeSa,
                    name,
                    format!(
                        "this preview runs as {app}, production's runtime account (an older zcd \
                         deployed it): its code has production's identity; previews run as \
                         {preview}"
                    ),
                    "run `zcd deploy --preview` once on your machine: it moves the preview to \
                     zcd-run-preview and its own image repository zcd-apps-preview",
                );
                finding.severity = Severity::Warning;
                return Some(finding);
            }
            Some(service_finding(
                RuleId::RuntimeSa,
                name,
                format!(
                    "runs as {}, not {expected}: the kill switch may act only on services that \
                     run as zcd-run (previews as zcd-run-preview, an api-neon or api-firestore \
                     app as its own zcd-run-<hash>) and cannot close this one",
                    actual.unwrap_or("the Compute Engine default service account")
                ),
                if is_preview {
                    "run `zcd deploy --preview` (it always sets serviceAccount = zcd-run-preview), \
                     or remove the service with `zcd down`"
                } else {
                    "run `zcd deploy` (it always sets serviceAccount = zcd-run), or remove the \
                     service with `zcd down`"
                },
            ))
        })
        .collect())
}

pub(super) fn kill_switch(snapshot: &Snapshot) -> Checked {
    let services = snapshot.services.get()?;
    let project = &snapshot.project;
    let init = format!("run `zcd init --project {project}`");
    let mut findings = Vec::new();
    let resource_name = format!("service {KILLSWITCH_SERVICE} ({KILLSWITCH_REGION})");
    match killswitch(services) {
        // A paid project whose guard runs in the project the app came from: `guard-down`.
        None if guard_elsewhere(snapshot) => {}
        None => findings.push(Finding::new(
            RuleId::KillSwitch,
            &resource_name,
            "the project has no kill switch: nothing stops spending when the budget is reached",
            init.clone(),
        )),
        Some(view) => {
            if view.service.ingress != Ingress::Internal {
                findings.push(Finding::new(
                    RuleId::KillSwitch,
                    &resource_name,
                    "the kill switch accepts traffic from the internet; it must be internal",
                    init.clone(),
                ));
            }
            if view.service.latest_ready_revision.is_none() {
                findings.push(Finding::new(
                    RuleId::KillSwitch,
                    &resource_name,
                    "the kill switch has no ready revision, so budget messages are not handled",
                    init.clone(),
                ));
            }
        }
    }
    // The state is checked only where it was read (not in the CI profile).
    match snapshot.state.ok() {
        Some(StateObject::Missing) => findings.push(Finding::new(
            RuleId::KillSwitch,
            "kill-switch state",
            "killswitch/state.json is missing: deploys refuse with exit 21 and the kill switch \
             has to rebuild it from labels",
            init,
        )),
        Some(StateObject::Corrupt(reason)) => findings.push(Finding::new(
            RuleId::KillSwitch,
            "kill-switch state",
            format!("killswitch/state.json is corrupt: {reason}"),
            "the kill switch moves it aside and rebuilds it with its next message; then run \
             `zcd doctor --repair-state --project <id>` (with the plugin, Claude Code asks first)",
        )),
        _ => {}
    }
    Ok(findings)
}

pub(super) fn egress_billed_region(snapshot: &Snapshot) -> Checked {
    let services = snapshot.services.get()?;
    let routes = snapshot.routes.get()?;
    Ok(services
        .iter()
        .filter(|view| {
            let name = &view.service.name;
            !is_system(name)
                && view.service.ingress == Ingress::All
                && !routes
                    .iter()
                    .any(|route| route.service_id == name.service && route.region == name.region)
        })
        .map(|view| {
            // An app's preview `<app>-preview` has a route of its own, on the preview site.
            let preview = view
                .service
                .labels
                .get(LABEL_PROJECT)
                .is_some_and(|app| preview_service_name(app) == view.service.name.service);
            service_finding(
                RuleId::EgressBilledRegion,
                &view.service.name,
                format!(
                    "public, but no Firebase Hosting rewrite on any site of the project targets \
                     it: visitors reach run.app directly, and that egress is billed in every \
                     region. Behind Hosting the Cloud Run to Hosting transfer is free in {}",
                    view.service.name.region
                ),
                if preview {
                    "run `zcd route --preview` (needs `[route]` and `[preview]` in zcd.toml) so \
                     the preview goes through the project's preview site"
                } else {
                    "add `[route]` to zcd.toml and run `zcd route` so traffic goes through \
                     Hosting"
                },
            )
        })
        .collect())
}

pub(super) fn cache_headers(snapshot: &Snapshot) -> Checked {
    let probe = snapshot.cache_probe.get()?;
    let header = probe.cache_control.as_deref().unwrap_or("");
    let directives: Vec<String> = header
        .split(',')
        .map(|directive| directive.trim().to_ascii_lowercase())
        .filter(|directive| !directive.is_empty())
        .collect();
    let public = directives.iter().any(|d| d == "public");
    let blocked = directives.iter().any(|d| d == "private" || d == "no-store");
    if public && !blocked {
        return Ok(Vec::new());
    }
    let shown = if header.is_empty() {
        "no Cache-Control header".to_owned()
    } else {
        format!("Cache-Control: {header}")
    };
    Ok(vec![Finding::new(
        RuleId::CacheHeaders,
        probe.url.clone(),
        format!(
            "{shown}: the Firebase CDN caches a Cloud Run response only with `public`, so every \
             view reaches Cloud Run (cold starts, Hosting quota)"
        ),
        "send `Cache-Control: public, max-age=300` for HTML from nginx (`add_header \
         Cache-Control \"public, max-age=300\";`)",
    )])
}

/// The manifest when it describes a static app; otherwise why not (rules and `observe` then
/// skip as not applicable).
pub(super) fn static_app(manifest: Option<&Manifest>) -> Result<&Manifest, String> {
    match manifest {
        None => Err("no zcd.toml in the working directory".to_owned()),
        Some(manifest) if manifest.recipe != Recipe::Static => {
            Err(format!("recipe {} is not static", manifest.recipe))
        }
        Some(manifest) => Ok(manifest),
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::*;
    use crate::audit::Observed;
    use crate::audit::snapshot::RoutedService;
    use crate::ports::SiteId;

    #[test]
    fn service_level_min_or_manual_instances_fail_the_min_instances_rule() {
        use crate::ports::ServiceScaling;
        let mut snapshot = clean();
        // Only a maximum at the service level keeps nothing running.
        app_view(&mut snapshot).service.scaling = ServiceScaling {
            max_instances: Some(3),
            ..ServiceScaling::default()
        };
        assert_pass(RuleId::MinInstances, &snapshot);
        for (scaling, needle) in [
            (
                ServiceScaling {
                    min_instances: 2,
                    ..ServiceScaling::default()
                },
                "service-level min-instances is 2",
            ),
            (
                ServiceScaling {
                    manual: true,
                    manual_instances: Some(1),
                    ..ServiceScaling::default()
                },
                "service-level manual scaling runs 1 instance(s)",
            ),
        ] {
            app_view(&mut snapshot).service.scaling = scaling;
            let findings = assert_findings(RuleId::MinInstances, &snapshot, 1);
            assert_eq!(findings[0].resource, "service blog (europe-west1)");
            assert!(findings[0].message.contains(needle), "{findings:?}");
            assert!(findings[0].fix.contains("run `zcd deploy`"), "{findings:?}");
            assert!(findings[0].about_other_service("blog-preview"));
        }
        // The template's own minimum is a second finding for the same service.
        app_template(&mut snapshot).min_instances = Some(1);
        assert_findings(RuleId::MinInstances, &snapshot, 2);
        // On the kill switch the fix is `zcd init`, and it stops every deploy.
        let mut snapshot = clean();
        killswitch_view(&mut snapshot).service.scaling = ServiceScaling {
            min_instances: 1,
            ..ServiceScaling::default()
        };
        let findings = assert_findings(RuleId::MinInstances, &snapshot, 1);
        assert!(
            findings[0].fix.contains("zcd init --project"),
            "{findings:?}"
        );
        assert!(!findings[0].about_other_service("blog"));
    }

    #[test]
    fn min_instances_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::MinInstances, &snapshot);
        app_template(&mut snapshot).min_instances = Some(1);
        let findings = assert_findings(RuleId::MinInstances, &snapshot, 1);
        assert_eq!(findings[0].resource, "service blog (europe-west1)");
        assert!(findings[0].fix.contains("min_instances = 0"));
        // About the app's service: the deploy of another service only shows it.
        assert!(!findings[0].about_other_service("blog"));
        assert!(findings[0].about_other_service("blog-preview"));
        // The kill switch is project-wide: it stops every deploy.
        let mut snapshot = clean();
        killswitch_view(&mut snapshot)
            .template
            .as_mut()
            .expect("template")
            .min_instances = Some(1);
        let findings = assert_findings(RuleId::MinInstances, &snapshot, 1);
        assert!(!findings[0].about_other_service("blog"));
    }

    #[test]
    fn max_instances_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::MaxInstances, &snapshot);
        app_template(&mut snapshot).max_instances = Some(3);
        assert_findings(RuleId::MaxInstances, &snapshot, 1);
        app_template(&mut snapshot).max_instances = None;
        let findings = assert_findings(RuleId::MaxInstances, &snapshot, 1);
        assert!(findings[0].message.contains("up to 100"));
    }

    #[test]
    fn cpu_always_allocated_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::CpuAlwaysAllocated, &snapshot);
        app_template(&mut snapshot).cpu_idle = None;
        assert_pass(RuleId::CpuAlwaysAllocated, &snapshot);
        app_template(&mut snapshot).cpu_idle = Some(false);
        assert_findings(RuleId::CpuAlwaysAllocated, &snapshot, 1);
    }

    #[test]
    fn region_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::Region, &snapshot);
        // An app in another region without a recipe reason.
        app_view(&mut snapshot).service.name.region = "us-central1".into();
        assert_findings(RuleId::Region, &snapshot, 1);
        // api-postgres-micro requires us-central1: justified.
        let mut manifest = static_manifest();
        manifest.recipe = Recipe::ApiPostgresMicro;
        manifest.route = None;
        snapshot.local.manifest = Some(manifest);
        assert_pass(RuleId::Region, &snapshot);
        // Without zcd.toml: the app's database VM in us-central1 justifies it too.
        snapshot.local.manifest = None;
        assert_findings(RuleId::Region, &snapshot, 1);
        let app = app_view(&mut snapshot)
            .service
            .labels
            .get(LABEL_PROJECT)
            .cloned()
            .expect("app label");
        let mut vm = crate::ports::Instance::bare(
            postgres::vm_instance(&snapshot.project, &app),
            crate::ports::InstanceStatus::Running,
        );
        vm.labels = postgres::vm_labels(&app);
        snapshot.instances = Observed::Ok(vec![vm.clone()]);
        assert_pass(RuleId::Region, &snapshot);
        // A VM of another app does not.
        vm.labels = postgres::vm_labels("other");
        snapshot.instances = Observed::Ok(vec![vm]);
        assert_findings(RuleId::Region, &snapshot, 1);
    }

    #[test]
    fn planned_values_get_the_same_money_rules_as_live_services() {
        let name = |region: &str| ServiceName {
            project: crate::ports::ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            region: region.into(),
            service: "blog".into(),
        };
        let manifest = static_manifest();
        assert!(
            planned_service_findings(&name("europe-west1"), 0, 2, "europe-west1", &manifest)
                .is_empty()
        );
        let rules: Vec<RuleId> =
            planned_service_findings(&name("us-central1"), 1, 3, "europe-west1", &manifest)
                .into_iter()
                .map(|finding| finding.rule)
                .collect();
        assert_eq!(
            rules,
            [RuleId::MinInstances, RuleId::MaxInstances, RuleId::Region]
        );
        // A recipe that requires a region may leave the project region.
        let mut postgres = static_manifest();
        postgres.recipe = Recipe::ApiPostgresMicro;
        assert!(
            planned_service_findings(&name("us-central1"), 0, 1, "europe-west1", &postgres)
                .is_empty()
        );
    }

    #[test]
    fn region_checks_the_manifest_against_the_project_label() {
        let mut snapshot = clean();
        let mut manifest = static_manifest();
        manifest.region = Some("asia-east1".into());
        snapshot.local.manifest = Some(manifest);
        let findings = assert_findings(RuleId::Region, &snapshot, 1);
        assert_eq!(findings[0].resource, "zcd.toml");
        // The project label sets the region the services must use.
        if let Observed::Ok(project) = &mut snapshot.project_meta {
            project
                .labels
                .insert(LABEL_REGION.into(), "asia-east1".into());
        }
        app_view(&mut snapshot).service.name.region = "asia-east1".into();
        assert_pass(RuleId::Region, &snapshot);
    }

    #[test]
    fn runtime_sa_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::RuntimeSa, &snapshot);
        app_template(&mut snapshot).service_account =
            Some("123-compute@developer.gserviceaccount.com".into());
        assert_findings(RuleId::RuntimeSa, &snapshot, 1);
        app_template(&mut snapshot).service_account = None;
        let findings = assert_findings(RuleId::RuntimeSa, &snapshot, 1);
        assert!(findings[0].message.contains("Compute Engine default"));

        // An app must not run as the previews' account.
        let mut snapshot = clean();
        app_template(&mut snapshot).service_account =
            Some("zcd-run-preview@zcd-home-4f2a1c.iam.gserviceaccount.com".into());
        let findings = assert_findings(RuleId::RuntimeSa, &snapshot, 1);
        assert_eq!(findings[0].severity, Severity::Error);
    }

    #[test]
    fn an_api_neon_app_runs_as_its_own_account_and_no_other_app_does() {
        let own = app_runtime_account(
            &crate::ports::ProjectId::parse("zcd-home-4f2a1c").expect("p"),
            "blog",
        );
        let mut snapshot = clean();
        app_template(&mut snapshot).service_account = Some(own.email());
        assert_pass(RuleId::RuntimeSa, &snapshot);

        // Another app's account is not this app's: an error, as for any foreign account.
        let other = app_runtime_account(
            &crate::ports::ProjectId::parse("zcd-home-4f2a1c").expect("p"),
            "shop",
        );
        app_template(&mut snapshot).service_account = Some(other.email());
        let findings = assert_findings(RuleId::RuntimeSa, &snapshot, 1);
        assert_eq!(findings[0].severity, Severity::Error);

        // A preview never runs as the app's own account.
        let mut snapshot = clean();
        with_preview(&mut snapshot, Some(&own.email()));
        let findings = assert_findings(RuleId::RuntimeSa, &snapshot, 1);
        assert_eq!(findings[0].service.as_deref(), Some("blog-preview"));
    }

    #[test]
    fn the_kill_switch_must_act_as_the_own_account_a_service_runs_as() {
        use crate::audit::{AppAccount, OwnAccount};
        use crate::ports::{IamPolicy, Principal};
        let project = crate::ports::ProjectId::parse("zcd-home-4f2a1c").expect("p");
        let own = app_runtime_account(&project, "blog");
        let ks = Principal(format!(
            "serviceAccount:zcd-killswitch@{project}.iam.gserviceaccount.com"
        ));
        let mut granted = IamPolicy::default();
        granted.add_member("roles/iam.serviceAccountUser", &ks);
        let with = |account: Option<AppAccount>| {
            let mut snapshot = clean();
            app_template(&mut snapshot).service_account = Some(own.email());
            snapshot.own_accounts = Observed::Ok(vec![OwnAccount {
                app: "blog".into(),
                account,
            }]);
            snapshot
        };
        let account = |policy: IamPolicy, zcd: bool| AppAccount {
            email: own.email(),
            display_name: if zcd { "zcd runtime of blog" } else { "other" }.into(),
            zcd,
            policy,
            ci: Vec::new(),
        };
        assert_pass(
            RuleId::RuntimeSa,
            &with(Some(account(granted.clone(), true))),
        );
        // Binding removed by hand (no database secret needed for this check): an error.
        let findings = assert_findings(
            RuleId::RuntimeSa,
            &with(Some(account(IamPolicy::default(), true))),
            1,
        );
        assert_eq!(findings[0].severity, Severity::Error);
        assert!(
            findings[0]
                .message
                .contains("the kill switch may not act as it"),
            "{}",
            findings[0].message
        );
        assert!(findings[0].fix.starts_with("run `zcd init`"));
        assert!(
            findings[0]
                .fix
                .contains("`zcd neon link <neon-project-id>`"),
            "{}",
            findings[0].fix
        );
        // An api-firestore revision (it carries the database variable): the Firestore setup.
        let mut firestore = with(Some(account(IamPolicy::default(), true)));
        app_template(&mut firestore).env.push(crate::ports::EnvVar {
            name: "FIRESTORE_DATABASE".into(),
            value: crate::ports::EnvValue::Literal("(default)".into()),
        });
        let fix = &assert_findings(RuleId::RuntimeSa, &firestore, 1)[0].fix;
        assert!(fix.contains("`zcd firestore init`"), "{fix}");
        // A static app that reads an app secret: `zcd secret set` recreates the account.
        let mut secrets = with(Some(account(IamPolicy::default(), true)));
        app_template(&mut secrets).env.push(crate::ports::EnvVar {
            name: "API_KEY".into(),
            value: crate::ports::EnvValue::Secret {
                secret: crate::ports::SecretName {
                    project: project.clone(),
                    secret: "zcd-blog-API_KEY".into(),
                },
                version: "1".into(),
            },
        });
        let fix = &assert_findings(RuleId::RuntimeSa, &secrets, 1)[0].fix;
        assert!(fix.contains("`zcd secret set blog <NAME>`"), "{fix}");
        // Gone, or not zcd's.
        assert!(
            assert_findings(RuleId::RuntimeSa, &with(None), 1)[0]
                .message
                .contains("does not exist")
        );
        assert!(
            assert_findings(RuleId::RuntimeSa, &with(Some(account(granted, false))), 1)[0]
                .message
                .contains("not the one zcd made")
        );
        // The CI profile cannot read it: nothing is said.
        let mut ci = with(None);
        ci.own_accounts = Observed::Denied("no IAM access".into());
        assert_pass(RuleId::RuntimeSa, &ci);
    }

    /// A copy of the app labelled as its preview `blog-preview`, running as `account`.
    fn with_preview(snapshot: &mut Snapshot, account: Option<&str>) {
        let mut preview = app_view(snapshot).clone();
        preview.service.name.service = "blog-preview".into();
        if let Some(template) = preview.template.as_mut() {
            template.service_account = account.map(str::to_owned);
        }
        if let Observed::Ok(services) = &mut snapshot.services {
            services.push(preview);
        }
    }

    #[test]
    fn previews_run_as_their_own_account() {
        let mut snapshot = clean();
        with_preview(
            &mut snapshot,
            Some("zcd-run-preview@zcd-home-4f2a1c.iam.gserviceaccount.com"),
        );
        assert_pass(RuleId::RuntimeSa, &snapshot);

        // A preview an older zcd deployed as zcd-run: closable, but with production's
        // identity. A warning that says how to move it.
        let mut snapshot = clean();
        with_preview(
            &mut snapshot,
            Some("zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com"),
        );
        let findings = assert_findings(RuleId::RuntimeSa, &snapshot, 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].service.as_deref(), Some("blog-preview"));
        assert!(findings[0].message.contains("production's runtime account"));
        assert!(
            findings[0].fix.contains("zcd deploy --preview"),
            "{}",
            findings[0].fix
        );

        // Any other account is an error, as for an app.
        let mut snapshot = clean();
        with_preview(&mut snapshot, None);
        let findings = assert_findings(RuleId::RuntimeSa, &snapshot, 1);
        assert_eq!(findings[0].severity, Severity::Error);
        assert!(findings[0].message.contains("not zcd-run-preview@"));

        // Only a service labelled for the app is its preview: a look-alike name is an app.
        let mut snapshot = clean();
        with_preview(
            &mut snapshot,
            Some("zcd-run-preview@zcd-home-4f2a1c.iam.gserviceaccount.com"),
        );
        if let Observed::Ok(services) = &mut snapshot.services {
            for view in services.iter_mut() {
                if view.service.name.service == "blog-preview" {
                    view.service.labels.clear();
                }
            }
        }
        let findings = assert_findings(RuleId::RuntimeSa, &snapshot, 1);
        assert_eq!(findings[0].severity, Severity::Error);
    }

    #[test]
    fn kill_switch_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::KillSwitch, &snapshot);
        killswitch_view(&mut snapshot).service.ingress = Ingress::All;
        assert_findings(RuleId::KillSwitch, &snapshot, 1);

        let mut snapshot = clean();
        if let Observed::Ok(services) = &mut snapshot.services {
            services.retain(|view| !is_killswitch(&view.service.name));
        }
        assert_findings(RuleId::KillSwitch, &snapshot, 1);

        let mut snapshot = clean();
        snapshot.state = Observed::Ok(StateObject::Missing);
        assert_findings(RuleId::KillSwitch, &snapshot, 1);
        snapshot.state = Observed::Ok(StateObject::Corrupt("not JSON".into()));
        assert_findings(RuleId::KillSwitch, &snapshot, 1);
        // In CI the state is not readable: only the service is checked.
        snapshot.state = Observed::Denied("CI".into());
        assert_pass(RuleId::KillSwitch, &snapshot);
    }

    #[test]
    fn egress_billed_region_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::EgressBilledRegion, &snapshot);
        snapshot.routes = Observed::Ok(vec![RoutedService {
            site: SiteId("other".into()),
            service_id: "other".into(),
            region: "europe-west1".into(),
        }]);
        assert_findings(RuleId::EgressBilledRegion, &snapshot, 1);
        // An internal service has no public egress.
        app_view(&mut snapshot).service.ingress = Ingress::Internal;
        assert_pass(RuleId::EgressBilledRegion, &snapshot);
    }

    #[test]
    fn cache_headers_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::CacheHeaders, &snapshot);
        for header in [
            None,
            Some("max-age=300"),
            Some("public, max-age=300, private"),
            Some("no-store"),
        ] {
            if let Observed::Ok(probe) = &mut snapshot.cache_probe {
                probe.cache_control = header.map(str::to_owned);
            }
            assert_findings(RuleId::CacheHeaders, &snapshot, 1);
        }
        if let Observed::Ok(probe) = &mut snapshot.cache_probe {
            probe.cache_control = Some("Public, Max-Age=300".into());
        }
        assert_pass(RuleId::CacheHeaders, &snapshot);
    }

    #[test]
    fn rules_skip_when_services_are_not_readable() {
        let mut snapshot = clean();
        snapshot.services = Observed::Denied("run.services.list".into());
        assert_skipped_perm(RuleId::MinInstances, &snapshot);
        snapshot.services = Observed::Failed("Cloud Run unavailable".into());
        assert_unknown(RuleId::MaxInstances, &snapshot);
    }

    #[test]
    fn static_app_requires_a_static_manifest() {
        assert!(static_app(None).is_err());
        let mut manifest = static_manifest();
        assert!(static_app(Some(&manifest)).is_ok());
        manifest.recipe = Recipe::ApiNeon;
        assert!(static_app(Some(&manifest)).is_err());
    }
}
