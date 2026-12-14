//! `zcd plan show <plan-id>`: a short summary of a stored plan.
//!
//! It reads only the local plan directory: no network call, nothing is executed and the store is
//! never written. A plan that `zcd apply` would refuse as unknown, modified or expired is refused
//! here too, with the same one-line message. The plugin's consent hook runs it to put the summary
//! into the permission prompt of `zcd apply <plan-id>`.
//!
//! The first line says what kind of plan it is and whether it is irreversible; the steps are the
//! lines the planning command printed, from the same describe functions, at most
//! [`SHOWN_STEPS`] of them.

use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zcd_core::domain::{DnsChange, is_address};
use zcd_core::ks_state::{HardStopMode, Timestamp};
use zcd_core::plan::{Plan, PlanBody, PlanId, PlanStore, check_lifetime, load_plan};
use zcd_core::reconcile::domain::{DomainAction, DomainStep};
use zcd_core::reconcile::down::DownChange;
use zcd_core::reconcile::graduate::Direction;
use zcd_core::reconcile::init::InitChange;
use zcd_core::reconcile::revive::money_text;

use crate::commands::down::CANNOT_RESTORE;

/// Steps listed one by one; the rest is only counted.
pub const SHOWN_STEPS: usize = 10;

/// `zcd plan show`; `Err` carries the one-line message for stderr.
pub fn show(id: &str, store: &dyn PlanStore, now: SystemTime) -> Result<String, String> {
    let id = PlanId::parse(id).map_err(|err| err.to_string())?;
    let plan = load_plan(store, &id).map_err(|err| err.to_string())?;
    check_lifetime(&id, &plan, now).map_err(|err| err.to_string())?;
    // The consent hook shows this text in the chat: no full e-mail or billing account ID, even
    // from a plan file an older zcd wrote.
    Ok(zcd_core::redact::text(&render(&id, &plan, now)))
}

/// The short form of a plan id: its first 8 and last 4 hex characters.
pub fn short_id(id: &PlanId) -> String {
    let hex = id.as_str();
    format!("{}…{}", &hex[..8], &hex[hex.len() - 4..])
}

/// What a plan does, in the words of the command that made it.
struct Outline {
    /// Upper-case kind, e.g. `DOWN`.
    kind: &'static str,
    /// Shown after the kind, e.g. `irreversible`.
    tag: Option<&'static str>,
    /// What the plan is about, e.g. `removes app blog`.
    what: String,
    /// Changes in the header (a revive plan also lists steps that change nothing).
    count: usize,
    /// `changes` or `steps`, as the planning command says.
    noun: &'static str,
    steps: Vec<String>,
    /// A line under the header that sums up the steps (a permission prompt may cut the list).
    summary: Option<String>,
    /// A warning line under the header.
    warning: Option<String>,
    /// More warning lines after it (a graduate plan may carry several).
    more_warnings: Vec<String>,
}

/// A step that changes where an existing A, AAAA or CNAME record points, or deletes it.
fn replaces_address(step: &DomainStep) -> bool {
    match step {
        DomainStep::Dns {
            change: DnsChange::Update { from, to, .. },
        } => is_address(&from.kind) && (from.kind != to.kind || from.content != to.content),
        DomainStep::Dns {
            change: DnsChange::Delete { record, .. },
        } => is_address(&record.kind),
        _ => false,
    }
}

fn outline(body: &PlanBody) -> Outline {
    let plain = |kind, what, noun, steps: Vec<String>| Outline {
        kind,
        tag: None,
        what,
        count: steps.len(),
        noun,
        steps,
        summary: None,
        warning: None,
        more_warnings: Vec::new(),
    };
    match body {
        PlanBody::RepoChanges(changes) => plain(
            "REPOSITORY CHANGES",
            format!("writes files in {}", changes.repository),
            "changes",
            changes
                .changes
                .iter()
                .map(|change| change.describe())
                .collect(),
        ),
        PlanBody::Init(spec) => {
            let state = if spec.project_number.is_some() {
                "existing"
            } else {
                "new"
            };
            let project = match &spec.isolated_app {
                Some(app) => format!("own project of app {app}"),
                None => "shared host project".to_owned(),
            };
            let steps = spec.changes.iter().map(|c| spec.describe(c)).collect();
            // The hard stop goes on with this plan: an existing state is switched, a new one is
            // created with it.
            let hard_stop = spec.changes.iter().any(|change| match change {
                InitChange::EnableHardStop => true,
                InitChange::CreateState => spec.hard_stop.mode == HardStopMode::On,
                _ => false,
            });
            Outline {
                tag: hard_stop.then_some("turns the hard stop on"),
                warning: hard_stop.then(|| {
                    "at 100 % of the budget the kill switch unlinks billing: every service of \
                     the project stops and data may be lost for good."
                        .to_owned()
                }),
                ..plain(
                    "INIT",
                    format!(
                        "{project} ({state}), region {}, billing account {}",
                        spec.region, spec.billing_account
                    ),
                    "changes",
                    steps,
                )
            }
        }
        PlanBody::Revive(spec) => {
            let what = match (spec.resume, spec.raise_budget) {
                (true, _) => "finishes an earlier revive".to_owned(),
                (false, Some(amount)) => format!(
                    "raises the budget to {} and reopens what the kill switch closed",
                    money_text(amount)
                ),
                (false, None) => {
                    "re-arms the budget and reopens what the kill switch closed".to_owned()
                }
            };
            let what = if spec.lift_spend_cap {
                format!("{what}; lifts Google's spend cap until the next billing month")
            } else {
                what
            };
            Outline {
                count: spec.changes.iter().filter(|c| c.is_change()).count(),
                ..plain(
                    "REVIVE",
                    what,
                    "changes",
                    spec.changes.iter().map(|c| spec.describe(c)).collect(),
                )
            }
        }
        PlanBody::Down(spec) => Outline {
            tag: Some("irreversible"),
            summary: down_summary(&spec.changes),
            warning: Some(
                if spec
                    .changes
                    .iter()
                    .any(|c| matches!(c, DownChange::DeleteDatabase { .. }))
                {
                    format!(
                        "{CANNOT_RESTORE} It also deletes the Firestore database with ALL its \
                         data (--delete-data)."
                    )
                } else if spec
                    .changes
                    .iter()
                    .any(|c| matches!(c, DownChange::DeleteDataDisk { .. }))
                {
                    format!(
                        "{CANNOT_RESTORE} It also deletes the Postgres data disk with ALL its \
                         data (--delete-data)."
                    )
                } else {
                    CANNOT_RESTORE.to_owned()
                },
            ),
            ..plain(
                "DOWN",
                format!("removes app {}", spec.app),
                "changes",
                spec.changes.iter().map(|c| spec.describe(c)).collect(),
            )
        },
        PlanBody::Deploy(spec) => {
            let services: Vec<String> = spec
                .variants
                .iter()
                .map(|variant| variant.service(&spec.manifest.name))
                .collect();
            plain(
                "DEPLOY",
                format!(
                    "first deploy of {} in {}, public once done",
                    services.join(" and "),
                    spec.region
                ),
                "steps",
                spec.steps(),
            )
        }
        PlanBody::Route(spec) => plain(
            "ROUTE",
            format!("Hosting site {}", spec.site),
            "changes",
            spec.steps(),
        ),
        PlanBody::Domain(spec) => Outline {
            // A plan that only creates the custom domain writes no DNS record.
            tag: spec
                .steps
                .iter()
                .any(|step| matches!(step, DomainStep::Dns { .. }))
                .then_some("changes DNS"),
            // Keyed on what the steps do, not on the flag: a `--cutover` plan that only creates
            // the custom domain replaces nothing.
            warning: if spec.action == DomainAction::Rollback {
                Some("puts the A, AAAA and CNAME records back from a backup.".to_owned())
            } else if spec.steps.iter().any(replaces_address) {
                Some("replaces the A, AAAA or CNAME records that point elsewhere today.".to_owned())
            } else {
                None
            },
            ..plain(
                "DOMAIN",
                match &spec.zone {
                    Some(zone) => format!(
                        "{} {}, Cloudflare zone {zone}",
                        spec.domain,
                        spec.action.flag()
                    ),
                    None => format!(
                        "{} on Hosting site {}, no Cloudflare call",
                        spec.domain,
                        spec.site.as_deref().unwrap_or("<none>")
                    ),
                },
                "steps",
                spec.steps.iter().map(|step| spec.describe(step)).collect(),
            )
        },
        PlanBody::NeonLink(spec) => plain(
            "NEON LINK",
            format!(
                "database secret {} of app {} from Neon project {} ({}), branch {}; the \
                 connection string is never shown",
                spec.secret, spec.app, spec.neon_project_name, spec.neon_project, spec.branch_name
            ),
            "changes",
            spec.changes.iter().map(|c| spec.describe(c)).collect(),
        ),
        PlanBody::FirestoreInit(spec) => Outline {
            tag: spec.location_warning().map(|_| "location is permanent"),
            warning: spec.outline_warning(),
            ..plain(
                "FIRESTORE INIT",
                format!(
                    "Firestore of app {}: database {} in {}, data access, security rules",
                    spec.app,
                    zcd_core::reconcile::firestore::DEFAULT_DATABASE,
                    spec.location
                ),
                "changes",
                spec.changes.iter().map(|c| spec.describe(c)).collect(),
            )
        },
        PlanBody::PostgresInit(spec) => Outline {
            tag: spec
                .creates_vm()
                .then_some("free only as the account's one e2-micro"),
            warning: spec.outline_warning(),
            ..plain(
                "POSTGRES INIT",
                format!(
                    "Postgres of app {} on the e2-micro VM {} ({}), its network, address, \
                     firewall rule and connection string; the password is never shown",
                    spec.app,
                    zcd_core::reconcile::postgres::vm_name(&spec.app),
                    zcd_core::reconcile::postgres::POSTGRES_ZONE
                ),
                "changes",
                spec.changes.iter().map(|c| spec.describe(c)).collect(),
            )
        },
        PlanBody::SecretRm(spec) => Outline {
            tag: Some("irreversible"),
            ..plain(
                "SECRET RM",
                if spec.deletes_bundle {
                    format!(
                        "deletes the bundle secret {} of app {} with its last key {}; its value \
                         cannot be restored",
                        spec.secret, spec.app, spec.name
                    )
                } else if spec.bundle {
                    format!(
                        "removes app secret {} from the bundle {} of app {}; its value cannot be \
                         restored",
                        spec.name, spec.secret, spec.app
                    )
                } else {
                    format!(
                        "deletes app secret {} ({}) of app {}; its value cannot be restored",
                        spec.name, spec.secret, spec.app
                    )
                },
                "changes",
                vec![spec.step()],
            )
        },
        PlanBody::Ci(spec) => plain(
            "CI",
            format!(
                "keyless deploys of app {} from GitHub {}",
                spec.target.app,
                spec.target.slug()
            ),
            "changes",
            spec.changes.iter().map(|c| spec.describe(c)).collect(),
        ),
        PlanBody::Graduate(spec) | PlanBody::Downgrade(spec) => Outline {
            warning: spec.warnings.first().cloned(),
            more_warnings: spec.warnings.iter().skip(1).cloned().collect(),
            ..plain(
                if spec.direction == Direction::Up {
                    "GRADUATE"
                } else {
                    "DOWNGRADE"
                },
                format!(
                    "stage {} of app {}, zero-cost project {}, paid project {}",
                    spec.stage, spec.app, spec.from_project, spec.to_project
                ),
                "steps",
                spec.steps.describe(),
            )
        },
    }
}

/// One line on what a down plan removes, by kind, so that a permission prompt that shows only
/// the first lines still says it. Steps that only prepare a deletion are left out.
fn down_summary(changes: &[DownChange]) -> Option<String> {
    let mut services = Vec::new();
    let (mut packages, mut secrets, mut jobs, mut accounts) = (0, 0, 0, 0);
    let mut network = 0;
    let mut data = Vec::new();
    let mut also: Vec<&'static str> = Vec::new();
    let also_once = |text: &'static str, list: &mut Vec<&'static str>| {
        if !list.contains(&text) {
            list.push(text);
        }
    };
    for change in changes {
        match change {
            DownChange::DeleteService { service } => {
                services.push(service.rsplit('/').next().unwrap_or(service).to_owned());
            }
            DownChange::DeleteDispatch => services.push("zcd-dispatch".to_owned()),
            DownChange::DeletePackage { .. } => packages += 1,
            DownChange::DeleteSecret { .. } => secrets += 1,
            DownChange::DeleteJob { .. } => jobs += 1,
            DownChange::DeleteServiceAccount { .. } => accounts += 1,
            DownChange::DeleteVm { instance, .. } => data.push(format!("database VM {instance}")),
            DownChange::DeleteDatabase { .. } => {
                data.push("the Firestore database with ALL its data".to_owned());
            }
            DownChange::DeleteDataDisk { disk, .. } => {
                data.push(format!("data disk {disk} with ALL its data"));
            }
            DownChange::DeleteAddress { .. }
            | DownChange::DeleteFirewall { .. }
            | DownChange::DeleteSubnet { .. }
            | DownChange::DeleteNetwork { .. } => network += 1,
            DownChange::RemoveRoutes { .. } => also_once("Hosting routes", &mut also),
            DownChange::RemoveWifMember { .. }
            | DownChange::RemoveServiceBinding { .. }
            | DownChange::DeleteProvider { .. } => also_once("CI access", &mut also),
            DownChange::RemoveSchedule { .. } => {
                also_once("the schedule in the workflow", &mut also);
            }
            _ => {}
        }
    }
    let counted = |count: usize, one: &str, many: &str| match count {
        0 => None,
        1 => Some(format!("1 {one}")),
        n => Some(format!("{n} {many}")),
    };
    let mut parts: Vec<String> = Vec::new();
    match services.len() {
        0 => {}
        1 => parts.push(format!("Cloud Run service {}", services[0])),
        _ => parts.push(format!("Cloud Run services {}", services.join(", "))),
    }
    parts.extend(counted(packages, "image package", "image packages"));
    parts.extend(counted(secrets, "secret", "secrets"));
    parts.extend(counted(jobs, "scheduler job", "scheduler jobs"));
    parts.extend(counted(accounts, "service account", "service accounts"));
    parts.extend(data);
    parts.extend(counted(network, "network resource", "network resources"));
    let mut line = String::new();
    if !parts.is_empty() {
        line = format!("deletes: {}", parts.join("; "));
    }
    if !also.is_empty() {
        if !line.is_empty() {
            line.push_str(". ");
        }
        let _ = write!(line, "removes: {}", also.join(", "));
    }
    (!line.is_empty()).then_some(line)
}

/// The summary of a loaded, unexpired plan.
pub fn render(id: &PlanId, plan: &Plan, now: SystemTime) -> String {
    let outline = outline(&plan.body);
    let mut out = String::new();
    let tag = outline
        .tag
        .map_or_else(String::new, |tag| format!(" ({tag})"));
    // Writing to a String cannot fail.
    let _ = writeln!(
        out,
        "{}{tag} in {}: {}, {} {}",
        outline.kind, plan.project, outline.what, outline.count, outline.noun
    );
    if let Some(summary) = &outline.summary {
        let _ = writeln!(out, "{summary}");
    }
    for warning in outline.warning.iter().chain(&outline.more_warnings) {
        let _ = writeln!(out, "warning: {warning}");
    }
    let now = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let at = |seconds: u64| Timestamp::from_system_time(UNIX_EPOCH + Duration::from_secs(seconds));
    let _ = writeln!(
        out,
        "plan {}, made {}, valid until {} ({} min left)",
        short_id(id),
        at(plan.created_at),
        at(plan.expires_at),
        plan.expires_at.saturating_sub(now).div_ceil(60)
    );
    for (index, step) in outline.steps.iter().take(SHOWN_STEPS).enumerate() {
        let _ = writeln!(out, "{:>4}. {step}", index + 1);
    }
    if outline.steps.len() > SHOWN_STEPS {
        let _ = writeln!(
            out,
            "      … and {} more",
            outline.steps.len() - SHOWN_STEPS
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use zcd_core::changes::{ChangeSet, FileChange, RepoPath};
    use zcd_core::plan::{PLAN_TTL_SECS, StateSnapshot, StoredPlan, store_plan};
    use zcd_core::ports::ProjectId;
    use zcd_core::reconcile::down::{DownChange, DownSpec, PolicyRef};
    use zcd_testkit::MemoryPlanStore;

    use super::*;

    const T0: u64 = 1_800_000_000;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn project() -> ProjectId {
        ProjectId::parse("zcd-e2e-0a1b2c").expect("project")
    }

    fn stored(store: &MemoryPlanStore, body: PlanBody) -> StoredPlan {
        let snapshot = StateSnapshot::of(&"observed").expect("snapshot");
        store_plan(&project(), body, snapshot, store, at(T0)).expect("stored")
    }

    fn down_body() -> PlanBody {
        let service = "projects/zcd-e2e-0a1b2c/locations/europe-west1/services/example-static";
        PlanBody::Down(Box::new(DownSpec {
            project: project(),
            app: "example-static".into(),
            repository: None,
            delete_data: false,
            changes: vec![
                DownChange::RemoveWifMember {
                    policy: PolicyRef::Project,
                    member: "principalSet://example/attribute.repo_target/Firsak/example:prod"
                        .into(),
                    roles: vec!["roles/run.viewer".into()],
                },
                DownChange::RemoveRoutes {
                    site: "zcd-e2e-0a1b2c".into(),
                    version: "sites/zcd-e2e-0a1b2c/versions/7".into(),
                    routes: vec!["glob /example-static{,/**} → Cloud Run example-static".into()],
                },
                DownChange::DeletePackage {
                    location: "europe-west1".into(),
                    repository: "zcd-apps".into(),
                    package: "example-static".into(),
                    versions: 2,
                },
                DownChange::DeleteService {
                    service: service.into(),
                },
            ],
        }))
    }

    fn repo_body(files: usize) -> PlanBody {
        PlanBody::RepoChanges(ChangeSet {
            repository: "/work/blog".into(),
            changes: (1..=files)
                .map(|n| FileChange {
                    path: RepoPath::parse(&format!("file-{n:02}.txt")).expect("path"),
                    before_sha256: (n % 2 == 0).then(|| "0".repeat(64)),
                    after: (n != 4).then(|| "new\n".to_owned()),
                    diff: String::new(),
                })
                .collect(),
        })
    }

    #[test]
    fn a_down_summary_names_what_goes_by_kind_and_skips_preparation() {
        let service = |name: &str| DownChange::DeleteService {
            service: format!("projects/p/locations/europe-west1/services/{name}"),
        };
        let changes = vec![
            DownChange::DeleteJob {
                job: "blog-1".into(),
            },
            DownChange::DeleteProvider {
                provider_id: "gh-blog".into(),
            },
            service("blog"),
            service("blog-preview"),
            DownChange::DeleteSecret {
                secret: "zcd-blog-preview".into(),
                versions: 2,
            },
            DownChange::DeleteSecret {
                secret: "zcd-blog-token".into(),
                versions: 1,
            },
            DownChange::DeleteDispatch,
            DownChange::DeleteServiceAccount {
                account_id: "zcd-dispatch".into(),
            },
            DownChange::DeleteDataDisk {
                zone: "us-central1-a".into(),
                disk: "blog-data".into(),
                size_gb: 10,
            },
            DownChange::KeepDataDisk {
                zone: "us-central1-a".into(),
                instance: "blog-db".into(),
                device: "data".into(),
            },
        ];
        assert_eq!(
            down_summary(&changes).as_deref(),
            Some(
                "deletes: Cloud Run services blog, blog-preview, zcd-dispatch; 2 secrets; \
                 1 scheduler job; 1 service account; data disk blog-data with ALL its data. \
                 removes: CI access"
            )
        );
        assert_eq!(down_summary(&[]), None);
    }

    #[test]
    fn plan_show_masks_a_persons_member_and_a_billing_account_from_the_plan_file() {
        // The plan file keeps full values (an older zcd wrote them into step texts too): what
        // the consent hook puts in the chat does not.
        let PlanBody::Down(mut spec) = down_body() else {
            panic!("down");
        };
        spec.changes.push(DownChange::RemoveDataAccess {
            member: "user:dev@example.com".into(),
            roles: vec!["roles/datastore.user".into()],
        });
        spec.app = "billing-000000-000000-000000".into();
        let store = MemoryPlanStore::new();
        let plan = stored(&store, PlanBody::Down(spec));
        let bytes = String::from_utf8(store.plan_bytes(&plan.id).expect("stored")).expect("utf-8");
        assert!(bytes.contains("user:dev@example.com"), "the file keeps it");
        let out = show(plan.id.as_str(), &store, at(T0 + 60)).expect("summary");
        assert!(out.contains("remove user:de…@example.com from"), "{out}");
        assert!(out.contains("billing-…-0000"), "{out}");
        assert!(!out.contains("dev@example.com"), "{out}");
        assert!(!out.contains("000000-000000-000000"), "{out}");
    }

    #[test]
    fn a_down_plan_says_it_is_irreversible_and_lists_its_steps() {
        let store = MemoryPlanStore::new();
        let plan = stored(&store, down_body());
        let before = store.plan_bytes(&plan.id);
        let out = show(plan.id.as_str(), &store, at(T0 + 125)).expect("summary");
        insta::assert_snapshot!("plan_show_down", out);
        assert_eq!(
            store.plan_bytes(&plan.id),
            before,
            "the store is not written"
        );
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn a_domain_plan_that_only_creates_the_custom_domain_is_no_dns_change() {
        use zcd_core::reconcile::domain::DomainSpec;
        let store = MemoryPlanStore::new();
        let plan = stored(
            &store,
            PlanBody::Domain(Box::new(DomainSpec {
                project: project(),
                domain: "blog.example.com".into(),
                site: Some("zcd-e2e-0a1b2c".into()),
                zone: None,
                action: DomainAction::Print,
                restores: None,
                steps: vec![DomainStep::CreateCustomDomain],
                held_back: Vec::new(),
            })),
        );
        let out = show(plan.id.as_str(), &store, at(T0 + 60)).expect("summary");
        let first = out.lines().next().expect("header");
        assert_eq!(
            first,
            "DOMAIN in zcd-e2e-0a1b2c: blog.example.com on Hosting site zcd-e2e-0a1b2c, no \
             Cloudflare call, 1 steps"
        );
        assert!(
            out.contains("1. create the custom domain blog.example.com on Hosting site"),
            "{out}"
        );
    }

    #[test]
    fn the_cutover_warning_follows_the_steps_not_the_flag() {
        use zcd_core::domain::RecordData;
        use zcd_core::reconcile::domain::DomainSpec;
        let spec = |steps: Vec<DomainStep>| {
            PlanBody::Domain(Box::new(DomainSpec {
                project: project(),
                domain: "example.com".into(),
                site: Some("zcd-e2e-0a1b2c".into()),
                zone: Some("z1".into()),
                action: DomainAction::Cutover,
                restores: None,
                steps,
                held_back: Vec::new(),
            }))
        };
        let record = |content: &str, proxied: bool| RecordData {
            name: "example.com".into(),
            kind: "A".into(),
            content: content.into(),
            ttl: 120,
            proxied,
        };
        let store = MemoryPlanStore::new();
        // A first --cutover on a new domain only creates the custom domain.
        let plan = stored(&store, spec(vec![DomainStep::CreateCustomDomain]));
        let out = show(plan.id.as_str(), &store, at(T0 + 60)).expect("summary");
        assert!(!out.contains("warning:"), "{out}");
        // Turning the proxy off on Firebase's own A record replaces nothing either.
        let plan = stored(
            &store,
            spec(vec![DomainStep::Dns {
                change: DnsChange::Update {
                    id: "rec-1".into(),
                    from: record("199.36.158.100", true),
                    to: record("199.36.158.100", false),
                },
            }]),
        );
        let out = show(plan.id.as_str(), &store, at(T0 + 60)).expect("summary");
        assert!(!out.contains("warning:"), "{out}");
        // Replacing the old host's A record does.
        let plan = stored(
            &store,
            spec(vec![DomainStep::Dns {
                change: DnsChange::Update {
                    id: "rec-1".into(),
                    from: record("192.0.2.10", true),
                    to: record("199.36.158.100", false),
                },
            }]),
        );
        let out = show(plan.id.as_str(), &store, at(T0 + 60)).expect("summary");
        assert!(
            out.contains("warning: replaces the A, AAAA or CNAME records that point elsewhere"),
            "{out}"
        );
    }

    #[test]
    fn a_secret_rm_plan_says_it_is_irreversible() {
        use zcd_core::reconcile::app_secrets::SecretRmSpec;
        let store = MemoryPlanStore::new();
        let plan = stored(
            &store,
            PlanBody::SecretRm(Box::new(SecretRmSpec {
                project: project(),
                app: "todo".into(),
                name: "API_KEY".into(),
                secret: "zcd-todo-API_KEY".into(),
                versions: 2,
                bundle: false,
                deletes_bundle: false,
            })),
        );
        let out = show(plan.id.as_str(), &store, at(T0 + 60)).expect("summary");
        assert!(out.starts_with("SECRET RM (irreversible)"), "{out}");
        assert!(
            out.contains("deletes app secret API_KEY (zcd-todo-API_KEY) of app todo"),
            "{out}"
        );
        assert!(out.contains("with all 2 version(s)"), "{out}");
    }

    #[test]
    fn a_graduate_plan_names_its_stage_and_both_projects() {
        use zcd_core::reconcile::graduate::{GraduateSpec, Stage, StageSteps, create};
        let store = MemoryPlanStore::new();
        let plan = stored(
            &store,
            PlanBody::Graduate(Box::new(GraduateSpec {
                app: "shop".into(),
                direction: Direction::Up,
                stage: Stage::Create,
                from_project: project(),
                to_project: ProjectId::parse("zcd-shop-9b8c7d").expect("project"),
                steps: StageSteps::Create(vec![create::Step::Mirrors]),
                cost_lines: Vec::new(),
                warnings: vec![
                    "billing account …0000 has 5 linked projects".into(),
                    "This app will share billing account …0000".into(),
                ],
            })),
        );
        let out = show(plan.id.as_str(), &store, at(T0 + 60)).expect("summary");
        assert!(
            out.starts_with(
                "GRADUATE in zcd-e2e-0a1b2c: stage create of app shop, zero-cost project \
                 zcd-e2e-0a1b2c, paid project zcd-shop-9b8c7d, 1 steps"
            ),
            "{out}"
        );
        // Every warning, not only the first: the shared billing account may come second.
        assert!(
            out.contains("warning: billing account …0000 has 5 linked projects"),
            "{out}"
        );
        assert!(
            out.contains("warning: This app will share billing account"),
            "{out}"
        );
        assert!(out.contains("mirror the ceiling settings"), "{out}");
    }

    #[test]
    fn a_long_plan_shows_the_first_steps_and_counts_the_rest() {
        let store = MemoryPlanStore::new();
        let plan = stored(&store, repo_body(13));
        let out = show(plan.id.as_str(), &store, at(T0)).expect("summary");
        insta::assert_snapshot!("plan_show_long", out);
        assert_eq!(out.lines().filter(|line| line.contains(". ")).count(), 10);
    }

    #[test]
    fn unknown_expired_and_modified_plans_are_refused_in_one_line() {
        let store = MemoryPlanStore::new();
        let plan = stored(&store, down_body());
        let refused = |id: &str, now: u64| {
            let err = show(id, &store, at(now)).expect_err("refused");
            assert_eq!(err.lines().count(), 1, "{err}");
            err
        };

        let err = refused("../../etc/passwd", T0);
        assert!(err.contains("is not a plan id"), "{err}");
        let err = refused(&"a".repeat(64), T0);
        assert!(err.contains("not found"), "{err}");
        let err = refused(plan.id.as_str(), T0 + PLAN_TTL_SECS);
        assert!(err.contains("expired"), "{err}");
        let err = refused(plan.id.as_str(), T0 - 3_600);
        assert!(err.contains("more than 60 s after now"), "{err}");

        let bytes = store.plan_bytes(&plan.id).expect("stored");
        let modified = String::from_utf8(bytes)
            .expect("utf-8")
            .replace("example-static", "other-app");
        store.tamper(&plan.id, modified.clone().into_bytes());
        let err = refused(plan.id.as_str(), T0);
        assert!(err.contains("unreadable or was modified"), "{err}");
        assert_eq!(
            store.plan_bytes(&plan.id),
            Some(modified.into_bytes()),
            "a refused plan stays as it is"
        );
    }

    #[test]
    fn short_ids_keep_the_first_eight_and_last_four_characters() {
        let id = PlanId::parse(&format!("f5bc94f6{}a6c4", "0".repeat(52))).expect("id");
        assert_eq!(short_id(&id), "f5bc94f6…a6c4");
    }
}
