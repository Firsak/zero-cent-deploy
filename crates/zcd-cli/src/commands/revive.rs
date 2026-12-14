//! `zcd revive` and the revive branch of
//! `zcd apply`.
//!
//! `zcd revive` only reads Google Cloud: it prints the plan with its id, or "nothing to revive".
//! `zcd apply <plan-id>` executes it; the PreToolUse hook asks the human before that runs.
//! The reconciler lives in `zcd_core::reconcile::revive`; this module wires the real
//! adapters and renders the text.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::SystemTime;

use zcd_core::plan::{PLAN_TTL_SECS, PlanId, PlanStore};
use zcd_core::ports::{
    BillingApi, BudgetsApi, ComputeApi, HostingApi, PortError, ProjectId, ProjectsApi, RunApi,
    StateStore,
};
use zcd_core::reconcile::Pause;
use zcd_core::reconcile::init::QuotaScope;
use zcd_core::reconcile::revive::{
    ReviveApplied, ReviveChange, ReviveError, RevivePlan, RevivePorts, ReviveRequest, apply_revive,
    plan_revive,
};
use zcd_gcp::{
    BillingRest, BudgetsRest, ComputeRest, HostingRest, NetworkPolicy, ProjectsRest, RunRest,
    StorageRest,
};

use crate::commands::init::{ClientQuota, bootstrap_client};
use crate::pause::TokioPause;

/// Every adapter `zcd revive` needs, owned.
pub struct ReviveApis {
    pub projects: Arc<dyn ProjectsApi>,
    pub billing: Arc<dyn BillingApi>,
    pub budgets: Arc<dyn BudgetsApi>,
    pub objects: Arc<dyn StateStore>,
    pub run: Arc<dyn RunApi>,
    pub hosting: Arc<dyn HostingApi>,
    pub compute: Arc<dyn ComputeApi>,
    pub quota: Arc<dyn QuotaScope>,
    pub pause: Arc<dyn Pause>,
}

impl ReviveApis {
    /// Borrowed view for the reconciler.
    pub fn ports(&self) -> RevivePorts<'_> {
        RevivePorts {
            projects: &*self.projects,
            billing: &*self.billing,
            budgets: &*self.budgets,
            objects: &*self.objects,
            run: &*self.run,
            hosting: &*self.hosting,
            compute: &*self.compute,
            quota: &*self.quota,
            pause: &*self.pause,
        }
    }
}

/// Real adapters over one client. It starts without a quota project; the reconciler makes
/// `project` the quota project once its billing is linked.
pub fn google_apis(network: NetworkPolicy, project: &ProjectId) -> Result<ReviveApis, PortError> {
    let (_, client) = bootstrap_client(network)?;
    Ok(ReviveApis {
        projects: Arc::new(ProjectsRest::new(client.clone())),
        billing: Arc::new(BillingRest::new(client.clone())),
        budgets: Arc::new(BudgetsRest::new(client.clone())),
        objects: Arc::new(StorageRest::new(client.clone())),
        run: Arc::new(RunRest::new(client.clone())),
        hosting: Arc::new(HostingRest::new(client.clone(), project.clone())),
        compute: Arc::new(ComputeRest::new(client.clone())?),
        quota: Arc::new(ClientQuota(client)),
        pause: Arc::new(TokioPause),
    })
}

/// Text of a revive plan, or of "nothing to revive".
/// Heading of the items an earlier degraded episode closed and this revive leaves closed.
fn earlier_heading(project: &ProjectId) -> String {
    format!(
        "closed by an earlier degraded episode, left closed (they keep their labels; \
         `zcd revive --project {project} --restore-earlier-episodes` restores them):"
    )
}

pub fn render_plan(plan: &RevivePlan) -> String {
    let mut out = String::new();
    let (spec, notes, stored) = match plan {
        RevivePlan::Nothing {
            project,
            left_closed,
        } => {
            let _ = writeln!(
                out,
                "zcd revive: nothing to revive: the kill switch of {project} is not tripped and \
                 no earlier revive is unfinished."
            );
            if !left_closed.is_empty() {
                let _ = writeln!(out, "\n{}", earlier_heading(project));
                for item in left_closed {
                    let _ = writeln!(out, "  - {item}");
                }
            }
            return out;
        }
        RevivePlan::Planned {
            spec,
            notes,
            stored,
        } => (spec, notes, stored),
    };
    let status = match (spec.trip_level, spec.resume) {
        (None, _) => "kill-switch state readable only after billing is linked".to_owned(),
        (Some(_), true) => "an earlier revive is unfinished".to_owned(),
        (Some(zcd_core::ks_state::TripLevel::L0), false) => "kill switch not tripped".to_owned(),
        (Some(level), false) => format!("kill switch tripped at {} %", level.as_u8()),
    };
    let mode = match (spec.resume, spec.raise_budget) {
        (true, _) => "resume (no new ack)".to_owned(),
        (false, Some(amount)) => format!(
            "raise_budget to {}",
            zcd_core::reconcile::revive::money_text(amount)
        ),
        (false, None) => "rearm (default)".to_owned(),
    };
    let mode = if spec.lift_spend_cap {
        format!("{mode}, lift Google's spend cap")
    } else {
        mode
    };
    // Writing to a String cannot fail.
    let _ = writeln!(
        out,
        "zcd revive: project {}, {status}, mode {mode}\n",
        spec.project
    );
    for note in notes {
        let _ = writeln!(out, "{note}\n");
    }
    let left_closed = |change: &ReviveChange| {
        matches!(change, ReviveChange::EarlierEpisode { restore: false, .. })
    };
    let count = spec.changes.iter().filter(|c| c.is_change()).count();
    let _ = writeln!(out, "{count} changes:");
    let steps = spec.changes.iter().filter(|c| !left_closed(c));
    for (index, change) in steps.enumerate() {
        let _ = writeln!(out, "{:>4}. {}", index + 1, spec.describe(change));
    }
    let earlier: Vec<&ReviveChange> = spec.changes.iter().filter(|c| left_closed(c)).collect();
    if !earlier.is_empty() {
        let _ = writeln!(out, "\n{}", earlier_heading(&spec.project));
        for change in earlier {
            let _ = writeln!(out, "  - {}", spec.describe(change));
        }
    }
    let _ = write!(
        out,
        "\nplan {} (valid {} min)\napply it with: zcd apply {}\n",
        stored.id,
        PLAN_TTL_SECS / 60,
        stored.id
    );
    out
}

/// Text after a successful apply.
pub fn render_applied(applied: &ReviveApplied) -> String {
    let mut out = String::new();
    let project = applied
        .project
        .as_ref()
        .map_or_else(|| "the project".to_owned(), ProjectId::to_string);
    for (index, line) in applied.done.iter().enumerate() {
        let _ = writeln!(out, "{:>4}. done: {line}", index + 1);
    }
    for line in &applied.unchanged {
        let _ = writeln!(out, "      unchanged: {line}");
    }
    for line in &applied.missing {
        let _ = writeln!(out, "      missing: {line}");
    }
    for line in &applied.warnings {
        let _ = writeln!(out, "      {line}");
    }
    if applied.nothing {
        let _ = write!(
            out,
            "\nzcd revive: nothing to revive once billing was linked: the kill switch of \
             {project} is not tripped.\n"
        );
        return out;
    }
    let _ = write!(
        out,
        "\nzcd revive applied to {project}: {} step(s). The kill switch is re-armed; deploys no \
         longer exit 20.\n",
        applied.done.len()
    );
    out
}

/// `zcd revive`: plans and prints. Read-only towards Google Cloud.
pub async fn plan(
    apis: &ReviveApis,
    request: &ReviveRequest,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<String, ReviveError> {
    let plan = plan_revive(apis.ports(), request, store, now).await?;
    Ok(render_plan(&plan))
}

/// The revive branch of `zcd apply <plan-id>`.
pub async fn apply(
    apis: &ReviveApis,
    store: &dyn PlanStore,
    id: &PlanId,
    target: Option<&ProjectId>,
    now: SystemTime,
) -> Result<String, ReviveError> {
    let applied = apply_revive(apis.ports(), store, id, target, now).await?;
    Ok(render_applied(&applied))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use zcd_core::ks_guard::killswitch_service;
    use zcd_core::ks_state::{
        Amount, LABEL_KS_DEGRADED, LABEL_KS_LEVEL, LABEL_PREV_STATUS, PREV_STATUS_RUNNING,
        state_object,
    };
    use zcd_core::ports::{
        BillingAccount, BillingAccountId, BillingInfo, HostingConfig, HostingVersion, Ingress,
        InstanceName, InstanceStatus, Labels, ObjectName, Project, ProjectNumber, ProjectState,
        Service, ServiceName, Site, SiteId, VersionName, VersionStatus,
    };
    use zcd_core::reconcile::NoPause;
    use zcd_core::reconcile::init::FixedQuota;
    use zcd_core::reconcile::revive::LABEL_PREV_INGRESS;
    use zcd_testkit::{
        FakeBilling, FakeBudgets, FakeCompute, FakeHosting, FakeProjects, FakeRun, FakeStateStore,
        MemoryPlanStore, block_on,
    };

    use super::*;

    const PROJECT: &str = "zcd-home-4f2a1c";
    const NUMBER: u64 = 123_456_789_012;
    /// 2026-11-20T18:30:00Z, the revive time of the `revived_rearm` golden scenario.
    const T0: u64 = 1_795_199_400;

    const TRIPPED50: &[u8] =
        include_bytes!("../../../../killswitch/tests/fixtures/state/tripped50.json");
    const FRESH: &[u8] = include_bytes!("../../../../killswitch/tests/fixtures/state/fresh.json");

    fn project() -> ProjectId {
        ProjectId::parse(PROJECT).expect("project")
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn service(name: &str, region: &str, ingress: Ingress, labels: Labels) -> Service {
        Service {
            name: ServiceName {
                project: project(),
                region: region.into(),
                service: name.into(),
            },
            ingress,
            labels,
            uri: None,
            latest_ready_revision: None,
            scaling: Default::default(),
            traffic: Vec::new(),
            image: None,
            sidecars: Vec::new(),
            unexpected_containers: Vec::new(),
        }
    }

    /// The golden `tripped50` project: three closed services, the site disabled, the VM stopped.
    fn fakes(state: &[u8]) -> ReviveApis {
        fakes_with(state, |_, _| {})
    }

    /// [`fakes`], with `extra` adding services or VMs first.
    fn fakes_with(state: &[u8], extra: impl FnOnce(&FakeRun, &FakeCompute)) -> ReviveApis {
        let account = BillingAccountId("000000-000000-000000".into());
        let prev =
            |value: &str| -> Labels { [(LABEL_PREV_INGRESS.to_owned(), value.to_owned())].into() };
        let run = FakeRun::new()
            .with_service(service(
                "my-blog",
                "europe-west1",
                Ingress::Internal,
                prev("all"),
            ))
            .with_service(service(
                "prompt-injection",
                "europe-west1",
                Ingress::Internal,
                prev("all"),
            ))
            .with_service(service(
                "notes-api",
                "us-central1",
                Ingress::Internal,
                prev("internal-and-cloud-load-balancing"),
            ));
        let ks = killswitch_service(&project());
        run.insert_service(service(
            &ks.service,
            &ks.region,
            Ingress::Internal,
            [(LABEL_KS_LEVEL.to_owned(), "50".to_owned())].into(),
        ));
        let compute = FakeCompute::new().with_instance(
            InstanceName::parse("projects/zcd-home-4f2a1c/zones/us-central1-a/instances/pg-micro")
                .expect("vm"),
            InstanceStatus::Terminated,
        );
        extra(&run, &compute);
        let site = SiteId("zcd-home".into());
        let hosting = FakeHosting::new().with_site(Site {
            id: site.clone(),
            project: project(),
            default_url: "https://zcd-home.web.app".into(),
        });
        hosting.insert_version(HostingVersion {
            name: VersionName("sites/zcd-home/versions/v1".into()),
            status: VersionStatus::Finalized,
            config: HostingConfig::default(),
            file_count: 0,
        });
        hosting.simulate_site_disable(&site);
        let objects = FakeStateStore::new();
        objects.put(&state_object(ProjectNumber(NUMBER)), state);
        let history = |month: &str, line: &str| {
            objects.put(
                &ObjectName {
                    bucket: format!("zcd-state-{NUMBER}"),
                    object: format!("history/{month}.jsonl"),
                },
                line.as_bytes(),
            );
        };
        history(
            "2026-10",
            r#"{"cost":"0.12","interval":"2026-10-01T07:00:00Z","key":"2026-10-01T07:00:00Z|0.12"}"#,
        );
        history(
            "2026-11",
            r#"{"cost":"0.55","interval":"2026-11-01T07:00:00Z","key":"2026-11-01T07:00:00Z|0.55"}"#,
        );
        ReviveApis {
            projects: Arc::new(FakeProjects::new().with_project(Project {
                id: project(),
                number: ProjectNumber(NUMBER),
                display_name: "zcd shared host".into(),
                labels: Labels::new(),
                state: ProjectState::Active,
                parent: None,
                etag: None,
            })),
            billing: Arc::new(
                FakeBilling::new()
                    .with_account(BillingAccount {
                        id: account.clone(),
                        display_name: "My Billing Account".into(),
                        open: true,
                        currency_code: "EUR".into(),
                    })
                    .with_link(BillingInfo {
                        project: project(),
                        account: Some(account),
                        enabled: true,
                    }),
            ),
            budgets: Arc::new(FakeBudgets::new()),
            objects: Arc::new(objects),
            run: Arc::new(run),
            hosting: Arc::new(hosting),
            compute: Arc::new(compute),
            quota: Arc::new(FixedQuota),
            pause: Arc::new(NoPause),
        }
    }

    fn request(raise: Option<&str>) -> ReviveRequest {
        ReviveRequest {
            project: project(),
            billing_account: None,
            raise_budget: raise.map(|a| a.parse::<Amount>().expect("amount")),
            resume: false,
            restore_earlier: false,
            lift_spend_cap: false,
        }
    }

    #[test]
    fn an_unlinked_project_shows_billing_accounts_masked_in_the_plan_and_errors() {
        let account = |id: &str| BillingAccount {
            id: BillingAccountId(id.into()),
            display_name: "My Billing Account".into(),
            open: true,
            currency_code: "EUR".into(),
        };
        let unlinked = BillingInfo {
            project: project(),
            account: None,
            enabled: false,
        };
        let mut apis = fakes(TRIPPED50);
        apis.billing = Arc::new(
            FakeBilling::new()
                .with_account(account("000000-000000-000000"))
                .with_link(unlinked.clone()),
        );
        let store = MemoryPlanStore::new();
        let out = block_on(plan(&apis, &request(None), &store, at(T0))).expect("plan");
        assert!(
            out.contains("link billing account …-0000 to project"),
            "{out}"
        );
        assert!(!out.contains("000000-000000-000000"), "{out}");
        assert!(!out.contains("My Billing Account"), "{out}");

        apis.billing = Arc::new(
            FakeBilling::new()
                .with_account(account("000000-000000-000000"))
                .with_account(account("111111-222222-333333"))
                .with_link(unlinked),
        );
        let err = block_on(plan(&apis, &request(None), &store, at(T0)))
            .expect_err("several accounts")
            .to_string();
        assert!(err.contains("…-0000, …-3333"), "{err}");
        assert!(
            !err.contains("000000-000000-000000")
                && !err.contains("111111-222222")
                && !err.contains("My Billing Account"),
            "{err}"
        );
    }

    #[test]
    fn tripped_project_prints_the_revive_plan_with_its_id() {
        let apis = fakes(TRIPPED50);
        let store = MemoryPlanStore::new();
        let out = block_on(plan(&apis, &request(None), &store, at(T0))).expect("plan");
        insta::assert_snapshot!("revive_plan_rearm", out);
        assert_eq!(store.len(), 1);

        let id = out
            .lines()
            .find_map(|line| line.strip_prefix("apply it with: zcd apply "))
            .expect("plan id printed");
        let id = PlanId::parse(id).expect("plan id");
        let applied = block_on(apply(&apis, &store, &id, None, at(T0 + 30))).expect("apply");
        insta::assert_snapshot!("revive_applied_rearm", applied);
        assert!(store.is_empty());
    }

    #[test]
    fn what_an_earlier_episode_closed_is_listed_apart_and_left_closed() {
        let earlier = |run: &FakeRun, compute: &FakeCompute| {
            let tag = (LABEL_KS_DEGRADED.to_owned(), "20261001t000000z".to_owned());
            run.insert_service(service(
                "old-api",
                "europe-west1",
                Ingress::Internal,
                [
                    (LABEL_PREV_INGRESS.to_owned(), "all".to_owned()),
                    tag.clone(),
                ]
                .into(),
            ));
            let vm = InstanceName::parse(
                "projects/zcd-home-4f2a1c/zones/us-central1-a/instances/old-db",
            )
            .expect("vm");
            compute.set_status(&vm, InstanceStatus::Terminated);
            compute.label_by_hand(
                &vm,
                [
                    tag,
                    (LABEL_PREV_STATUS.to_owned(), PREV_STATUS_RUNNING.to_owned()),
                ]
                .into(),
            );
        };
        let apis = fakes_with(TRIPPED50, earlier);
        let store = MemoryPlanStore::new();
        let out = block_on(plan(&apis, &request(None), &store, at(T0))).expect("plan");
        insta::assert_snapshot!("revive_plan_earlier_episode", out);
        let apis = fakes_with(TRIPPED50, earlier);
        let asked = ReviveRequest {
            restore_earlier: true,
            lift_spend_cap: false,
            ..request(None)
        };
        let with_flag = block_on(plan(&apis, &asked, &store, at(T0))).expect("plan");
        assert!(!with_flag.contains("left closed"), "{with_flag}");
        assert!(
            with_flag.contains(
                "restore service projects/zcd-home-4f2a1c/locations/europe-west1/services/old-api"
            ),
            "{with_flag}"
        );
        assert!(
            with_flag
                .contains("start VM projects/zcd-home-4f2a1c/zones/us-central1-a/instances/old-db"),
            "{with_flag}"
        );
    }

    #[test]
    fn nothing_to_revive_still_lists_what_an_earlier_episode_left_closed() {
        let apis = fakes_with(FRESH, |run, _| {
            run.insert_service(service(
                "old-api",
                "europe-west1",
                Ingress::Internal,
                [
                    (LABEL_PREV_INGRESS.to_owned(), "all".to_owned()),
                    (LABEL_KS_DEGRADED.to_owned(), "20261001t000000z".to_owned()),
                ]
                .into(),
            ));
        });
        let store = MemoryPlanStore::new();
        let out = block_on(plan(&apis, &request(None), &store, at(T0))).expect("plan");
        insta::assert_snapshot!("revive_nothing_earlier_episode", out);
        assert!(store.is_empty());
    }

    #[test]
    fn untripped_project_has_nothing_to_revive() {
        let apis = fakes(FRESH);
        let store = MemoryPlanStore::new();
        let out = block_on(plan(&apis, &request(None), &store, at(T0))).expect("plan");
        insta::assert_snapshot!("revive_nothing", out);
        assert!(store.is_empty());
    }

    #[test]
    fn raise_budget_below_twice_the_spend_names_the_minimum() {
        let apis = fakes(TRIPPED50);
        let store = MemoryPlanStore::new();
        let err =
            block_on(plan(&apis, &request(Some("1.1")), &store, at(T0))).expect_err("refused");
        assert_eq!(
            err.to_string(),
            "refusing --raise-budget 1.10: its 50 % threshold (0.55) is at or below the current \
             spend 0.55 of this interval, so the next budget message would close the project \
             again without new spend. Use an amount > 1.10 (2 × 0.55)"
        );
        assert!(store.is_empty());
    }
}
