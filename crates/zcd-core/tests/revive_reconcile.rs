//! `zcd revive` on in-memory fakes.
//!
//! The world mirrors the Python reference scenarios of `killswitch/tests/golden.py` (project
//! `zcd-home-4f2a1c`, services `my-blog`, `prompt-injection`, `notes-api`,
//! `private-worker`, site `zcd-home` on version `v1`, VM `pg-micro`), so the state the Rust revive
//! writes can be compared byte for byte with the golden files the Python kill switch owns:
//! `revived_rearm.json`, `revived_raise_budget.json`, `revived_floor.json`,
//! `restore_pending_midway.json`. Whether the next budget message closes anything is the Python
//! side's job on those very bytes
//! (`killswitch/tests/test_reconcile.py`, `test_stateful.py`).
//!
//! Reading the golden files needs `std::fs`, which the crate's clippy.toml forbids in library
//! code.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zcd_core::ks_guard::killswitch_service;
use zcd_core::ks_state::{
    Ack, AckMode, Amount, GraduateState, KsState, LABEL_KS_DEGRADED, LABEL_KS_LEVEL,
    LABEL_PREV_STATUS, OnCeiling, PREV_STATUS_RUNNING, Timestamp, TripLevel, state_object,
};
use zcd_core::plan::{ApplyError, PlanBody};
use zcd_core::ports::{
    BillingAccount, BillingAccountId, BillingInfo, Budget, BudgetName, CreditTypesTreatment,
    HeaderRule, HostingApi, HostingConfig, HostingVersion, Ingress, InstanceName, InstanceStatus,
    Labels, Money, ObjectName, PortError, Project, ProjectId, ProjectNumber, ProjectState,
    ReleaseKind, Rewrite, RewriteTarget, RunApi, Service, ServiceName, Site, SiteId, UrlPattern,
    VersionName, VersionStatus,
};
use zcd_core::ports::{
    BudgetsApi, CLOUD_RUN_SERVICE_ID, SpendCapBudgetSpec, SpendCapInput, SpendCapOutput,
};
use zcd_core::reconcile::graduate::create::spend_cap_display_name;
use zcd_core::reconcile::init::{QuotaScope, budget_display_name};
use zcd_core::reconcile::revive::{
    LABEL_PREV_INGRESS, ReviveChange, ReviveError, RevivePlan, RevivePorts, ReviveRequest,
    ReviveSpec, apply_revive, history, plan_revive,
};
use zcd_core::reconcile::{BILLING_PROPAGATION_ATTEMPTS, BILLING_PROPAGATION_PAUSE, Pause};
use zcd_testkit::{
    BillingCall, BudgetsCall, ComputeCall, FakeBilling, FakeBudgets, FakeCompute, FakeHosting,
    FakeProjects, FakeRun, FakeStateStore, HostingCall, MemoryPlanStore, ProjectsCall,
    RecordingPause, RunCall, StateCall, block_on,
};

const PROJECT: &str = "zcd-home-4f2a1c";
const NUMBER: u64 = 123_456_789_012;
const ACCOUNT: &str = "000000-000000-000000";
const BUDGET: &str = "billingAccounts/000000-000000-000000/budgets/zcd-1";
const OCT: &str = "2026-10-01T07:00:00Z";
const NOV: &str = "2026-11-01T07:00:00Z";
const SITE: &str = "zcd-home";
const VERSION_1: &str = "sites/zcd-home/versions/v1";
const VM: &str = "projects/zcd-home-4f2a1c/zones/us-central1-a/instances/pg-micro";

/// Records the quota-project switches: `none` or the project id.
#[derive(Default)]
struct RecordingQuota(Mutex<Vec<String>>);

impl QuotaScope for RecordingQuota {
    fn bootstrap(&self) {
        self.0.lock().expect("lock").push("none".into());
    }

    fn use_project(&self, project: &ProjectId) {
        self.0.lock().expect("lock").push(project.to_string());
    }
}

fn project() -> ProjectId {
    ProjectId::parse(PROJECT).expect("project id")
}

fn at(text: &str) -> SystemTime {
    let seconds = history::instant(&Timestamp::parse(text).expect("timestamp")).0;
    UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).expect("after 1970"))
}

fn golden(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../killswitch/tests/fixtures/state")
        .join(name);
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn service(name: &str, region: &str) -> ServiceName {
    ServiceName {
        project: project(),
        region: region.into(),
        service: name.into(),
    }
}

fn key(name: &ServiceName) -> String {
    format!(
        "projects/{}/locations/{}/services/{}",
        name.project, name.region, name.service
    )
}

fn vm() -> InstanceName {
    InstanceName::parse(VM).expect("vm name")
}

/// The labels the kill switch puts on a VM it stops while its state refuses writes.
fn vm_tag(episode: &str) -> Labels {
    [
        (LABEL_KS_DEGRADED.to_owned(), episode.to_owned()),
        (LABEL_PREV_STATUS.to_owned(), PREV_STATUS_RUNNING.to_owned()),
    ]
    .into()
}

/// `GOLDEN_SITE_CONFIG` of `killswitch/tests/fakes.py` as a domain config.
fn golden_config() -> HostingConfig {
    let run = |id: &str| Rewrite {
        pattern: UrlPattern::Glob(format!("/{id}/**")),
        target: RewriteTarget::Run {
            service_id: id.into(),
            region: "europe-west1".into(),
        },
    };
    HostingConfig {
        rewrites: vec![run("my-blog"), run("prompt-injection")],
        headers: vec![HeaderRule {
            pattern: UrlPattern::Glob("/my-blog/_astro/**".into()),
            headers: [(
                "Cache-Control".to_owned(),
                "public, max-age=31536000, immutable".to_owned(),
            )]
            .into(),
        }],
        ..HostingConfig::default()
    }
}

/// One line of `history/<YYYY-MM>.jsonl` as the kill switch writes it (state.py `to_line`).
fn history_line(interval: &str, cost: &str, level: u8) -> String {
    format!(
        "{{\"budget\":\"1\",\"cost\":\"{cost}\",\"currency\":\"EUR\",\"interval\":\"{interval}\",\
         \"key\":\"{interval}|{cost}\",\"level\":{level},\"message_id\":\"3000000000000000{level}\",\
         \"publish_time\":\"2026-11-20T10:00:00.000Z\",\"recorded_at\":\"2026-11-20T10:00:00Z\",\
         \"test\":false,\"threshold\":null}}\n"
    )
}

/// The same line for a synthetic `zcd killswitch test` message.
fn test_line(interval: &str, cost: &str, level: u8) -> String {
    history_line(interval, cost, level)
        .replace("\"test\":false", "\"test\":true")
        .replace(&format!("|{cost}\""), &format!("|{cost}|test\""))
}

/// Level the kill switch gives a message of the acked interval under a re-arm ack (`level()` in
/// `killswitch/zcd_killswitch/reconcile.py`, rearm branch; no `alertThresholdExceeded`).
fn rearm_level(ack: &Ack, interval: &str, cost: &str, budget: &str) -> u8 {
    let amount = |text: &str| text.parse::<Amount>().expect("amount");
    let (cost, budget) = (amount(cost), amount(budget));
    let acked = ack.cost_at_ack[&Timestamp::parse(interval).expect("ts")];
    let half = acked
        .checked_add(budget.percent(50).expect("half"))
        .expect("sum");
    let full = acked.checked_add(budget).expect("sum");
    match ack.tripped_level {
        TripLevel::L100 if cost >= full => 100,
        TripLevel::L100 if cost >= half => 50,
        TripLevel::L50 if cost >= budget => 100,
        TripLevel::L50 | TripLevel::L100 if cost >= half => 50,
        _ => 0,
    }
}

/// The fakes `zcd revive` talks to, seeded like `World.standard()` after a 50 % trip.
struct World {
    projects: FakeProjects,
    billing: FakeBilling,
    budgets: FakeBudgets,
    objects: FakeStateStore,
    run: FakeRun,
    hosting: FakeHosting,
    compute: FakeCompute,
    quota: RecordingQuota,
    pause: RecordingPause,
    plans: MemoryPlanStore,
}

/// Ingress of every app service before the trip (`World.standard()`).
fn pre_trip_ingress() -> BTreeMap<String, Ingress> {
    [
        (key(&service("my-blog", "europe-west1")), Ingress::All),
        (
            key(&service("prompt-injection", "europe-west1")),
            Ingress::All,
        ),
        (
            key(&service("notes-api", "us-central1")),
            Ingress::InternalAndCloudLoadBalancing,
        ),
        (
            key(&service("private-worker", "us-central1")),
            Ingress::Internal,
        ),
    ]
    .into()
}

impl World {
    /// After `tripped50_world()`: state `tripped50.json`, everything closed by the kill switch.
    fn tripped50() -> Self {
        let world = Self::untripped();
        world.close_everything("50");
        world.put_state(&golden("tripped50.json"));
        world.put_history(&history_line(OCT, "0.12", 0), OCT);
        world.put_history(&history_line(NOV, "0.55", 50), NOV);
        world
    }

    /// After the 100 % trip of `revived_raise_budget()`: billing unlinked, intent `done`.
    fn tripped100_unlinked() -> Self {
        let world = Self::untripped();
        world.close_everything("100");
        let mut state: serde_json::Value =
            serde_json::from_slice(&golden("tripped100_unlinking.json")).expect("json");
        state["intent"]["status"] = "done".into();
        let state = KsState::parse(state.to_string().as_bytes()).expect("valid");
        world.put_state(&state.to_canonical_bytes().expect("encode"));
        world.put_history(&history_line(OCT, "0.12", 0), OCT);
        world.put_history(
            &format!(
                "{}{}",
                history_line(NOV, "0.55", 50),
                history_line(NOV, "1.05", 100)
            ),
            NOV,
        );
        world.billing.simulate_unlink(&project());
        world
    }

    /// `World.standard()` before any trip (fresh state).
    fn untripped() -> Self {
        let account = BillingAccountId(ACCOUNT.into());
        let world = Self {
            projects: FakeProjects::new().with_project(Project {
                id: project(),
                number: ProjectNumber(NUMBER),
                display_name: "zcd shared host".into(),
                labels: [("zcd-host".to_owned(), "shared".to_owned())].into(),
                state: ProjectState::Active,
                parent: None,
                etag: None,
            }),
            billing: FakeBilling::new()
                .with_account(BillingAccount {
                    id: account.clone(),
                    display_name: "My Billing Account".into(),
                    open: true,
                    currency_code: "EUR".into(),
                })
                .with_link(BillingInfo {
                    project: project(),
                    account: Some(account.clone()),
                    enabled: true,
                }),
            budgets: FakeBudgets::new().with_budget(
                account,
                Budget {
                    name: BudgetName(BUDGET.into()),
                    display_name: budget_display_name(&project()),
                    amount: Some(Money {
                        currency_code: "EUR".into(),
                        units: 1,
                        nanos: 0,
                    }),
                    projects: vec![ProjectNumber(NUMBER)],
                    threshold_percents: vec![50, 100],
                    credit_types: CreditTypesTreatment::IncludeSpecified(vec!["FREE_TIER".into()]),
                    pubsub_topic: Some(format!("projects/{PROJECT}/topics/zcd-ks-budget")),
                },
            ),
            objects: FakeStateStore::new(),
            run: FakeRun::new(),
            hosting: FakeHosting::new().with_site(Site {
                id: SiteId(SITE.into()),
                project: project(),
                default_url: format!("https://{SITE}.web.app"),
            }),
            compute: FakeCompute::new().with_instance(vm(), InstanceStatus::Running),
            quota: RecordingQuota::default(),
            pause: RecordingPause::new(),
            plans: MemoryPlanStore::new(),
        };
        for (full, ingress) in pre_trip_ingress() {
            let name = zcd_core::reconcile::revive::parse_service_name(&full).expect("name");
            world
                .run
                .insert_service(plain_service(name, ingress, Labels::new()));
        }
        world.run.insert_service(plain_service(
            killswitch_service(&project()),
            Ingress::Internal,
            [(LABEL_KS_LEVEL.to_owned(), "0".to_owned())].into(),
        ));
        world.hosting.insert_version(HostingVersion {
            name: VersionName(VERSION_1.into()),
            status: VersionStatus::Finalized,
            config: golden_config(),
            file_count: 0,
        });
        block_on(
            world
                .hosting
                .release(&SiteId(SITE.into()), &VersionName(VERSION_1.into())),
        )
        .expect("initial release");
        world.hosting.clear_calls();
        world
    }

    /// What the kill switch does at a trip: services internal with the prev-ingress mirror,
    /// site disabled, VM stopped, mirror level set.
    fn close_everything(&self, level: &str) {
        for (full, ingress) in pre_trip_ingress() {
            if ingress == Ingress::Internal {
                continue;
            }
            let name = zcd_core::reconcile::revive::parse_service_name(&full).expect("name");
            let label = match ingress {
                Ingress::All => "all",
                _ => "internal-and-cloud-load-balancing",
            };
            self.run.insert_service(plain_service(
                name,
                Ingress::Internal,
                [(LABEL_PREV_INGRESS.to_owned(), label.to_owned())].into(),
            ));
        }
        self.run.insert_service(plain_service(
            killswitch_service(&project()),
            Ingress::Internal,
            [(LABEL_KS_LEVEL.to_owned(), level.to_owned())].into(),
        ));
        self.hosting.simulate_site_disable(&SiteId(SITE.into()));
        self.compute.set_status(&vm(), InstanceStatus::Terminated);
    }

    /// Marks what [`Self::close_everything`] closed as closed in the degraded `episode`: the
    /// kill switch carries `zcd-ks-degraded`, each labelled service the tag, the site's
    /// `SITE_DISABLE` names the episode.
    fn tag_episode(&self, episode: &str) {
        for mut service in block_on(self.run.list_services(&project())).expect("services") {
            if service.name == killswitch_service(&project())
                || service.labels.contains_key(LABEL_PREV_INGRESS)
            {
                service
                    .labels
                    .insert(LABEL_KS_DEGRADED.to_owned(), episode.to_owned());
                self.run.insert_service(service);
            }
        }
        self.hosting.simulate_site_disable_with(
            &SiteId(SITE.into()),
            &zcd_core::ks_state::degraded_release_message(episode),
        );
        self.compute.label_by_hand(&vm(), vm_tag(episode));
    }

    fn ports(&self) -> RevivePorts<'_> {
        RevivePorts {
            projects: &self.projects,
            billing: &self.billing,
            budgets: &self.budgets,
            objects: &self.objects,
            run: &self.run,
            hosting: &self.hosting,
            compute: &self.compute,
            quota: &self.quota,
            pause: &self.pause,
        }
    }

    fn put_state(&self, bytes: &[u8]) {
        self.objects
            .put(&state_object(ProjectNumber(NUMBER)), bytes);
    }

    fn put_history(&self, lines: &str, interval: &str) {
        let name = history::history_object_name(&Timestamp::parse(interval).expect("interval"));
        self.objects.put(&self.object(&name), lines.as_bytes());
    }

    fn object(&self, name: &str) -> ObjectName {
        ObjectName {
            bucket: format!("zcd-state-{NUMBER}"),
            object: name.to_owned(),
        }
    }

    fn state_bytes(&self) -> Vec<u8> {
        self.objects
            .object(&state_object(ProjectNumber(NUMBER)))
            .expect("state object")
            .bytes
    }

    fn state(&self) -> KsState {
        KsState::parse(&self.state_bytes()).expect("valid state")
    }

    /// Bytes of every write to the state object, oldest first.
    fn state_writes(&self) -> Vec<Vec<u8>> {
        self.objects
            .calls()
            .into_iter()
            .filter_map(|call| match call {
                StateCall::Write { object, bytes, .. }
                    if object == state_object(ProjectNumber(NUMBER)) =>
                {
                    Some(bytes)
                }
                _ => None,
            })
            .collect()
    }

    fn plan(&self, request: &ReviveRequest, now: SystemTime) -> Result<RevivePlan, ReviveError> {
        block_on(plan_revive(self.ports(), request, &self.plans, now))
    }

    fn apply(
        &self,
        plan: &RevivePlan,
        now: SystemTime,
    ) -> Result<zcd_core::reconcile::revive::ReviveApplied, ReviveError> {
        let RevivePlan::Planned { stored, .. } = plan else {
            panic!("expected a stored plan, got {plan:?}");
        };
        block_on(apply_revive(
            self.ports(),
            &self.plans,
            &stored.id,
            None,
            now,
        ))
    }

    fn ingress(&self) -> BTreeMap<String, Ingress> {
        pre_trip_ingress()
            .keys()
            .map(|full| {
                let name = zcd_core::reconcile::revive::parse_service_name(full).expect("name");
                (
                    full.clone(),
                    self.run.service(&name).expect("service").ingress,
                )
            })
            .collect()
    }

    fn live_config(&self) -> (ReleaseKind, Option<HostingConfig>) {
        let release = block_on(self.hosting.current_release(&SiteId(SITE.into())))
            .expect("release")
            .expect("released");
        let config = release
            .version
            .as_ref()
            .and_then(|v| self.hosting.version(v))
            .map(|v| v.config);
        (release.kind, config)
    }
}

fn plain_service(name: ServiceName, ingress: Ingress, labels: Labels) -> Service {
    Service {
        uri: Some(format!(
            "https://{}-fake.{}.run.app",
            name.service, name.region
        )),
        name,
        ingress,
        labels,
        latest_ready_revision: None,
        scaling: Default::default(),
        traffic: Vec::new(),
        image: None,
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    }
}

fn request(raise: Option<&str>, resume: bool) -> ReviveRequest {
    ReviveRequest {
        project: project(),
        billing_account: None,
        raise_budget: raise.map(|a| a.parse::<Amount>().expect("amount")),
        resume,
        restore_earlier: false,
        lift_spend_cap: false,
    }
}

fn changes(plan: &RevivePlan) -> &[ReviveChange] {
    match plan {
        RevivePlan::Planned { spec, .. } => &spec.changes,
        RevivePlan::Nothing { .. } => &[],
    }
}

fn assert_golden(actual: &[u8], name: &str) {
    assert_eq!(
        String::from_utf8_lossy(actual),
        String::from_utf8_lossy(&golden(name)),
        "the Rust revive must write {name} byte for byte"
    );
}

// ---------------------------------------------------------------------------------------------
// Re-arm (default mode)
// ---------------------------------------------------------------------------------------------

#[test]
fn rearm_writes_the_golden_ack_first_and_restores_the_pre_trip_snapshot() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let planned = changes(&plan);
    assert!(
        matches!(
            &planned[0],
            ReviveChange::WriteAck {
                mode: AckMode::Rearm,
                tripped_level: TripLevel::L50,
                ..
            }
        ),
        "the ack is the first write: {planned:?}"
    );
    assert_eq!(
        planned
            .iter()
            .filter(|c| matches!(c, ReviveChange::OpenService { .. }))
            .count(),
        3,
        "private-worker was internal before the trip and is not in the intent"
    );
    assert!(planned.contains(&ReviveChange::ReleaseSite {
        site: SITE.into(),
        version: VERSION_1.into()
    }));
    assert!(planned.contains(&ReviveChange::StartVm { vm: VM.into() }));
    // Planning wrote nothing.
    assert!(world.state_writes().is_empty());

    let applied = world.apply(&plan, now).expect("apply");
    assert!(applied.missing.is_empty(), "{applied:?}");

    let writes = world.state_writes();
    assert_golden(&writes[0], "revived_rearm.json");
    // One CAS mark per item (3 services, 1 site, 1 VM), then the clear.
    assert_eq!(writes.len(), 1 + 5 + 1, "{} writes", writes.len());

    // Ingress snapshot before the trip == after revive.
    assert_eq!(world.ingress(), pre_trip_ingress());
    // Site serves the same config again, on a fresh version (a re-release of the live version is rejected, so the CDN cache is purged this way), not v1 itself.
    let (kind, config) = world.live_config();
    assert_eq!(kind, ReleaseKind::Deploy);
    assert_eq!(config, Some(golden_config()));
    let releases = world.hosting.releases(&SiteId(SITE.into()));
    assert_eq!(
        releases
            .last()
            .and_then(|r| r.version.clone())
            .map(|v| v.0 == VERSION_1),
        Some(false),
        "the last step publishes a new version"
    );
    assert_eq!(world.compute.status(&vm()), Some(InstanceStatus::Running));
    // Mirrors: level 0, no prev-ingress left.
    let ks = world
        .run
        .service(&killswitch_service(&project()))
        .expect("kill switch");
    assert_eq!(ks.labels.get(LABEL_KS_LEVEL).map(String::as_str), Some("0"));
    for full in pre_trip_ingress().keys() {
        let name = zcd_core::reconcile::revive::parse_service_name(full).expect("name");
        let labels = world.run.service(&name).expect("service").labels;
        assert!(
            !labels.contains_key(LABEL_PREV_INGRESS),
            "{full}: {labels:?}"
        );
    }
    // Billing was linked all along: no link call.
    assert!(
        !world
            .billing
            .calls()
            .iter()
            .any(|c| matches!(c, BillingCall::LinkBilling { .. }))
    );
    // Final state: ack kept, restore_pending archived and cleared.
    let state = world.state();
    assert_eq!(state.trip_level, TripLevel::L0);
    assert!(state.intent.is_none() && state.restore_pending.is_none());
    let ack = state.ack.expect("ack");
    assert_eq!(ack.mode, AckMode::Rearm);
    assert_eq!(
        ack.tripped_level,
        TripLevel::L50,
        "hard 100 % stays absolute"
    );
    let archive = world
        .objects
        .object(&world.object("killswitch/trips/20261120T183000Z.json"))
        .expect("archive written");
    let archived = KsState::parse(&archive.bytes).expect("archived state");
    let restored = archived
        .restore_pending
        .expect("archived restore_pending")
        .restored;
    assert_eq!(restored.services.len(), 3);
    assert_eq!(restored.sites.len(), 1);
    assert_eq!(restored.vms.len(), 1);
    // The plan is used up.
    assert!(world.plans.is_empty());
    // Nothing tripped any more.
    assert_eq!(
        world.plan(&request(None, false), now).expect("plan"),
        RevivePlan::Nothing {
            project: project(),
            left_closed: Vec::new()
        }
    );
}

#[test]
fn ack_records_the_previous_interval_for_late_messages() {
    // Trip in October, a November message, revive in November: a late October 100 %
    // without growth must find cost_at_ack[October] = the highest October spend.
    let world = World::tripped50();
    let mut state: serde_json::Value =
        serde_json::from_slice(&golden("tripped50.json")).expect("json");
    state["trip_interval"] = OCT.into();
    state["trip_key"] = format!("{OCT}/50").into();
    world.put_state(
        &KsState::parse(state.to_string().as_bytes())
            .expect("valid")
            .to_canonical_bytes()
            .expect("encode"),
    );
    world.put_history(
        &format!(
            "{}{}",
            history_line(OCT, "0.12", 0),
            history_line(OCT, "0.61", 50)
        ),
        OCT,
    );
    world.put_history("", NOV);
    let now = at("2026-11-03T08:00:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    world.apply(&plan, now).expect("apply");
    let ack = world.state().ack.expect("ack");
    let costs: Vec<(String, String)> = ack
        .cost_at_ack
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.to_string()))
        .collect();
    assert_eq!(
        costs,
        [
            (OCT.to_owned(), "0.61".to_owned()),
            (NOV.to_owned(), "0".to_owned()),
        ]
    );
    assert_eq!(
        ack.acked_through_interval.as_ref().map(Timestamp::as_str),
        Some(NOV)
    );
}

// ---------------------------------------------------------------------------------------------
// Interrupted restore and --resume
// ---------------------------------------------------------------------------------------------

#[test]
fn an_interrupted_restore_matches_the_midway_golden_and_resume_finishes_it() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let second = service("prompt-injection", "europe-west1");
    world.run.fail_next(
        move |call| matches!(call, RunCall::SetIngress { name, .. } if *name == second),
        PortError::Unavailable {
            message: "503 from services.patch".into(),
        },
    );
    let err = world.apply(&plan, now).expect_err("interrupted");
    let text = err.to_string();
    assert!(text.contains("zcd revive --resume"), "{text}");
    assert!(text.contains("prompt-injection"), "{text}");
    // State after step 2 + the first item's mark == the Python model's `restore_next()` once.
    assert_golden(&world.state_bytes(), "restore_pending_midway.json");
    // Already re-armed: `zcd revive` alone refuses, `--resume` plans the rest.
    assert!(matches!(
        world.plan(&request(None, false), now),
        Err(ReviveError::ResumeNeeded)
    ));
    let resume = world.plan(&request(None, true), now).expect("resume plan");
    let planned = changes(&resume);
    assert!(
        !planned
            .iter()
            .any(|c| matches!(c, ReviveChange::WriteAck { .. })),
        "--resume never writes a new ack: {planned:?}"
    );
    assert_eq!(
        planned
            .iter()
            .filter(|c| matches!(c, ReviveChange::OpenService { .. }))
            .count(),
        2
    );
    let before = world.state_writes().len();
    world.apply(&resume, now).expect("resumed");
    assert_eq!(world.ingress(), pre_trip_ingress());
    assert_eq!(world.compute.status(&vm()), Some(InstanceStatus::Running));
    let state = world.state();
    assert!(state.restore_pending.is_none());
    assert_eq!(
        state.ack.expect("ack").cost_at_ack.len(),
        2,
        "the ack of the first run stays"
    );
    // 4 marks + clear; no second ack write.
    assert_eq!(world.state_writes().len() - before, 5);
}

#[test]
fn resume_refuses_once_the_kill_switch_tripped_again() {
    let world = World::tripped50();
    let mut state: serde_json::Value =
        serde_json::from_slice(&golden("restore_pending_midway.json")).expect("json");
    state["trip_level"] = 50.into();
    state["intent"] = serde_json::from_slice::<serde_json::Value>(&golden("tripped50.json"))
        .expect("json")["intent"]
        .clone();
    world.put_state(
        &KsState::parse(state.to_string().as_bytes())
            .expect("valid")
            .to_canonical_bytes()
            .expect("encode"),
    );
    assert!(matches!(
        world.plan(&request(None, true), at("2026-11-20T18:30:00Z")),
        Err(ReviveError::TrippedAgain(50))
    ));
}

// ---------------------------------------------------------------------------------------------
// --raise-budget
// ---------------------------------------------------------------------------------------------

#[test]
fn raise_budget_links_billing_raises_the_amount_and_writes_the_golden_state() {
    let world = World::tripped100_unlinked();
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(Some("3"), false), now).expect("plan");
    let planned = changes(&plan);
    assert_eq!(
        planned[0],
        ReviveChange::LinkBilling {
            account: ACCOUNT.into()
        }
    );
    // Billing is unlinked: the Budgets API and the resource reads wait for the link.
    assert!(planned.contains(&ReviveChange::RaiseBudget {
        budget: None,
        from: None,
        to: Amount::from_units(3),
        currency: None,
    }));
    assert!(
        planned.iter().any(|c| matches!(
            c,
            ReviveChange::RestoreAfterLink { services, sites, vms }
                if services.len() == 3 && sites.len() == 1 && vms.len() == 1
        )),
        "{planned:?}"
    );
    assert!(
        world.budgets.calls().is_empty() && world.run.calls().is_empty(),
        "nothing but billing and the state bucket is read before billing is linked"
    );

    world.quota.0.lock().expect("lock").clear();
    world.apply(&plan, now).expect("apply");
    assert_golden(&world.state_writes()[0], "revived_raise_budget.json");
    // Billing calls ran without a quota project; once linked, the project bills.
    let switches = world.quota.0.lock().expect("lock").clone();
    assert_eq!(
        switches.last().map(String::as_str),
        Some(PROJECT),
        "{switches:?}"
    );
    assert!(switches.contains(&"none".to_owned()), "{switches:?}");
    // Billing linked (step 1) to the recorded account.
    let info = block_on(zcd_core::ports::BillingApi::billing_info(
        &world.billing,
        &project(),
    ))
    .expect("info");
    assert_eq!(info.account, Some(BillingAccountId(ACCOUNT.into())));
    assert!(info.enabled);
    // Budget = 3 EUR, as units + nanos (never the gcloud string form).
    let budget = world
        .budgets
        .budget(&BudgetName(BUDGET.into()))
        .expect("budget");
    assert_eq!(
        budget.amount,
        Some(Money {
            currency_code: "EUR".into(),
            units: 3,
            nanos: 0
        })
    );
    assert_eq!(world.ingress(), pre_trip_ingress());
}

#[test]
fn raise_budget_with_linked_billing_names_the_budget_in_the_plan() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(Some("3"), false), now).expect("plan");
    assert!(changes(&plan).contains(&ReviveChange::RaiseBudget {
        budget: Some(BUDGET.into()),
        from: Some(Amount::ONE),
        to: Amount::from_units(3),
        currency: Some("EUR".into()),
    }));
    world.apply(&plan, now).expect("apply");
    let ack = world.state().ack.expect("ack");
    assert_eq!(ack.mode, AckMode::RaiseBudget);
    assert_eq!(ack.tripped_level, TripLevel::L50);
}

#[test]
fn raise_budget_at_or_below_twice_the_spend_is_refused_with_the_minimum() {
    let world = World::tripped100_unlinked();
    let err = world
        .plan(&request(Some("2"), false), at("2026-11-21T09:00:00Z"))
        .expect_err("refused");
    let text = err.to_string();
    assert!(matches!(err, ReviveError::BudgetTooLow { .. }), "{err:?}");
    assert!(text.contains("Use an amount > 2.10 (2 × 1.05)"), "{text}");
    assert!(world.plans.is_empty());
    assert!(
        !world
            .budgets
            .calls()
            .iter()
            .any(|c| matches!(c, BudgetsCall::SetBudgetAmount { .. }))
    );
    // 2.11 passes.
    assert!(
        world
            .plan(&request(Some("2.11"), false), at("2026-11-21T09:00:00Z"))
            .is_ok()
    );
}

#[test]
fn the_budget_is_raised_before_the_ack_is_written() {
    let world = World::tripped100_unlinked();
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(Some("3"), false), now).expect("plan");
    world.budgets.fail_next(
        |call| matches!(call, BudgetsCall::SetBudgetAmount { .. }),
        PortError::Unavailable {
            message: "503".into(),
        },
    );
    let before = world.state_bytes();
    assert!(world.apply(&plan, now).is_err());
    assert_eq!(
        world.state_bytes(),
        before,
        "no ack without the raised budget"
    );
    assert!(world.state_writes().is_empty());
}

#[test]
fn raise_budget_leaves_an_ack_a_repeated_init_can_reset() {
    let world = World::tripped100_unlinked();
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(Some("3"), false), now).expect("plan");
    world.apply(&plan, now).expect("apply");
    let mut state = world.state();
    let ack = state.ack.clone().expect("ack");
    assert_eq!(ack.mode, AckMode::RaiseBudget);
    assert_eq!(ack.budget_amount, Some(Amount::from_units(3)));
    assert_eq!(
        ack.raised_at.as_ref().map(Timestamp::as_str),
        Some("2026-11-21T09:00:00Z")
    );
    // What `zcd init`'s ResetRaisedBudget writes: still a valid schema-1 state.
    let reset = state.ack.as_mut().expect("ack");
    reset.mode = AckMode::Rearm;
    reset.budget_amount = None;
    reset.raised_at = None;
    state.validate().expect("reset ack is valid");
    let bytes = state.to_canonical_bytes().expect("encode");
    assert_eq!(KsState::parse(&bytes).expect("parses"), state);
}

// ---------------------------------------------------------------------------------------------
// Sites and missing resources
// ---------------------------------------------------------------------------------------------

#[test]
fn a_missing_site_version_is_rebuilt_from_config_json() {
    let world = World::tripped50();
    world.hosting.remove_version(&VersionName(VERSION_1.into()));
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    assert!(changes(&plan).contains(&ReviveChange::RebuildSite {
        site: SITE.into(),
        prior_version: Some(VERSION_1.into())
    }));
    let applied = world.apply(&plan, now).expect("apply");
    assert!(
        applied
            .done
            .iter()
            .any(|line| line.contains("rebuilt site zcd-home")),
        "{applied:?}"
    );
    let created: Vec<HostingConfig> = world
        .hosting
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            HostingCall::CreateVersion { config, .. } => Some(config),
            _ => None,
        })
        .collect();
    // Rebuild + CDN purge, both with the recorded config.
    assert_eq!(created, vec![golden_config(), golden_config()]);
    assert_eq!(
        world.live_config(),
        (ReleaseKind::Deploy, Some(golden_config()))
    );
}

#[test]
fn missing_resources_are_reported_with_a_deploy_hint() {
    let world = World::tripped50();
    let gone = service("prompt-injection", "europe-west1");
    block_on(zcd_core::ports::RunApi::delete_service(&world.run, &gone)).expect("deleted");
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    assert!(changes(&plan).iter().any(|c| matches!(
        c,
        ReviveChange::Missing { name, .. } if name.ends_with("/prompt-injection")
    )));
    let applied = world.apply(&plan, now).expect("apply");
    assert_eq!(applied.missing.len(), 1, "{applied:?}");
    assert!(applied.missing[0].contains("zcd deploy"), "{applied:?}");
    assert!(world.state().restore_pending.is_none());
}

// ---------------------------------------------------------------------------------------------
// Refusals and plan/apply checks
// ---------------------------------------------------------------------------------------------

#[test]
fn nothing_tripped_means_nothing_to_revive() {
    let world = World::untripped();
    world.put_state(&golden("fresh.json"));
    for resume in [false, true] {
        assert_eq!(
            world
                .plan(&request(None, resume), at("2026-11-20T18:30:00Z"))
                .expect("plan"),
            RevivePlan::Nothing {
                project: project(),
                left_closed: Vec::new()
            }
        );
    }
    assert!(world.plans.is_empty());
}

#[test]
fn a_rebuilt_or_missing_state_is_refused() {
    let world = World::untripped();
    assert!(matches!(
        world.plan(&request(None, false), at("2026-11-22T07:00:00Z")),
        Err(ReviveError::StateMissing(_))
    ));
    world.put_state(&golden("rebuilt.json"));
    let err = world
        .plan(&request(None, false), at("2026-11-22T07:00:00Z"))
        .expect_err("rebuilt");
    assert!(
        err.to_string().contains("zcd doctor --repair-state"),
        "{err}"
    );
}

#[test]
fn drift_between_plan_and_apply_is_refused() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    // Spend grew: a new history line.
    world.put_history(
        &format!(
            "{}{}",
            history_line(NOV, "0.55", 50),
            history_line(NOV, "0.7", 50)
        ),
        NOV,
    );
    let err = world.apply(&plan, now).expect_err("drift");
    assert!(
        matches!(err, ReviveError::Apply(ApplyError::Drift { .. })),
        "{err:?}"
    );
    assert!(world.state_writes().is_empty());
}

#[test]
fn unlinked_billing_with_several_open_accounts_lists_them() {
    let world = World::tripped100_unlinked();
    let world = World {
        billing: FakeBilling::new()
            .with_account(BillingAccount {
                id: BillingAccountId(ACCOUNT.into()),
                display_name: "A".into(),
                open: true,
                currency_code: "EUR".into(),
            })
            .with_account(BillingAccount {
                id: BillingAccountId("111111-111111-111111".into()),
                display_name: "B".into(),
                open: true,
                currency_code: "EUR".into(),
            }),
        ..world
    };
    let err = world
        .plan(&request(None, false), at("2026-11-21T09:00:00Z"))
        .expect_err("ambiguous");
    let text = err.to_string();
    // The IDs are masked: the last four characters tell them apart.
    assert!(text.contains("…-0000, …-1111"), "{text}");
    assert!(
        text.contains("the kill switch recorded …-0000 before unlinking"),
        "{text}"
    );
    assert!(!text.contains(ACCOUNT), "{text}");

    // An end that no open account has is refused before anything is planned.
    let unknown = ReviveRequest {
        billing_account: Some(BillingAccountId("…-2222".into())),
        ..request(None, false)
    };
    let err = world
        .plan(&unknown, at("2026-11-21T09:00:00Z"))
        .expect_err("unknown suffix");
    assert!(err.to_string().contains("ends with `…-2222`"), "{err}");

    // --billing-account picks one by the end zcd printed; a different account than recorded is
    // a warning.
    let pick = ReviveRequest {
        billing_account: Some(BillingAccountId("…-1111".into())),
        ..request(None, false)
    };
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&pick, now).expect("plan");
    let RevivePlan::Planned { notes, .. } = &plan else {
        panic!("planned");
    };
    assert!(
        notes
            .iter()
            .any(|n| n.contains("not the one the kill switch recorded")),
        "{notes:?}"
    );
    let applied = world.apply(&plan, now).expect("apply");
    assert!(
        applied
            .warnings
            .iter()
            .any(|w| w.contains("billing account …-1111 is not the one")),
        "{applied:?}"
    );
}

#[test]
fn the_link_step_shows_the_account_masked_and_without_its_display_name() {
    let world = World::tripped100_unlinked();
    let plan = world
        .plan(&request(None, false), at("2026-11-21T09:00:00Z"))
        .expect("plan");
    let RevivePlan::Planned { spec, .. } = &plan else {
        panic!("planned");
    };
    let line = spec.describe(&spec.changes[0]);
    assert_eq!(
        line,
        format!("link billing account …-0000 to project {PROJECT} (step 1)")
    );
}

#[test]
fn without_the_account_list_a_short_form_names_the_recorded_account() {
    let world = World::tripped100_unlinked();
    let denied = || PortError::PermissionDenied {
        message: "billing.accounts.list".into(),
    };
    let now = at("2026-11-21T09:00:00Z");
    world.billing.fail_next(
        |call| matches!(call, BillingCall::ListBillingAccounts),
        denied(),
    );
    let recorded = ReviveRequest {
        billing_account: Some(BillingAccountId("…-0000".into())),
        ..request(None, false)
    };
    let plan = world.plan(&recorded, now).expect("plan");
    let RevivePlan::Planned { spec, .. } = &plan else {
        panic!("planned");
    };
    assert_eq!(spec.link_billing.as_deref(), Some(ACCOUNT));
    // Another end cannot be checked: the full ID is needed, and still accepted.
    world.billing.fail_next(
        |call| matches!(call, BillingCall::ListBillingAccounts),
        denied(),
    );
    let other = ReviveRequest {
        billing_account: Some(BillingAccountId("…-3333".into())),
        ..request(None, false)
    };
    let err = world
        .plan(&other, now)
        .expect_err("needs the full ID")
        .to_string();
    assert!(err.contains("cannot list your billing accounts"), "{err}");
    assert!(err.contains("pass the full ID"), "{err}");
    world.billing.fail_next(
        |call| matches!(call, BillingCall::ListBillingAccounts),
        denied(),
    );
    let full = ReviveRequest {
        billing_account: Some(BillingAccountId("111111-222222-333333".into())),
        ..request(None, false)
    };
    let plan = world.plan(&full, now).expect("plan");
    let RevivePlan::Planned { spec, .. } = &plan else {
        panic!("planned");
    };
    assert_eq!(spec.link_billing.as_deref(), Some("111111-222222-333333"));
    // Typed in lower case: taken in upper case, as Google spells it, so that an error quoting
    // it is masked.
    world.billing.fail_next(
        |call| matches!(call, BillingCall::ListBillingAccounts),
        denied(),
    );
    let lower = ReviveRequest {
        billing_account: Some(BillingAccountId("01ab23-45cd67-89ef01".into())),
        ..request(None, false)
    };
    let plan = world.plan(&lower, now).expect("plan");
    let RevivePlan::Planned { spec, .. } = &plan else {
        panic!("planned");
    };
    assert_eq!(spec.link_billing.as_deref(), Some("01AB23-45CD67-89EF01"));
}

#[test]
fn a_short_form_with_no_open_account_says_so() {
    let world = World::tripped100_unlinked();
    let world = World {
        billing: FakeBilling::new(),
        ..world
    };
    let pick = ReviveRequest {
        billing_account: Some(BillingAccountId("…-0000".into())),
        ..request(None, false)
    };
    let err = world
        .plan(&pick, at("2026-11-21T09:00:00Z"))
        .expect_err("no open account")
        .to_string();
    assert!(
        err.contains("no open billing account is visible to you"),
        "{err}"
    );
    assert!(!err.contains("cannot list"), "{err}");
    // A full ID is trusted on an empty list, as before: the link call decides.
    let full = ReviveRequest {
        billing_account: Some(BillingAccountId("111111-222222-333333".into())),
        ..request(None, false)
    };
    let plan = world
        .plan(&full, at("2026-11-21T09:00:00Z"))
        .expect("trusted");
    let RevivePlan::Planned { spec, .. } = &plan else {
        panic!("planned");
    };
    assert_eq!(spec.link_billing.as_deref(), Some("111111-222222-333333"));
}

#[test]
fn an_unreadable_state_while_unlinked_is_read_after_linking() {
    let world = World::tripped100_unlinked();
    let state = state_object(ProjectNumber(NUMBER));
    for _ in 0..2 {
        // Plan and the apply-time drift check both see GCS refuse the billing-less project.
        let state = state.clone();
        world.objects.fail_next(
            move |call| matches!(call, StateCall::Read(object) if *object == state),
            PortError::PermissionDenied {
                message: "The billing account for the owning project is disabled".into(),
            },
        );
    }
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    assert_eq!(
        changes(&plan),
        [
            ReviveChange::LinkBilling {
                account: ACCOUNT.into()
            },
            ReviveChange::ReadStateAfterLink
        ]
    );
    let applied = world.apply(&plan, now).expect("apply");
    assert!(
        applied.done[0].contains("linked billing account"),
        "{applied:?}"
    );
    assert_eq!(world.state().trip_level, TripLevel::L0);
    assert_eq!(world.ingress(), pre_trip_ingress());
    assert!(
        world
            .compute
            .calls()
            .iter()
            .any(|c| matches!(c, ComputeCall::StartInstance(_)))
    );
}

#[test]
fn a_revive_plan_is_a_revive_plan_body() {
    let world = World::tripped50();
    let plan = world
        .plan(&request(None, false), at("2026-11-20T18:30:00Z"))
        .expect("plan");
    let RevivePlan::Planned { stored, .. } = plan else {
        panic!("planned");
    };
    assert_eq!(stored.plan.body.kind(), "revive");
    assert!(matches!(stored.plan.body, PlanBody::Revive(_)));
}

/// The kill switch trips again (new spend) right after the first restore mark: revive must stop
/// opening things at once.
struct RetripAfterWrites<'a> {
    inner: &'a FakeStateStore,
    after: usize,
    writes: Mutex<usize>,
}

#[async_trait::async_trait]
impl zcd_core::ports::StateStore for RetripAfterWrites<'_> {
    async fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<ObjectName>, PortError> {
        self.inner.list(bucket, prefix).await
    }

    async fn read(
        &self,
        object: &ObjectName,
    ) -> Result<Option<zcd_core::ports::StoredObject>, PortError> {
        self.inner.read(object).await
    }

    async fn write(
        &self,
        object: &ObjectName,
        bytes: &[u8],
        precondition: zcd_core::ports::WritePrecondition,
    ) -> Result<zcd_core::ports::Generation, PortError> {
        let generation = self.inner.write(object, bytes, precondition).await?;
        let state_object = state_object(ProjectNumber(NUMBER));
        let mut writes = self.writes.lock().expect("lock");
        if *object == state_object {
            *writes += 1;
            if *writes == self.after {
                let mut state: serde_json::Value = serde_json::from_slice(bytes).expect("json");
                let tripped: serde_json::Value =
                    serde_json::from_slice(&golden("tripped50.json")).expect("json");
                state["trip_level"] = 50.into();
                state["intent"] = tripped["intent"].clone();
                return Ok(self.inner.put(&state_object, state.to_string().as_bytes()));
            }
        }
        Ok(generation)
    }
}

#[test]
fn a_new_trip_during_the_restore_stops_opening_anything() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    // Write 1 = ack, write 2 = mark of the first service; then the kill switch trips again.
    let store = RetripAfterWrites {
        inner: &world.objects,
        after: 2,
        writes: Mutex::new(0),
    };
    let RevivePlan::Planned { stored, .. } = &plan else {
        panic!("planned");
    };
    let ports = RevivePorts {
        objects: &store,
        ..world.ports()
    };
    let err =
        block_on(apply_revive(ports, &world.plans, &stored.id, None, now)).expect_err("stopped");
    assert!(matches!(err, ReviveError::TrippedAgain(50)), "{err:?}");
    let ingress = world.ingress();
    assert_eq!(
        ingress[&key(&service("my-blog", "europe-west1"))],
        Ingress::All,
        "restored before the new trip"
    );
    assert_eq!(
        ingress[&key(&service("prompt-injection", "europe-west1"))],
        Ingress::Internal,
        "never opened after the new trip"
    );
    assert_eq!(
        world.compute.status(&vm()),
        Some(InstanceStatus::Terminated)
    );
}

// ---------------------------------------------------------------------------------------------
// A lost history record of the tripping message
// ---------------------------------------------------------------------------------------------

/// `tripped100_unlinked` whose November history lost the 1.05 record (`nov`: what is left).
fn tripped100_lost_record(nov: Option<&str>) -> World {
    let world = World::tripped100_unlinked();
    let mut fresh = World::untripped();
    // Rebuild the bucket without the November history, keeping state and October.
    let state = world.state_bytes();
    fresh.objects = FakeStateStore::new();
    let world = World {
        objects: fresh.objects,
        ..world
    };
    world.put_state(&state);
    world.put_history(&history_line(OCT, "0.12", 0), OCT);
    if let Some(lines) = nov {
        world.put_history(lines, NOV);
    }
    drop(fresh.plans);
    world
}

fn floor_of(plan: &RevivePlan) -> Option<history::CostFloor> {
    changes(plan).iter().find_map(|change| match change {
        ReviveChange::WriteAck { floor, .. } => floor.clone(),
        _ => None,
    })
}

#[test]
fn a_lost_tripping_record_does_not_trip_or_unlink_again() {
    // 0.55 (50 %) recorded, 1.05 (100 %, unlink) lost, then `zcd revive`.
    let world = tripped100_lost_record(Some(&history_line(NOV, "0.55", 50)));
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let floor = floor_of(&plan).expect("floor in the plan");
    assert_eq!(floor.threshold, Amount::ONE);
    assert_eq!(floor.history, Some("0.55".parse().expect("amount")));
    let RevivePlan::Planned { spec, notes, .. } = &plan else {
        panic!("planned");
    };
    let ack_line = spec
        .changes
        .iter()
        .find(|c| matches!(c, ReviveChange::WriteAck { .. }))
        .map(|c| spec.describe(c))
        .expect("ack step");
    assert!(
        ack_line.contains(&format!(
            "{NOV} = 1 (floor from trip level 100 % = 1 of budget 1"
        )),
        "{ack_line}"
    );
    assert!(
        ack_line.contains(&format!("{OCT} = 0.12 (history)")),
        "{ack_line}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("no record of the message that tripped")),
        "{notes:?}"
    );

    let applied = world.apply(&plan, now).expect("apply");
    assert!(
        applied.warnings.iter().any(|w| w.contains("cost at ack")),
        "{applied:?}"
    );
    let ack = world.state().ack.expect("ack");
    assert_eq!(
        ack.cost_at_ack[&Timestamp::parse(NOV).expect("ts")].to_string(),
        "1"
    );
    // The next message with the same spend 1.05: level 0 (was: 50, every service closed).
    assert_eq!(rearm_level(&ack, NOV, "1.05", "1"), 0);
    // Only new spend trips again: +0.5 closes, +1.0 unlinks.
    assert_eq!(rearm_level(&ack, NOV, "1.5", "1"), 50);
    assert_eq!(rearm_level(&ack, NOV, "2", "1"), 100);
}

#[test]
fn a_single_jump_without_any_record_does_not_unlink_again() {
    // 0 → 1.05 in one message, its record lost: the history of November is empty.
    let world = tripped100_lost_record(None);
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    // Billing is unlinked: the budget cannot be read yet, 1 is assumed in the plan.
    assert_eq!(
        floor_of(&plan).map(|f| (f.threshold, f.history)),
        Some((Amount::ONE, None))
    );
    world.apply(&plan, now).expect("apply");
    // After linking, revive read the budget (1 EUR) for the floor.
    assert!(
        world
            .budgets
            .calls()
            .iter()
            .any(|c| matches!(c, BudgetsCall::ListBudgets(_))),
        "{:?}",
        world.budgets.calls()
    );
    let ack = world.state().ack.expect("ack");
    assert_eq!(
        ack.cost_at_ack[&Timestamp::parse(NOV).expect("ts")].to_string(),
        "1"
    );
    // Was: cost_at_ack 0 → the same 1.05 read as 100 % and unlinked billing again.
    assert_eq!(rearm_level(&ack, NOV, "1.05", "1"), 0);
}

#[test]
fn a_floor_ack_matches_the_python_golden_byte_for_byte() {
    // `revived_floor.json` of `killswitch/tests/golden.py`: one message 0 → 1.05 tripped
    // 100 % and unlinked billing; its history record was refused, so neither November nor
    // October has a history object. Revive (rearm) links billing, reads the budget (1) and
    // writes the floor: cost_at_ack {NOV: 1}, no October key.
    let world = World::tripped100_unlinked();
    let state = world.state_bytes();
    let world = World {
        objects: FakeStateStore::new(),
        ..world
    };
    world.put_state(&state);
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    world.apply(&plan, now).expect("apply");
    assert_golden(&world.state_writes()[0], "revived_floor.json");
}

#[test]
fn the_floor_uses_the_budget_amount_before_a_raise() {
    // The budget had been raised to 3 earlier; a jump to 3.2 tripped 100 % without a record.
    let world = tripped100_lost_record(None);
    block_on(zcd_core::ports::BudgetsApi::set_budget_amount(
        &world.budgets,
        &BudgetName(BUDGET.into()),
        &Money {
            currency_code: "EUR".into(),
            units: 3,
            nanos: 0,
        },
    ))
    .expect("raised earlier");
    let now = at("2026-11-21T09:00:00Z");
    // --raise-budget 7 is checked against 2 × 3 (the floor), not against 0.
    let plan = world.plan(&request(Some("7"), false), now).expect("plan");
    world.apply(&plan, now).expect("apply");
    let ack = world.state().ack.expect("ack");
    assert_eq!(
        ack.cost_at_ack[&Timestamp::parse(NOV).expect("ts")].to_string(),
        "3",
        "the budget before the raise (3), not the raised one (7)"
    );
    let raised = world
        .budgets
        .budget(&BudgetName(BUDGET.into()))
        .and_then(|b| b.amount)
        .map(|m| m.units);
    assert_eq!(raised, Some(7));
}

#[test]
fn raise_budget_is_refused_against_the_floor() {
    // Was: no record → current spend 0 → any amount passed, and the next message closed again.
    let world = tripped100_lost_record(Some(&history_line(NOV, "0.55", 50)));
    let err = world
        .plan(&request(Some("2"), false), at("2026-11-21T09:00:00Z"))
        .expect_err("refused");
    let text = err.to_string();
    assert!(matches!(err, ReviveError::BudgetTooLow { .. }), "{err:?}");
    assert!(text.contains("Use an amount > 2.00 (2 × 1.00)"), "{text}");
    assert!(
        world
            .plan(&request(Some("2.01"), false), at("2026-11-21T09:00:00Z"))
            .is_ok()
    );
}

#[test]
fn a_test_trip_gets_no_floor() {
    // `zcd killswitch test --level 50` tripped it: made-up spend, no floor (a second test at 50
    // must not read as 100).
    let world = World::tripped50();
    world.put_history(&test_line(NOV, "0.5", 50), NOV);
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    assert_eq!(floor_of(&plan), None);
    world.apply(&plan, now).expect("apply");
    let ack = world.state().ack.expect("ack");
    assert_eq!(
        ack.cost_at_ack[&Timestamp::parse(NOV).expect("ts")].to_string(),
        "0"
    );
}

// ---------------------------------------------------------------------------------------------
// A second revive in the same interval never weakens the ack
// ---------------------------------------------------------------------------------------------

/// What the kill switch writes when it trips again at 50 % in November after a revive: the ack
/// stays, a new intent, everything closed again. `history` is appended to November's history.
fn trip_again_at_50(world: &World, history: &str) {
    let mut state: serde_json::Value = serde_json::from_slice(&world.state_bytes()).expect("json");
    let golden: serde_json::Value =
        serde_json::from_slice(&golden("tripped50.json")).expect("json");
    state["trip_level"] = 50.into();
    state["trip_key"] = format!("{NOV}/50").into();
    state["trip_interval"] = NOV.into();
    state["tripped_at"] = "2026-11-22T10:00:00Z".into();
    state["intent"] = golden["intent"].clone();
    world.put_state(
        &KsState::parse(state.to_string().as_bytes())
            .expect("valid")
            .to_canonical_bytes()
            .expect("encode"),
    );
    let name = history::history_object_name(&Timestamp::parse(NOV).expect("interval"));
    let before = world
        .objects
        .object(&world.object(&name))
        .map(|o| o.bytes)
        .unwrap_or_default();
    world.put_history(
        &format!("{}{history}", String::from_utf8_lossy(&before)),
        NOV,
    );
    world.close_everything("50");
}

fn ack_costs_text(ack: &Ack) -> Vec<(String, String)> {
    ack.cost_at_ack
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.to_string()))
        .collect()
}

#[test]
fn a_second_revive_in_the_same_interval_keeps_the_hard_threshold_relative() {
    // The architect's reproduction: 0.55 → 1.05 (100 %, unlink) → revive → 1.6 trips the
    // relative 50 % (1.05 + 0.5) → second revive. Was: ack tripped 50, so the next 1.6 read as
    // `rearm-absolute-100` and unlinked billing again.
    let world = World::tripped100_unlinked();
    let first = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(None, false), first).expect("plan");
    world.apply(&plan, first).expect("first revive");
    let ack = world.state().ack.expect("ack");
    assert_eq!(
        (ack.tripped_level, ack_costs_text(&ack)),
        (
            TripLevel::L100,
            vec![
                (OCT.to_owned(), "0.12".to_owned()),
                (NOV.to_owned(), "1.05".to_owned())
            ]
        )
    );
    assert_eq!(rearm_level(&ack, NOV, "1.6", "1"), 50, "1.6 ≥ 1.05 + 0.5");

    trip_again_at_50(&world, &history_line(NOV, "1.6", 50));
    let second = at("2026-11-22T12:00:00Z");
    let plan = world.plan(&request(None, false), second).expect("plan");
    let RevivePlan::Planned { spec, notes, .. } = &plan else {
        panic!("planned");
    };
    assert!(
        spec.changes.iter().any(|c| matches!(
            c,
            ReviveChange::WriteAck {
                tripped_level: TripLevel::L100,
                ..
            }
        )),
        "{:?}",
        spec.changes
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("does not turn absolute again")),
        "{notes:?}"
    );
    let applied = world.apply(&plan, second).expect("second revive");
    assert!(
        applied
            .warnings
            .iter()
            .any(|w| w.contains("keeps the higher tripped level and spend")),
        "{applied:?}"
    );

    let ack = world.state().ack.expect("ack");
    assert_eq!(ack.mode, AckMode::Rearm);
    assert_eq!(
        ack.acked_through_interval.as_ref().map(Timestamp::as_str),
        Some(NOV)
    );
    assert_eq!(
        ack.tripped_level,
        TripLevel::L100,
        "max(earlier ack 100, trip 50): both thresholds stay relative"
    );
    assert_eq!(
        ack_costs_text(&ack),
        vec![
            (OCT.to_owned(), "0.12".to_owned()),
            (NOV.to_owned(), "1.6".to_owned())
        ]
    );
    assert_eq!((ack.budget_amount, ack.raised_at.as_ref()), (None, None));
    // Same spend: nothing closes, nothing unlinks; only new spend trips again.
    assert_eq!(rearm_level(&ack, NOV, "1.6", "1"), 0);
    assert_eq!(rearm_level(&ack, NOV, "2.1", "1"), 50);
    assert_eq!(rearm_level(&ack, NOV, "2.6", "1"), 100);
}

#[test]
fn a_second_revive_keeps_the_earlier_spend_when_the_history_has_less() {
    // The second trip's record is lost and the October history object too: the November floor
    // (1.05 + 0.5) applies and October comes from the earlier ack.
    let world = World::tripped100_unlinked();
    let first = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(None, false), first).expect("plan");
    world.apply(&plan, first).expect("first revive");
    trip_again_at_50(&world, "");
    let oct = history::history_object_name(&Timestamp::parse(OCT).expect("interval"));
    world.objects.put(&world.object(&oct), b"");
    let second = at("2026-11-22T12:00:00Z");
    let plan = world.plan(&request(None, false), second).expect("plan");
    let kept = changes(&plan).iter().find_map(|c| match c {
        ReviveChange::WriteAck { kept, floor, .. } => Some((kept.clone(), floor.clone())),
        _ => None,
    });
    let (kept, floor) = kept.expect("ack step");
    assert_eq!(
        kept.iter().map(Timestamp::as_str).collect::<Vec<_>>(),
        vec![OCT]
    );
    let RevivePlan::Planned { spec, .. } = &plan else {
        panic!("planned");
    };
    let line = spec
        .changes
        .iter()
        .find(|c| matches!(c, ReviveChange::WriteAck { .. }))
        .map(|c| spec.describe(c))
        .expect("ack step");
    assert!(
        line.contains(&format!(
            "{OCT} = 0.12 (kept from the earlier ack of this interval)"
        )),
        "{line}"
    );
    assert!(line.contains("tripped level 100"), "{line}");
    assert_eq!(
        floor.map(|f| f.threshold.to_string()),
        Some("1.55".to_owned())
    );
    world.apply(&plan, second).expect("second revive");
    let ack = world.state().ack.expect("ack");
    assert_eq!(ack.tripped_level, TripLevel::L100);
    assert_eq!(
        ack_costs_text(&ack),
        vec![
            (OCT.to_owned(), "0.12".to_owned()),
            (NOV.to_owned(), "1.55".to_owned())
        ]
    );
    assert_eq!(rearm_level(&ack, NOV, "1.6", "1"), 0);
}

#[test]
fn a_raise_below_an_earlier_raise_of_the_interval_is_refused() {
    // Raised to 3 at 1.05, then a `zcd killswitch test --level 50` tripped it (made-up spend):
    // 2.5 passes the spend check (> 2 × 1.05) but would lower the thresholds the raise set.
    let world = World::tripped100_unlinked();
    let first = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(Some("3"), false), first).expect("plan");
    world.apply(&plan, first).expect("raise to 3");
    trip_again_at_50(&world, &test_line(NOV, "1.5", 50));
    let second = at("2026-11-22T12:00:00Z");
    let err = world
        .plan(&request(Some("2.5"), false), second)
        .expect_err("refused");
    let text = err.to_string();
    assert!(
        matches!(err, ReviveError::RaiseBelowEarlierRaise { .. }),
        "{err:?}"
    );
    assert!(text.contains("already raised the budget to 3.00"), "{text}");
    assert!(text.contains("Use --raise-budget 3.00 or more"), "{text}");
    assert!(world.plans.is_empty());
    // The same amount again is not lower: accepted, and the ack keeps level and spend.
    let plan = world
        .plan(&request(Some("3"), false), second)
        .expect("plan");
    world.apply(&plan, second).expect("second raise");
    let ack = world.state().ack.expect("ack");
    assert_eq!(ack.mode, AckMode::RaiseBudget);
    assert_eq!(ack.budget_amount, Some(Amount::from_units(3)));
    assert_eq!(ack.tripped_level, TripLevel::L100);
    assert_eq!(
        ack.raised_at.as_ref().map(Timestamp::as_str),
        Some("2026-11-22T12:00:00Z")
    );
    assert_eq!(
        ack_costs_text(&ack),
        vec![
            (OCT.to_owned(), "0.12".to_owned()),
            (NOV.to_owned(), "1.05".to_owned())
        ]
    );
}

#[test]
fn acknowledge_never_lowers_an_earlier_raise_of_the_interval() {
    // The pure transition keeps the larger amount even without the plan-time refusal.
    let world = World::tripped100_unlinked();
    let first = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(Some("3"), false), first).expect("plan");
    world.apply(&plan, first).expect("raise to 3");
    trip_again_at_50(&world, "");
    let mut state = world.state();
    let costs = state.ack.as_ref().expect("ack").cost_at_ack.clone();
    let at = Timestamp::parse("2026-11-22T12:00:00Z").expect("ts");
    zcd_core::reconcile::revive::acknowledge(
        &mut state,
        Some(("2.5".parse().expect("amount"), at)),
        BTreeMap::new(),
    );
    let ack = state.ack.expect("ack");
    assert_eq!(ack.budget_amount, Some(Amount::from_units(3)));
    assert_eq!(ack.tripped_level, TripLevel::L100);
    assert_eq!(ack.cost_at_ack, costs, "older keys and values are kept");
}

// ---------------------------------------------------------------------------------------------
// A rearm after a raise of the same interval records the trip level now
// ---------------------------------------------------------------------------------------------

/// November's history line of a message that tripped 50 % against a raised budget of 5.
fn raised_history_line(cost: &str) -> String {
    history_line(NOV, cost, 50).replace("\"budget\":\"1\"", "\"budget\":\"5\"")
}

#[test]
fn a_rearm_after_a_raise_of_the_interval_keeps_the_hard_threshold_absolute() {
    // 1.05 (100 %, unlink) → revive --raise-budget 5 → 2.6 trips 50 % against B = 5 → revive
    // (rearm). The raised ack's level 100 belongs to the trip before the raise; inheriting it
    // kept the hard 100 % relative (2.6 + 5 = 7.6). The ack records 50, so 5.0 = 1.0 × B unlinks
    // The spend still keeps the maximum of the interval.
    let world = World::tripped100_unlinked();
    let first = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(Some("5"), false), first).expect("plan");
    world.apply(&plan, first).expect("raise to 5");
    assert_eq!(
        world.state().ack.expect("ack").tripped_level,
        TripLevel::L100
    );
    trip_again_at_50(&world, &raised_history_line("2.6"));

    let second = at("2026-11-22T12:00:00Z");
    let plan = world.plan(&request(None, false), second).expect("plan");
    let RevivePlan::Planned { spec, notes, .. } = &plan else {
        panic!("planned");
    };
    assert!(
        spec.changes.iter().any(|c| matches!(
            c,
            ReviveChange::WriteAck {
                mode: AckMode::Rearm,
                tripped_level: TripLevel::L50,
                ..
            }
        )),
        "{:?}",
        spec.changes
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("records the trip level now") && n.contains("absolute again")),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("hard 100 % threshold stays absolute")),
        "{notes:?}"
    );
    let applied = world.apply(&plan, second).expect("rearm");
    assert!(
        applied
            .warnings
            .iter()
            .any(|w| w.contains("records the trip level now, 50 %")),
        "{applied:?}"
    );

    let ack = world.state().ack.expect("ack");
    assert_eq!(ack.mode, AckMode::Rearm);
    assert_eq!(
        ack.tripped_level,
        TripLevel::L50,
        "the trip level now, not the raised ack's 100"
    );
    assert_eq!(
        ack_costs_text(&ack),
        vec![
            (OCT.to_owned(), "0.12".to_owned()),
            (NOV.to_owned(), "2.6".to_owned())
        ]
    );
    assert_eq!((ack.budget_amount, ack.raised_at.as_ref()), (None, None));
    // B = 5: the 50 % stays relative (2.6 + 2.5 = 5.1), the hard 100 % is absolute at 5.
    assert_eq!(rearm_level(&ack, NOV, "2.6", "5"), 0);
    assert_eq!(rearm_level(&ack, NOV, "4.9", "5"), 0);
    assert_eq!(rearm_level(&ack, NOV, "5", "5"), 100, "1.0 × B unlinks");
}

#[test]
fn acknowledge_takes_the_trip_level_now_only_for_a_rearm_after_a_raise() {
    // The pure transition: a rearm after the raise records 50 and keeps the spend; a second
    // raise keeps the higher level.
    let world = World::tripped100_unlinked();
    let first = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(Some("5"), false), first).expect("plan");
    world.apply(&plan, first).expect("raise to 5");
    trip_again_at_50(&world, "");
    let state = world.state();
    let costs = state.ack.as_ref().expect("ack").cost_at_ack.clone();
    let at = Timestamp::parse("2026-11-22T12:00:00Z").expect("ts");

    let mut rearmed = state.clone();
    zcd_core::reconcile::revive::acknowledge(&mut rearmed, None, BTreeMap::new());
    let ack = rearmed.ack.expect("ack");
    assert_eq!(
        (ack.mode, ack.tripped_level),
        (AckMode::Rearm, TripLevel::L50)
    );
    assert_eq!(ack.cost_at_ack, costs, "the spend keeps the maximum");
    assert_eq!((ack.budget_amount, ack.raised_at), (None, None));

    let mut raised = state;
    zcd_core::reconcile::revive::acknowledge(
        &mut raised,
        Some(("6".parse().expect("amount"), at)),
        BTreeMap::new(),
    );
    let ack = raised.ack.expect("ack");
    assert_eq!(
        (ack.mode, ack.tripped_level),
        (AckMode::RaiseBudget, TripLevel::L100)
    );
}

// ---------------------------------------------------------------------------------------------
// Billing linked, then a failure before the ack
// ---------------------------------------------------------------------------------------------

#[test]
fn a_budgets_error_after_linking_says_billing_is_linked_and_a_rerun_continues() {
    // Billing unlinked, the tripping record lost: apply links billing, then reads the budget for
    // the floor, and the Budgets API refuses.
    let world = tripped100_lost_record(None);
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    world.budgets.fail_next(
        |call| matches!(call, BudgetsCall::ListBudgets(_)),
        PortError::PermissionDenied {
            message: "403 billing.budgets.list".into(),
        },
    );
    let before = world.state_bytes();
    let err = world.apply(&plan, now).expect_err("budgets refused");
    let text = err.to_string();
    assert!(
        matches!(err, ReviveError::LinkedThenFailed { .. }),
        "{err:?}"
    );
    assert!(text.contains("403 billing.budgets.list"), "{text}");
    assert!(
        text.contains(&format!(
            "Billing account …-0000 is now linked to {PROJECT}"
        )),
        "{text}"
    );
    assert!(text.contains("run `zcd revive` again"), "{text}");
    assert!(text.contains("done: linked billing account"), "{text}");
    // Billing is linked, nothing else changed.
    let info = block_on(zcd_core::ports::BillingApi::billing_info(
        &world.billing,
        &project(),
    ))
    .expect("info");
    assert!(info.enabled);
    assert_eq!(world.state_bytes(), before);
    assert!(world.state_writes().is_empty());
    assert!(world.run.calls().is_empty());

    // Running `zcd revive` again continues with billing linked.
    let plan = world.plan(&request(None, false), now).expect("plan again");
    assert!(
        !changes(&plan)
            .iter()
            .any(|c| matches!(c, ReviveChange::LinkBilling { .. })),
        "{plan:?}"
    );
    world.apply(&plan, now).expect("rerun");
    let ack = world.state().ack.expect("ack");
    assert_eq!(
        ack.cost_at_ack[&Timestamp::parse(NOV).expect("ts")].to_string(),
        "1"
    );
    assert_eq!(world.ingress(), pre_trip_ingress());
}

#[test]
fn a_failure_without_linking_is_reported_as_is() {
    // Billing was linked all along: no "now linked" wrapper.
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(Some("3"), false), now).expect("plan");
    world.budgets.fail_next(
        |call| matches!(call, BudgetsCall::SetBudgetAmount { .. }),
        PortError::Unavailable {
            message: "503".into(),
        },
    );
    let err = world.apply(&plan, now).expect_err("budgets refused");
    assert!(matches!(err, ReviveError::Port(_)), "{err:?}");
}

// ---------------------------------------------------------------------------------------------
// The kill switch trips again while revive opens things
// ---------------------------------------------------------------------------------------------

/// Trips the kill switch again (50 %, intent of `tripped50.json`) on the first state read after
/// `trigger` turns true; every other call goes to the fake.
struct TripWhen<'a> {
    inner: &'a FakeStateStore,
    trigger: Box<dyn Fn() -> bool + Send + Sync + 'a>,
    tripped: Mutex<bool>,
}

#[async_trait::async_trait]
impl zcd_core::ports::StateStore for TripWhen<'_> {
    async fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<ObjectName>, PortError> {
        self.inner.list(bucket, prefix).await
    }

    async fn read(
        &self,
        object: &ObjectName,
    ) -> Result<Option<zcd_core::ports::StoredObject>, PortError> {
        let state_object = state_object(ProjectNumber(NUMBER));
        if *object == state_object {
            let mut tripped = self.tripped.lock().expect("lock");
            if !*tripped && (self.trigger)() {
                *tripped = true;
                let current = self.inner.object(&state_object).expect("state");
                let mut state: serde_json::Value =
                    serde_json::from_slice(&current.bytes).expect("json");
                let golden: serde_json::Value =
                    serde_json::from_slice(&golden("tripped50.json")).expect("json");
                state["trip_level"] = 50.into();
                state["intent"] = golden["intent"].clone();
                self.inner.put(&state_object, state.to_string().as_bytes());
            }
        }
        self.inner.read(object).await
    }

    async fn write(
        &self,
        object: &ObjectName,
        bytes: &[u8],
        precondition: zcd_core::ports::WritePrecondition,
    ) -> Result<zcd_core::ports::Generation, PortError> {
        self.inner.write(object, bytes, precondition).await
    }
}

fn apply_with(world: &World, store: &TripWhen<'_>, plan: &RevivePlan) -> ReviveError {
    let RevivePlan::Planned { stored, .. } = plan else {
        panic!("planned");
    };
    let ports = RevivePorts {
        objects: store,
        ..world.ports()
    };
    block_on(apply_revive(
        ports,
        &world.plans,
        &stored.id,
        None,
        at("2026-11-20T18:30:00Z"),
    ))
    .expect_err("stopped by the new trip")
}

#[test]
fn a_service_opened_right_before_a_new_trip_is_closed_again() {
    let world = World::tripped50();
    let plan = world
        .plan(&request(None, false), at("2026-11-20T18:30:00Z"))
        .expect("plan");
    let first = service("my-blog", "europe-west1");
    let run = &world.run;
    let watched = first.clone();
    let store = TripWhen {
        inner: &world.objects,
        // The kill switch trips right after revive opened the first service, before its mark.
        trigger: Box::new(move || {
            run.service(&watched)
                .is_some_and(|s| s.ingress == Ingress::All)
        }),
        tripped: Mutex::new(false),
    };
    let err = apply_with(&world, &store, &plan);
    let text = err.to_string();
    assert!(
        matches!(&err, ReviveError::TrippedAgainWhileOpening { level: 50, item, .. }
            if item.ends_with("/my-blog")),
        "{err:?}"
    );
    assert!(text.contains("closed again"), "{text}");
    // Closed again and not marked restored: the next revive opens it.
    assert_eq!(world.ingress()[&key(&first)], Ingress::Internal);
    let state = world.state();
    assert_eq!(state.trip_level, TripLevel::L50);
    let pending = state.restore_pending.expect("restore_pending kept");
    assert!(pending.restored.services.is_empty(), "{pending:?}");
    // Nothing after it was opened.
    assert_eq!(
        world.ingress()[&key(&service("prompt-injection", "europe-west1"))],
        Ingress::Internal
    );
    assert_eq!(
        world.compute.status(&vm()),
        Some(InstanceStatus::Terminated)
    );
}

#[test]
fn a_site_released_right_before_a_new_trip_is_disabled_again() {
    let world = World::tripped50();
    let plan = world
        .plan(&request(None, false), at("2026-11-20T18:30:00Z"))
        .expect("plan");
    let hosting = &world.hosting;
    let store = TripWhen {
        inner: &world.objects,
        trigger: Box::new(move || {
            hosting
                .releases(&SiteId(SITE.into()))
                .last()
                .is_some_and(|r| r.kind != ReleaseKind::SiteDisable)
        }),
        tripped: Mutex::new(false),
    };
    let err = apply_with(&world, &store, &plan);
    assert!(
        matches!(&err, ReviveError::TrippedAgainWhileOpening { item, undo, .. }
            if item == "site zcd-home" && undo.contains("disabled again")),
        "{err:?}"
    );
    assert!(
        world
            .hosting
            .calls()
            .iter()
            .any(|c| matches!(c, HostingCall::DisableSite(site) if site.0 == SITE))
    );
    assert_eq!(world.live_config().0, ReleaseKind::SiteDisable);
    // The VM after it was never started.
    assert_eq!(
        world.compute.status(&vm()),
        Some(InstanceStatus::Terminated)
    );
}

#[test]
fn a_vm_started_right_before_a_new_trip_is_reported_with_the_stop_command() {
    let world = World::tripped50();
    let plan = world
        .plan(&request(None, false), at("2026-11-20T18:30:00Z"))
        .expect("plan");
    let compute = &world.compute;
    let store = TripWhen {
        inner: &world.objects,
        trigger: Box::new(move || compute.status(&vm()) == Some(InstanceStatus::Running)),
        tripped: Mutex::new(false),
    };
    let err = apply_with(&world, &store, &plan);
    let text = err.to_string();
    assert!(
        matches!(&err, ReviveError::TrippedAgainWhileOpening { item, .. } if item.starts_with("VM ")),
        "{err:?}"
    );
    assert!(
        text.contains("gcloud compute instances stop pg-micro --zone us-central1-a"),
        "{text}"
    );
    let pending = world.state().restore_pending.expect("restore_pending kept");
    assert!(pending.restored.vms.is_empty(), "{pending:?}");
}

#[test]
fn a_trip_right_after_the_ack_keeps_the_mirrors() {
    let world = World::tripped50();
    let plan = world
        .plan(&request(None, false), at("2026-11-20T18:30:00Z"))
        .expect("plan");
    let objects = &world.objects;
    let state_name = state_object(ProjectNumber(NUMBER));
    let store = TripWhen {
        inner: &world.objects,
        // Right after the ack (trip_level 0 in the stored state).
        trigger: Box::new(move || {
            objects
                .object(&state_name)
                .and_then(|o| KsState::parse(&o.bytes).ok())
                .is_some_and(|s| s.trip_level == TripLevel::L0)
        }),
        tripped: Mutex::new(false),
    };
    let err = apply_with(&world, &store, &plan);
    assert!(matches!(err, ReviveError::TrippedAgain(50)), "{err:?}");
    // The mirror still says 50 (CI keeps refusing), nothing was opened.
    let ks = world
        .run
        .service(&killswitch_service(&project()))
        .expect("kill switch");
    assert_eq!(
        ks.labels.get(LABEL_KS_LEVEL).map(String::as_str),
        Some("50")
    );
    for (full, ingress) in world.ingress() {
        if pre_trip_ingress()[&full] != Ingress::Internal {
            assert_eq!(ingress, Ingress::Internal, "{full}");
        }
    }
}

#[test]
fn service_level_scaling_the_kill_switch_set_back_is_restored_with_its_mirror_removed() {
    use zcd_core::ks_state::{PriorScaling, ScalingMode};
    use zcd_core::ports::ServiceScaling;
    use zcd_core::reconcile::revive::LABEL_PREV_SCALING;

    let world = World::tripped50();
    world.put_state(&golden("tripped50_scaling.json"));
    let exposed = service("my-blog", "europe-west1");
    let worker = service("private-worker", "us-central1");
    // What the kill switch did: nothing kept at the service level (the maximum stays), the
    // prior setting in a mirror label.
    for (name, label) in [
        (&exposed, "auto-min2-max20"),
        (&worker, "manual-min0-manual3"),
    ] {
        let mut live = world.run.service(name).expect("service");
        live.labels
            .insert(LABEL_PREV_SCALING.to_owned(), label.to_owned());
        // Automatic keeps its maximum; manual stays manual with 0 instances.
        live.scaling = if name == &exposed {
            ServiceScaling {
                max_instances: Some(20),
                ..ServiceScaling::default()
            }
        } else {
            ServiceScaling {
                manual: true,
                min_instances: 0,
                max_instances: None,
                manual_instances: Some(0),
            }
        };
        world.run.insert_service(live);
    }
    let warm = PriorScaling {
        scaling_mode: ScalingMode::Automatic,
        min_instance_count: 2,
        max_instance_count: Some(20),
        manual_instance_count: None,
    };
    let manual = PriorScaling {
        scaling_mode: ScalingMode::Manual,
        min_instance_count: 0,
        max_instance_count: None,
        manual_instance_count: Some(3),
    };
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let planned = changes(&plan);
    for (name, scaling) in [(&exposed, warm), (&worker, manual)] {
        assert!(
            planned.contains(&ReviveChange::RestoreScaling {
                service: key(name),
                scaling,
            }),
            "{planned:?}"
        );
    }
    // private-worker was internal before the trip: only its scaling comes back.
    assert!(!planned.iter().any(|c| matches!(
        c,
        ReviveChange::OpenService { service, .. } if service == &key(&worker)
    )));
    let RevivePlan::Planned { spec, .. } = &plan else {
        panic!("{plan:?}")
    };
    let text: Vec<String> = planned.iter().map(|c| spec.describe(c)).collect();
    assert!(
        text.iter().any(|line| line.contains(
            "restore the service-level scaling of projects/zcd-home-4f2a1c/locations/us-central1/\
             services/private-worker: manual, 0 instance(s) → manual, 3 instance(s)"
        )),
        "{text:#?}"
    );
    assert!(
        text.iter().any(|line| line.contains(
            "restore the service-level scaling of projects/zcd-home-4f2a1c/locations/europe-west1/\
             services/my-blog: automatic, min 0 → automatic, min 2, max 20"
        )),
        "{text:#?}"
    );
    assert!(
        text.iter()
            .any(|line| line.contains("zcd-prev-ingress and zcd-prev-scaling mirrors")),
        "{text:#?}"
    );

    world.apply(&plan, now).expect("apply");
    // The first item mark is byte for byte the Python model's.
    assert_golden(&world.state_writes()[1], "restore_pending_scaling.json");
    assert_eq!(
        world.run.service(&exposed).expect("exposed").scaling,
        ServiceScaling::from(warm)
    );
    let worker_live = world.run.service(&worker).expect("worker");
    assert_eq!(worker_live.scaling, ServiceScaling::from(manual));
    assert_eq!(worker_live.ingress, Ingress::Internal);
    assert_eq!(world.ingress(), pre_trip_ingress());
    for name in [&exposed, &worker] {
        let labels = world.run.service(name).expect("service").labels;
        assert!(
            !labels.contains_key(LABEL_PREV_SCALING) && !labels.contains_key(LABEL_PREV_INGRESS),
            "{labels:?}"
        );
    }
}

/// The tripped50 scaling world with the services the way the kill switch left them: nothing
/// kept at the service level (automatic keeps its maximum, manual stays manual with 0).
fn scaling_world() -> World {
    use zcd_core::ports::ServiceScaling;

    let world = World::tripped50();
    world.put_state(&golden("tripped50_scaling.json"));
    world.run.simulate_scaling_change(
        &service("my-blog", "europe-west1"),
        ServiceScaling {
            max_instances: Some(20),
            ..ServiceScaling::default()
        },
    );
    world.run.simulate_scaling_change(
        &service("private-worker", "us-central1"),
        ServiceScaling {
            manual: true,
            min_instances: 0,
            max_instances: None,
            manual_instances: Some(0),
        },
    );
    world
}

#[test]
fn a_refused_scaling_restore_is_a_warning_and_the_revive_goes_on() {
    let world = scaling_world();
    let exposed = service("my-blog", "europe-west1");
    let refused = exposed.clone();
    world.run.fail_next(
        move |call| matches!(call, RunCall::SetScaling { name, .. } if *name == refused),
        PortError::PermissionDenied {
            message: "403 from services.patch".into(),
        },
    );
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let applied = world.apply(&plan, now).expect("the revive goes on");
    assert!(
        applied.warnings.iter().any(|w| w.contains("was refused")
            && w.contains(
                "gcloud run services update my-blog --region europe-west1 --project \
                 zcd-home-4f2a1c --scaling auto --min 2 --max 20"
            )),
        "{applied:?}"
    );
    // Ingress, the other service's scaling, sites and VMs came back all the same.
    assert_eq!(world.ingress(), pre_trip_ingress());
    assert_eq!(
        world
            .run
            .service(&service("private-worker", "us-central1"))
            .expect("worker")
            .scaling
            .always_on(),
        3
    );
    assert_eq!(world.compute.status(&vm()), Some(InstanceStatus::Running));
    assert_eq!(
        world
            .run
            .service(&exposed)
            .expect("exposed")
            .scaling
            .always_on(),
        0
    );
    assert!(world.state().restore_pending.is_none());
}

#[test]
fn a_transient_scaling_restore_failure_stops_and_resume_says_it_is_already_restored() {
    let world = scaling_world();
    let exposed = service("my-blog", "europe-west1");
    let first = exposed.clone();
    world.run.fail_next(
        move |call| matches!(call, RunCall::SetScaling { name, .. } if *name == first),
        PortError::Unavailable {
            message: "503 from services.patch".into(),
        },
    );
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let err = world.apply(&plan, now).expect_err("interrupted");
    assert!(err.to_string().contains("zcd revive --resume"), "{err}");

    // Scaling restored, then the ingress patch fails: the item stays unmarked.
    let second = exposed.clone();
    world.run.fail_next(
        move |call| matches!(call, RunCall::SetIngress { name, .. } if *name == second),
        PortError::Unavailable {
            message: "503 from services.patch".into(),
        },
    );
    let resume = world.plan(&request(None, true), now).expect("resume plan");
    world.apply(&resume, now).expect_err("interrupted again");
    assert_eq!(
        world
            .run
            .service(&exposed)
            .expect("exposed")
            .scaling
            .always_on(),
        2
    );
    let resume = world.plan(&request(None, true), now).expect("resume plan");
    let applied = world.apply(&resume, now).expect("resumed");
    assert!(
        applied.unchanged.iter().any(|line| line.contains("my-blog")
            && line.contains("service-level scaling is already restored")),
        "{applied:?}"
    );
    assert!(
        !applied
            .unchanged
            .iter()
            .any(|line| line.contains("set again meanwhile")),
        "{applied:?}"
    );
    assert_eq!(world.ingress(), pre_trip_ingress());
}

#[test]
fn a_service_closed_again_says_when_its_scaling_reset_failed() {
    use zcd_core::ports::ServiceScaling;

    let world = scaling_world();
    let plan = world
        .plan(&request(None, false), at("2026-11-20T18:30:00Z"))
        .expect("plan");
    let first = service("my-blog", "europe-west1");
    let run = &world.run;
    let watched = first.clone();
    let store = TripWhen {
        inner: &world.objects,
        // The kill switch trips right after revive restored the first service.
        trigger: Box::new(move || {
            run.service(&watched)
                .is_some_and(|s| s.ingress == Ingress::All && s.scaling.always_on() == 2)
        }),
        tripped: Mutex::new(false),
    };
    let reset = first.clone();
    world.run.fail_next(
        move |call| {
            matches!(call, RunCall::SetScaling { name, scaling }
            if *name == reset && scaling.always_on() == 0)
        },
        PortError::Unavailable {
            message: "503 from services.patch".into(),
        },
    );
    let err = apply_with(&world, &store, &plan);
    assert!(
        matches!(&err, ReviveError::TrippedAgainWhileOpening { undo, .. }
            if undo.contains("closed again")
                && undo.contains("resetting its service-level scaling failed")
                && undo.contains("--scaling auto --min 0")),
        "{err:?}"
    );
    let live = world.run.service(&first).expect("exposed");
    assert_eq!(live.ingress, Ingress::Internal);
    assert_eq!(
        live.scaling,
        ServiceScaling {
            min_instances: 2,
            max_instances: Some(20),
            ..ServiceScaling::default()
        }
    );
}

#[test]
fn a_scaling_set_again_before_revive_is_left_as_it_is() {
    use zcd_core::ports::ServiceScaling;

    let world = World::tripped50();
    world.put_state(&golden("tripped50_scaling.json"));
    let exposed = service("my-blog", "europe-west1");
    // Someone set a minimum again while the project was closed: revive keeps it.
    let mine = ServiceScaling {
        min_instances: 1,
        ..ServiceScaling::default()
    };
    world.run.simulate_scaling_change(&exposed, mine);
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    assert!(!changes(&plan).iter().any(|c| matches!(
        c,
        ReviveChange::RestoreScaling { service, .. } if service == &key(&exposed)
    )));
    let applied = world.apply(&plan, now).expect("apply");
    assert_eq!(world.run.service(&exposed).expect("exposed").scaling, mine);
    assert!(
        applied
            .unchanged
            .iter()
            .any(|line| line.contains("service-level scaling was set again")),
        "{applied:?}"
    );
}

#[test]
fn a_trip_after_the_restore_keeps_the_prev_ingress_mirrors() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let objects = &world.objects;
    let state_name = state_object(ProjectNumber(NUMBER));
    let store = TripWhen {
        inner: &world.objects,
        // Right after restore_pending was archived and cleared.
        trigger: Box::new(move || {
            objects
                .object(&state_name)
                .and_then(|o| KsState::parse(&o.bytes).ok())
                .is_some_and(|s| s.trip_level == TripLevel::L0 && s.restore_pending.is_none())
        }),
        tripped: Mutex::new(false),
    };
    let RevivePlan::Planned { stored, .. } = &plan else {
        panic!("planned");
    };
    let ports = RevivePorts {
        objects: &store,
        ..world.ports()
    };
    let applied =
        block_on(apply_revive(ports, &world.plans, &stored.id, None, now)).expect("applied");
    assert!(
        applied
            .warnings
            .iter()
            .any(|w| w.contains("tripped again") && w.contains("zcd-prev-ingress")),
        "{applied:?}"
    );
    // The mirrors stay as rebuild evidence of the new trip.
    let labels = world
        .run
        .service(&service("my-blog", "europe-west1"))
        .expect("service")
        .labels;
    assert!(labels.contains_key(LABEL_PREV_INGRESS), "{labels:?}");
}

// ---------------------------------------------------------------------------------------------
// Sites re-enabled without a record, and edited plans
// ---------------------------------------------------------------------------------------------

#[test]
fn every_site_to_re_enable_is_warned_about() {
    let world = World::tripped50();
    let plan = world
        .plan(&request(None, false), at("2026-11-20T18:30:00Z"))
        .expect("plan");
    let RevivePlan::Planned { notes, .. } = &plan else {
        panic!("planned");
    };
    assert!(
        notes
            .iter()
            .any(|n| n.starts_with("warning: site zcd-home is disabled")
                && n.contains("disable it again after the revive")),
        "{notes:?}"
    );
}

/// Stores an edited copy of `plan` under a fresh id (live snapshot) and applies it.
fn apply_edited(
    world: &World,
    plan: &RevivePlan,
    edit: impl FnOnce(&mut ReviveSpec),
) -> ReviveError {
    let RevivePlan::Planned { spec, .. } = plan else {
        panic!("planned");
    };
    let mut spec = spec.clone();
    edit(&mut spec);
    let body = PlanBody::Revive(Box::new(spec));
    let snapshot = block_on(zcd_core::plan::CurrentState::snapshot(
        &zcd_core::reconcile::revive::ReviveState::new(world.ports()),
        &project(),
        &body,
    ))
    .expect("snapshot");
    let now = at("2026-11-21T09:00:00Z");
    let stored =
        zcd_core::plan::store_plan(&project(), body, snapshot, &world.plans, now).expect("stored");
    block_on(apply_revive(
        world.ports(),
        &world.plans,
        &stored.id,
        None,
        now,
    ))
    .expect_err("an edited plan is refused")
}

#[test]
fn an_edited_revive_plan_cannot_change_the_amount_or_the_account() {
    let world = World::tripped100_unlinked();
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(Some("3"), false), now).expect("plan");
    let err = apply_edited(&world, &plan, |spec| {
        for change in &mut spec.changes {
            if let ReviveChange::RaiseBudget { to, .. } = change {
                *to = Amount::from_units(1000);
            }
        }
    });
    assert!(matches!(err, ReviveError::PlanRejected(_)), "{err:?}");
    let err = apply_edited(&world, &plan, |spec| {
        spec.link_billing = Some("111111-111111-111111".into());
    });
    assert!(matches!(err, ReviveError::PlanRejected(_)), "{err:?}");
    let err = apply_edited(&world, &plan, |spec| {
        spec.raise_budget = Some("0.0000000001".parse().expect("amount"));
    });
    assert!(matches!(err, ReviveError::PlanRejected(_)), "{err:?}");
    // Nothing happened: billing still unlinked, budget still 1.
    assert!(
        !world
            .billing
            .calls()
            .iter()
            .any(|c| matches!(c, BillingCall::LinkBilling { .. }))
    );
    world.apply(&plan, now).expect("the real plan applies");
}

// ---------------------------------------------------------------------------------------------
// Billing link propagation: Google answers "billing disabled" for a while after a link
// ---------------------------------------------------------------------------------------------

/// What Cloud Storage and Cloud Run answered for 10–30 s after a billing link (live test
/// 2026-11-11).
fn billing_disabled() -> PortError {
    PortError::BillingDisabled {
        message: "HTTP 403: The billing account for the owning project is disabled in state absent"
            .into(),
    }
}

/// The next `count` reads of the state object fail with [`billing_disabled`].
fn refuse_state_reads(world: &World, count: u32) {
    for _ in 0..count {
        let state = state_object(ProjectNumber(NUMBER));
        world.objects.fail_next(
            move |call| matches!(call, StateCall::Read(object) if *object == state),
            billing_disabled(),
        );
    }
}

/// The next `count` label writes on the kill-switch service fail with [`billing_disabled`].
fn refuse_ks_label_writes(world: &World, count: u32) {
    for _ in 0..count {
        let ks = killswitch_service(&project());
        world.run.fail_next(
            move |call| matches!(call, RunCall::SetLabels { name, .. } if *name == ks),
            billing_disabled(),
        );
    }
}

fn ks_label_writes(world: &World) -> usize {
    let ks = killswitch_service(&project());
    world
        .run
        .calls()
        .iter()
        .filter(|call| matches!(call, RunCall::SetLabels { name, .. } if *name == ks))
        .count()
}

/// The text of [`ReviveError::BillingNotPropagated`] names the time waited per call.
fn waited_text() -> String {
    format!("after {} s of waiting in this run", all_waited_secs())
}

/// Seconds of the whole waiting budget of a run.
fn all_waited_secs() -> u64 {
    BILLING_PROPAGATION_PAUSE.as_secs() * u64::from(BILLING_PROPAGATION_ATTEMPTS - 1)
}

fn all_pauses() -> usize {
    usize::try_from(BILLING_PROPAGATION_ATTEMPTS - 1).expect("small")
}

#[test]
fn a_link_that_has_not_reached_storage_yet_is_waited_out() {
    // First live run: the link succeeded, then GCS still refused the state read.
    let world = World::tripped100_unlinked();
    // Plan and the apply-time drift check see billing really unlinked (the state is deferred),
    // then the first 3 reads after the link still get the 403.
    refuse_state_reads(&world, 2 + 3);
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    assert_eq!(
        changes(&plan),
        [
            ReviveChange::LinkBilling {
                account: ACCOUNT.into()
            },
            ReviveChange::ReadStateAfterLink
        ]
    );
    let applied = world.apply(&plan, now).expect("apply waits for the link");
    assert!(
        applied.done[0].contains("linked billing account"),
        "{applied:?}"
    );
    assert_eq!(world.pause.pauses(), vec![BILLING_PROPAGATION_PAUSE; 3]);
    assert_eq!(
        world.pause.reasons()[0],
        format!(
            "billing of {PROJECT} is linked, but Cloud Storage does not see it yet: waiting 10 s \
             (1/{})",
            all_pauses()
        )
    );
    assert_eq!(world.state().trip_level, TripLevel::L0);
    assert_eq!(world.ingress(), pre_trip_ingress());
}

#[test]
fn a_billing_disabled_run_patch_after_the_ack_is_retried() {
    // Second live run: billing linked earlier, GCS through, Cloud Run not yet.
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    refuse_ks_label_writes(&world, 2);
    world.apply(&plan, now).expect("apply waits for the link");
    assert_eq!(world.pause.pauses(), vec![BILLING_PROPAGATION_PAUSE; 2]);
    assert_eq!(ks_label_writes(&world), 3);
    let ks = world
        .run
        .service(&killswitch_service(&project()))
        .expect("kill-switch service");
    assert_eq!(ks.labels.get(LABEL_KS_LEVEL).map(String::as_str), Some("0"));
    assert_eq!(world.ingress(), pre_trip_ingress());
    assert!(world.state().restore_pending.is_none());
}

#[test]
fn a_link_that_never_reaches_run_stops_resumably_with_a_hint() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    refuse_ks_label_writes(&world, BILLING_PROPAGATION_ATTEMPTS);
    let err = world.apply(&plan, now).expect_err("bound exhausted");
    let ReviveError::Interrupted { step, source, .. } = &err else {
        panic!("expected Interrupted, got {err:?}");
    };
    assert_eq!(step, &format!("set {LABEL_KS_LEVEL}=0"));
    assert!(
        matches!(**source, ReviveError::BillingNotPropagated { .. }),
        "{err:?}"
    );
    let text = err.to_string();
    assert!(
        text.contains("Google may still be propagating the billing link"),
        "{text}"
    );
    assert!(text.contains(&waited_text()), "{text}");
    assert!(text.contains("Run `zcd revive --resume`"), "{text}");
    assert_eq!(
        world.pause.pauses(),
        vec![BILLING_PROPAGATION_PAUSE; all_pauses()]
    );
    assert_eq!(ks_label_writes(&world), all_pauses() + 1);
    // The ack is written; nothing was opened.
    assert_eq!(world.state().trip_level, TripLevel::L0);
    assert!(world.state().restore_pending.is_some());
    // Once Google is through, --resume finishes.
    let resume = world.plan(&request(None, true), now).expect("resume plan");
    world.apply(&resume, now).expect("resumed");
    assert_eq!(world.ingress(), pre_trip_ingress());
    assert!(world.state().restore_pending.is_none());
}

#[test]
fn a_link_that_never_reaches_storage_says_billing_is_linked_and_propagating() {
    let world = World::tripped100_unlinked();
    refuse_state_reads(&world, 2 + BILLING_PROPAGATION_ATTEMPTS);
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let before = world.state_bytes();
    let err = world.apply(&plan, now).expect_err("bound exhausted");
    let ReviveError::LinkedThenFailed { source, .. } = &err else {
        panic!("expected LinkedThenFailed, got {err:?}");
    };
    assert!(
        matches!(**source, ReviveError::BillingNotPropagated { .. }),
        "{err:?}"
    );
    let text = err.to_string();
    assert!(
        text.contains("Google may still be propagating the billing link"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "Billing account …-0000 is now linked to {PROJECT}"
        )),
        "{text}"
    );
    assert!(text.contains("run `zcd revive` again"), "{text}");
    assert_eq!(world.pause.pauses().len(), all_pauses());
    assert_eq!(world.state_bytes(), before, "no ack was written");
    // A new revive once Google is through continues with billing linked.
    let again = world.plan(&request(None, false), now).expect("plan");
    assert!(
        !changes(&again)
            .iter()
            .any(|c| matches!(c, ReviveChange::LinkBilling { .. })),
        "{:?}",
        changes(&again)
    );
    world.apply(&again, now).expect("apply");
    assert_eq!(world.state().trip_level, TripLevel::L0);
    assert_eq!(world.ingress(), pre_trip_ingress());
}

/// The next `count` writes of the state object fail with [`billing_disabled`].
fn refuse_state_writes(world: &World, count: u32) {
    for _ in 0..count {
        let state = state_object(ProjectNumber(NUMBER));
        world.objects.fail_next(
            move |call| matches!(call, StateCall::Write { object, .. } if *object == state),
            billing_disabled(),
        );
    }
}

/// Applies `plan` through `ports` (custom pause or store).
fn apply_via(
    ports: RevivePorts<'_>,
    world: &World,
    plan: &RevivePlan,
    now: SystemTime,
) -> Result<zcd_core::reconcile::revive::ReviveApplied, ReviveError> {
    let RevivePlan::Planned { stored, .. } = plan else {
        panic!("expected a stored plan, got {plan:?}");
    };
    block_on(apply_revive(ports, &world.plans, &stored.id, None, now))
}

/// A pause that runs `during` instead of waiting: what happens in Google Cloud meanwhile.
struct PauseWith<'a> {
    reasons: Mutex<Vec<String>>,
    during: Box<dyn Fn() + Send + Sync + 'a>,
}

impl<'a> PauseWith<'a> {
    fn new(during: impl Fn() + Send + Sync + 'a) -> Self {
        Self {
            reasons: Mutex::new(Vec::new()),
            during: Box::new(during),
        }
    }

    fn count(&self) -> usize {
        self.reasons.lock().expect("lock").len()
    }
}

#[async_trait::async_trait]
impl Pause for PauseWith<'_> {
    async fn pause(&self, _duration: Duration, reason: &str) {
        self.reasons.lock().expect("lock").push(reason.to_owned());
        (self.during)();
    }

    async fn time_limit(&self, _duration: Duration) {}
}

/// The kill switch trips again at 50 % (intent of `tripped50.json`), keeping everything else.
fn trip_state_at_50(objects: &FakeStateStore) {
    let name = state_object(ProjectNumber(NUMBER));
    let current = objects.object(&name).expect("state");
    let mut state: serde_json::Value = serde_json::from_slice(&current.bytes).expect("json");
    let golden: serde_json::Value =
        serde_json::from_slice(&golden("tripped50.json")).expect("json");
    state["trip_level"] = 50.into();
    state["intent"] = golden["intent"].clone();
    objects.put(&name, state.to_string().as_bytes());
}

/// After `after` writes of the state object the kill switch unlinks billing (hard stop), and
/// Cloud Storage refuses every later request with [`billing_disabled`].
struct UnlinkAfterWrites<'a> {
    inner: &'a FakeStateStore,
    billing: &'a FakeBilling,
    after: usize,
    writes: Mutex<usize>,
}

impl UnlinkAfterWrites<'_> {
    fn unlinked(&self) -> bool {
        *self.writes.lock().expect("lock") >= self.after
    }
}

#[async_trait::async_trait]
impl zcd_core::ports::StateStore for UnlinkAfterWrites<'_> {
    async fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<ObjectName>, PortError> {
        self.inner.list(bucket, prefix).await
    }

    async fn read(
        &self,
        object: &ObjectName,
    ) -> Result<Option<zcd_core::ports::StoredObject>, PortError> {
        if self.unlinked() {
            return Err(billing_disabled());
        }
        self.inner.read(object).await
    }

    async fn write(
        &self,
        object: &ObjectName,
        bytes: &[u8],
        precondition: zcd_core::ports::WritePrecondition,
    ) -> Result<zcd_core::ports::Generation, PortError> {
        if self.unlinked() {
            return Err(billing_disabled());
        }
        let generation = self.inner.write(object, bytes, precondition).await?;
        if *object == state_object(ProjectNumber(NUMBER)) {
            let mut writes = self.writes.lock().expect("lock");
            *writes += 1;
            if *writes == self.after {
                self.billing.simulate_unlink(&project());
            }
        }
        Ok(generation)
    }
}

#[test]
fn billing_unlinked_again_during_the_restore_stops_at_once_without_relinking() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    // Write 1 = ack, write 2 = mark of the first service; then a new trip unlinks billing.
    let store = UnlinkAfterWrites {
        inner: &world.objects,
        billing: &world.billing,
        after: 2,
        writes: Mutex::new(0),
    };
    let ports = RevivePorts {
        objects: &store,
        ..world.ports()
    };
    let err = apply_via(ports, &world, &plan, now).expect_err("stopped");
    let text = err.to_string();
    assert!(
        matches!(&err, ReviveError::BillingUnlinkedAgain { done, .. }
            if done.iter().any(|line| line.contains("my-blog"))),
        "{err:?}"
    );
    assert!(text.contains("was unlinked again"), "{text}");
    assert!(!text.contains("zcd revive --resume"), "{text}");
    assert!(world.pause.pauses().is_empty(), "no wait for an unlink");
    // Nothing after the first service was opened, and billing was not linked again.
    let ingress = world.ingress();
    assert_eq!(
        ingress[&key(&service("my-blog", "europe-west1"))],
        Ingress::All
    );
    assert_eq!(
        ingress[&key(&service("prompt-injection", "europe-west1"))],
        Ingress::Internal
    );
    assert_eq!(
        world.compute.status(&vm()),
        Some(InstanceStatus::Terminated)
    );
    assert!(
        !world
            .billing
            .calls()
            .iter()
            .any(|call| matches!(call, BillingCall::LinkBilling { .. })),
        "{:?}",
        world.billing.calls()
    );
}

#[test]
fn a_trip_during_the_wait_is_never_overwritten_by_the_mirror_label() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    refuse_ks_label_writes(&world, 1);
    let (objects, run) = (&world.objects, &world.run);
    // During the wait the kill switch trips again and sets its mirror to 50.
    let pause = PauseWith::new(move || {
        trip_state_at_50(objects);
        run.insert_service(plain_service(
            killswitch_service(&project()),
            Ingress::Internal,
            [(LABEL_KS_LEVEL.to_owned(), "50".to_owned())].into(),
        ));
    });
    let ports = RevivePorts {
        pause: &pause,
        ..world.ports()
    };
    let err = apply_via(ports, &world, &plan, now).expect_err("tripped again");
    assert!(matches!(err, ReviveError::TrippedAgain(50)), "{err:?}");
    assert_eq!(pause.count(), 1);
    assert_eq!(ks_label_writes(&world), 1, "only the refused write");
    let ks = world
        .run
        .service(&killswitch_service(&project()))
        .expect("kill-switch service");
    assert_eq!(
        ks.labels.get(LABEL_KS_LEVEL).map(String::as_str),
        Some("50")
    );
}

#[test]
fn a_label_added_during_the_wait_survives_the_prev_ingress_removal() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let first = service("my-blog", "europe-west1");
    let refused = first.clone();
    // The only label write on an app service is the removal of its prev-ingress mirror.
    world.run.fail_next(
        move |call| matches!(call, RunCall::SetLabels { name, .. } if *name == refused),
        billing_disabled(),
    );
    let (run, watched) = (&world.run, first.clone());
    // A deploy adds a label during the wait.
    let pause = PauseWith::new(move || {
        let mut live = run.service(&watched).expect("service");
        live.labels.insert("team".into(), "blog".into());
        run.insert_service(live);
    });
    let ports = RevivePorts {
        pause: &pause,
        ..world.ports()
    };
    apply_via(ports, &world, &plan, now).expect("applied");
    assert_eq!(pause.count(), 1);
    let labels = world.run.service(&first).expect("service").labels;
    assert_eq!(
        labels,
        Labels::from([("team".to_owned(), "blog".to_owned())]),
        "the mirror is gone, the new label stays"
    );
}

#[test]
fn a_trip_during_the_wait_keeps_the_prev_ingress_mirrors() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let first = service("my-blog", "europe-west1");
    let refused = first.clone();
    world.run.fail_next(
        move |call| matches!(call, RunCall::SetLabels { name, .. } if *name == refused),
        billing_disabled(),
    );
    let objects = &world.objects;
    let pause = PauseWith::new(move || trip_state_at_50(objects));
    let ports = RevivePorts {
        pause: &pause,
        ..world.ports()
    };
    let applied = apply_via(ports, &world, &plan, now).expect("applied");
    assert!(
        applied
            .warnings
            .iter()
            .any(|w| w.contains("tripped again") && w.contains(LABEL_PREV_INGRESS)),
        "{applied:?}"
    );
    let labels = world.run.service(&first).expect("service").labels;
    assert!(labels.contains_key(LABEL_PREV_INGRESS), "{labels:?}");
}

#[test]
fn a_mark_refused_by_billing_then_a_trip_during_the_wait_closes_the_item_again() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    // State write 0 = ack, write 1 = mark of the first service: refused once.
    let state = state_object(ProjectNumber(NUMBER));
    let writes = Arc::new(AtomicUsize::new(0));
    let counted = writes.clone();
    world.objects.fail_next(
        move |call| {
            matches!(call, StateCall::Write { object, .. } if *object == state)
                && counted.fetch_add(1, Ordering::SeqCst) == 1
        },
        billing_disabled(),
    );
    let objects = &world.objects;
    let pause = PauseWith::new(move || trip_state_at_50(objects));
    let ports = RevivePorts {
        pause: &pause,
        ..world.ports()
    };
    // The repeated mark meets the new generation (412), re-reads, sees the trip: as today.
    let err = apply_via(ports, &world, &plan, now).expect_err("tripped again");
    assert!(
        matches!(&err, ReviveError::TrippedAgainWhileOpening { level: 50, item, .. }
            if item.ends_with("/my-blog")),
        "{err:?}"
    );
    assert!(err.to_string().contains("closed again"), "{err}");
    assert_eq!(pause.count(), 1);
    assert_eq!(
        world.ingress()[&key(&service("my-blog", "europe-west1"))],
        Ingress::Internal
    );
    let pending = world.state().restore_pending.expect("restore_pending kept");
    assert!(pending.restored.services.is_empty(), "{pending:?}");
}

#[test]
fn hosting_requests_refused_by_billing_are_retried() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    // The restore's release of v1, then the republish's new version.
    world.hosting.fail_next(
        |call| matches!(call, HostingCall::Release { .. }),
        billing_disabled(),
    );
    world.hosting.fail_next(
        |call| matches!(call, HostingCall::CreateVersion { .. }),
        billing_disabled(),
    );
    let applied = world.apply(&plan, now).expect("applied");
    assert_eq!(world.pause.pauses().len(), 2);
    assert!(
        world
            .pause
            .reasons()
            .iter()
            .all(|r| r.contains("Firebase Hosting does not see it yet")),
        "{:?}",
        world.pause.reasons()
    );
    assert!(
        applied
            .done
            .iter()
            .any(|d| d == &format!("released site {SITE} version {VERSION_1}")),
        "{applied:?}"
    );
    assert!(
        applied
            .done
            .iter()
            .any(|d| d.contains("with the same config (CDN purge)")),
        "{applied:?}"
    );
    assert!(
        !applied
            .warnings
            .iter()
            .any(|w| w.contains("cannot publish")),
        "{applied:?}"
    );
    assert_ne!(world.live_config().0, ReleaseKind::SiteDisable);
}

#[test]
fn a_republish_refused_past_the_wait_is_a_warning_with_bounded_pauses() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    for _ in 0..BILLING_PROPAGATION_ATTEMPTS + 2 {
        world.hosting.fail_next(
            |call| matches!(call, HostingCall::CreateVersion { .. }),
            billing_disabled(),
        );
    }
    let applied = world.apply(&plan, now).expect("the restore is complete");
    assert_eq!(
        world.pause.pauses(),
        vec![BILLING_PROPAGATION_PAUSE; all_pauses()]
    );
    assert!(
        applied.warnings.iter().any(|w| w.contains(&format!(
            "cannot publish a fresh Hosting version for site {SITE}"
        )) && w.contains("billing")),
        "{applied:?}"
    );
    assert_eq!(world.ingress(), pre_trip_ingress());
    assert!(world.state().restore_pending.is_none());
}

#[test]
fn a_link_from_an_earlier_run_that_never_propagates_says_to_run_revive_again() {
    // Billing was linked by an earlier run: no resumable error wraps the ack step's failure.
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let before = world.state_bytes();
    refuse_state_writes(&world, BILLING_PROPAGATION_ATTEMPTS);
    let err = world.apply(&plan, now).expect_err("out of waiting");
    assert!(
        matches!(err, ReviveError::BillingNotPropagated { rerun: true, .. }),
        "{err:?}"
    );
    let text = err.to_string();
    assert!(text.contains(&waited_text()), "{text}");
    assert!(
        text.contains("then run `zcd revive` again: it continues from here"),
        "{text}"
    );
    assert_eq!(world.pause.pauses().len(), all_pauses());
    assert_eq!(world.state_bytes(), before, "no ack was written");
}

#[test]
fn other_errors_are_not_waited_for() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let state = state_object(ProjectNumber(NUMBER));
    world.objects.fail_next(
        move |call| matches!(call, StateCall::Write { object, .. } if *object == state),
        PortError::PermissionDenied {
            message: "403 storage.objects.create".into(),
        },
    );
    let billing_reads = |world: &World| {
        world
            .billing
            .calls()
            .iter()
            .filter(|call| matches!(call, BillingCall::BillingInfo(_)))
            .count()
    };
    let reads_before = billing_reads(&world);
    let err = world.apply(&plan, now).expect_err("refused");
    assert!(
        matches!(err, ReviveError::Port(PortError::PermissionDenied { .. })),
        "{err:?}"
    );
    assert!(world.pause.pauses().is_empty());
    // The drift check and step 1 read billing; nothing asked again.
    assert_eq!(billing_reads(&world) - reads_before, 2);
}

#[test]
fn one_waiting_budget_serves_the_whole_run() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    // The ack waits 10 times; the mirror label gets what is left of the run's budget.
    refuse_state_writes(&world, 10);
    refuse_ks_label_writes(&world, 10);
    let err = world.apply(&plan, now).expect_err("budget spent");
    let ReviveError::Interrupted { step, source, .. } = &err else {
        panic!("expected Interrupted, got {err:?}");
    };
    assert_eq!(step, &format!("set {LABEL_KS_LEVEL}=0"));
    assert!(
        matches!(**source, ReviveError::BillingNotPropagated { waited_secs, rerun: false, .. }
            if waited_secs == all_waited_secs()),
        "{err:?}"
    );
    assert_eq!(world.pause.pauses().len(), all_pauses());
    assert_eq!(ks_label_writes(&world), all_pauses() - 10 + 1);
    let reasons = world.pause.reasons();
    assert!(
        reasons[0].contains("Cloud Storage")
            && reasons[0].ends_with(&format!("(1/{})", all_pauses())),
        "{reasons:?}"
    );
    let last = reasons.last().expect("reasons");
    assert!(
        last.contains("Cloud Run") && last.ends_with(&format!("({0}/{0})", all_pauses())),
        "{reasons:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Two Hosting sites (production and the preview site of `zcd route --preview`)
// ---------------------------------------------------------------------------------------------

const PREVIEW_SITE: &str = "zcd-home-4f2a1c-preview";
const PREVIEW_VERSION: &str = "sites/zcd-home-4f2a1c-preview/versions/p1";

fn preview_config() -> HostingConfig {
    HostingConfig {
        rewrites: vec![Rewrite {
            pattern: UrlPattern::Glob("/my-blog{,/**}".into()),
            target: RewriteTarget::Run {
                service_id: "my-blog-preview".into(),
                region: "europe-west1".into(),
            },
        }],
        ..HostingConfig::default()
    }
}

/// `tripped50` with the preview site serving `p1` before the trip: the kill switch disabled
/// both sites and recorded both in the intent.
fn tripped50_with_preview_site() -> World {
    let world = World::tripped50();
    let site = SiteId(PREVIEW_SITE.into());
    block_on(world.hosting.create_site(&project(), &site)).expect("site");
    world.hosting.insert_version(HostingVersion {
        name: VersionName(PREVIEW_VERSION.into()),
        status: VersionStatus::Finalized,
        config: preview_config(),
        file_count: 0,
    });
    block_on(
        world
            .hosting
            .release(&site, &VersionName(PREVIEW_VERSION.into())),
    )
    .expect("preview release");
    world.hosting.simulate_site_disable(&site);
    let mut state: serde_json::Value =
        serde_json::from_slice(&golden("tripped50.json")).expect("json");
    state["intent"]["sites"][PREVIEW_SITE] = serde_json::json!({
        "config_json": {
            "rewrites": [{
                "glob": "/my-blog{,/**}",
                "run": {"region": "europe-west1", "serviceId": "my-blog-preview"}
            }]
        },
        "prior_version": PREVIEW_VERSION
    });
    let state = KsState::parse(state.to_string().as_bytes()).expect("valid");
    world.put_state(&state.to_canonical_bytes().expect("encode"));
    world.hosting.clear_calls();
    world
}

#[test]
fn revive_re_enables_every_recorded_site_the_preview_site_included() {
    let world = tripped50_with_preview_site();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    for (site, version) in [(SITE, VERSION_1), (PREVIEW_SITE, PREVIEW_VERSION)] {
        assert!(
            changes(&plan).contains(&ReviveChange::ReleaseSite {
                site: site.into(),
                version: version.into()
            }),
            "{site}: {:?}",
            changes(&plan)
        );
    }
    let applied = world.apply(&plan, now).expect("apply");
    assert!(applied.missing.is_empty(), "{applied:?}");
    assert_eq!(
        world.live_config(),
        (ReleaseKind::Deploy, Some(golden_config()))
    );
    let release = block_on(world.hosting.current_release(&SiteId(PREVIEW_SITE.into())))
        .expect("release")
        .expect("released");
    assert_eq!(release.kind, ReleaseKind::Deploy);
    let config = release
        .version
        .as_ref()
        .and_then(|v| world.hosting.version(v))
        .map(|v| v.config);
    assert_eq!(config, Some(preview_config()));
    assert_eq!(world.ingress(), pre_trip_ingress());
    assert!(world.state().restore_pending.is_none());
}

// ---------------------------------------------------------------------------------------------
// Traffic tripwire
// ---------------------------------------------------------------------------------------------

/// The history line the kill switch writes for a tripwire trip (no `cost`).
fn tripwire_line(interval: &str, at: &str) -> String {
    format!(
        "{{\"detail\":\"per hour: Hosting 2.000 GiB\",\"interval\":\"{interval}\",\
         \"key\":\"{interval}|tripwire|{at}\",\"level\":50,\"message_id\":\"30000000000000009\",\
         \"publish_time\":\"{at}\",\"rate\":\"0.2675\",\"recorded_at\":\"{at}\",\
         \"source\":\"tripwire\",\"test\":false,\"threshold\":\"0.1\",\"trigger\":\"metrics\"}}\n"
    )
}

#[test]
fn a_tripwire_trip_is_revived_without_a_floor_and_acknowledges_the_traffic() {
    let world = World::untripped();
    world.close_everything("50");
    world.put_state(&golden("tripped50_tripwire.json"));
    world.put_history(
        &format!(
            "{}{}",
            history_line(NOV, "0.01", 0),
            tripwire_line(NOV, "2026-11-20T10:02:11Z")
        ),
        NOV,
    );
    let state = KsState::parse(&golden("tripped50_tripwire.json")).expect("golden");
    assert!(state.tripwire_trip().is_some());
    assert!(
        !history::floor_candidate(&state, None),
        "no floor for a tripwire trip"
    );
    let now = at("2026-11-20T10:40:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let RevivePlan::Planned { notes, .. } = &plan else {
        panic!("a plan: {plan:?}");
    };
    assert!(
        notes
            .iter()
            .any(|n| n.starts_with("this trip came from the traffic tripwire (Cloud Monitoring")),
        "{notes:?}"
    );
    let applied = world.apply(&plan, now).expect("apply");
    assert!(applied.missing.is_empty(), "{applied:?}");
    assert!(
        !applied.warnings.iter().any(|w| w.contains("cost at ack")),
        "{:?}",
        applied.warnings
    );
    assert_golden(&world.state_writes()[0], "revived_tripwire.json");
    // The tripwire line carries no cost: the spend of the interval is the budget record's.
    let bytes = tripwire_line(NOV, "2026-11-20T10:02:11Z");
    let nov = Timestamp::parse(NOV).expect("ts");
    assert_eq!(history::max_cost(bytes.as_bytes(), &nov), None);
    let marks = history::tripwire_marks(bytes.as_bytes(), &nov);
    assert_eq!(marks.len(), 1);
    assert_eq!(marks[0].trigger, "metrics");
    assert_eq!(marks[0].at.as_str(), "2026-11-20T10:02:11Z");
}

#[test]
fn a_trip_recorded_only_on_labels_is_repaired_then_revived() {
    let world = World::untripped();
    world.close_everything("50");
    // The kill switch closed everything while its state refused writes: the state says 0.
    world.tag_episode("20261120t100000z");
    let mut state = KsState::parse(&golden("fresh.json")).expect("fresh");
    state.last_interval_seen = Some(Timestamp::parse(NOV).expect("interval"));
    world.put_state(&state.to_canonical_bytes().expect("encode"));
    world.put_history(&history_line(NOV, "0.55", 50), NOV);

    let err = world
        .plan(&request(None, false), at("2026-11-20T18:30:00Z"))
        .expect_err("degraded");
    let text = err.to_string();
    assert!(matches!(err, ReviveError::StateDegraded { .. }), "{text}");
    assert!(text.contains("since 2026-11-20T10:00:00Z"), "{text}");
    assert!(text.contains("zcd doctor --repair-state"), "{text}");
    assert!(world.plans.is_empty());

    let outcome = block_on(zcd_core::ks_guard::repair_from_labels(
        zcd_core::ks_guard::LabelRepairPorts {
            store: &world.objects,
            projects: &world.projects,
            run: &world.run,
            hosting: &world.hosting,
            compute: &world.compute,
        },
        &project(),
        ProjectNumber(NUMBER),
        at("2026-11-20T18:30:00Z"),
    ))
    .expect("repaired");
    assert!(
        matches!(
            outcome,
            zcd_core::ks_guard::RepairOutcome::FromLabels { .. }
        ),
        "{outcome:?}"
    );
    assert_eq!(world.state().trip_level, TripLevel::L50);

    let plan = world
        .plan(&request(None, false), at("2026-11-20T18:31:00Z"))
        .expect("plan");
    assert!(
        changes(&plan).iter().any(|change| matches!(
            change,
            ReviveChange::MirrorLevel {
                degraded: Some(_),
                ..
            }
        )),
        "{:?}",
        changes(&plan)
    );
    world
        .apply(&plan, at("2026-11-20T18:32:00Z"))
        .expect("apply");
    assert_eq!(world.ingress(), pre_trip_ingress());
    let ks = world
        .run
        .service(&killswitch_service(&project()))
        .expect("kill switch");
    assert_eq!(ks.labels.get(LABEL_KS_LEVEL).map(String::as_str), Some("0"));
    assert!(
        !ks.labels
            .contains_key(zcd_core::ks_state::LABEL_KS_DEGRADED)
    );
    // The prior version came from the release history: the site serves the same config again.
    assert_eq!(
        world.live_config(),
        (ReleaseKind::Deploy, Some(golden_config()))
    );
    assert_eq!(world.state().trip_level, TripLevel::L0);
    // The VM's labels recorded it: started, and its tag is gone.
    assert_eq!(world.compute.status(&vm()), Some(InstanceStatus::Running));
    assert_eq!(world.compute.labels(&vm()), Some(Labels::new()));
}

#[test]
fn a_service_closed_on_labels_after_a_recorded_trip_is_repaired_into_it_then_revived() {
    let world = World::tripped50();
    // Then the state refused writes, and the kill switch closed a new service on labels only.
    let episode = "20261120t100000z";
    let mut ks = world
        .run
        .service(&killswitch_service(&project()))
        .expect("kill switch");
    ks.labels
        .insert(LABEL_KS_DEGRADED.to_owned(), episode.to_owned());
    world.run.insert_service(ks);
    let new_app = service("new-app", "europe-west1");
    world.run.insert_service(plain_service(
        new_app.clone(),
        Ingress::Internal,
        [
            (LABEL_PREV_INGRESS.to_owned(), "all".to_owned()),
            (LABEL_KS_DEGRADED.to_owned(), episode.to_owned()),
        ]
        .into(),
    ));

    // `zcd init` fixed the bucket; no kill-switch message since. The revive would drop the
    // only record of new-app, so it refuses.
    let err = world
        .plan(&request(None, false), at("2026-11-20T18:30:00Z"))
        .expect_err("degraded");
    let text = err.to_string();
    assert!(
        matches!(&err, ReviveError::StateDegraded { unrecorded, .. } if unrecorded == &[key(&new_app)]),
        "{text}"
    );
    assert!(text.contains("zcd doctor --repair-state"), "{text}");

    let outcome = block_on(zcd_core::ks_guard::repair_from_labels(
        zcd_core::ks_guard::LabelRepairPorts {
            store: &world.objects,
            projects: &world.projects,
            run: &world.run,
            hosting: &world.hosting,
            compute: &world.compute,
        },
        &project(),
        ProjectNumber(NUMBER),
        at("2026-11-20T18:30:00Z"),
    ))
    .expect("repaired");
    assert!(
        matches!(
            outcome,
            zcd_core::ks_guard::RepairOutcome::FromLabels { merged: true, .. }
        ),
        "{outcome:?}"
    );

    let plan = world
        .plan(&request(None, false), at("2026-11-20T18:31:00Z"))
        .expect("plan");
    world
        .apply(&plan, at("2026-11-20T18:32:00Z"))
        .expect("apply");
    let restored = world.run.service(&new_app).expect("new-app");
    assert_eq!(restored.ingress, Ingress::All);
    assert!(!restored.labels.contains_key(LABEL_PREV_INGRESS));
    assert!(!restored.labels.contains_key(LABEL_KS_DEGRADED));
    assert_eq!(world.ingress(), pre_trip_ingress());
}

#[test]
fn an_interrupted_revive_takes_in_what_was_closed_on_labels_meanwhile() {
    let world = World::tripped50();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let second = service("prompt-injection", "europe-west1");
    world.run.fail_next(
        move |call| matches!(call, RunCall::SetIngress { name, .. } if *name == second),
        PortError::Unavailable {
            message: "503 from services.patch".into(),
        },
    );
    world.apply(&plan, now).expect_err("interrupted");
    // Meanwhile the state refused writes and the kill switch closed a new service on labels.
    let episode = "20261120t183500z";
    let mut ks = world
        .run
        .service(&killswitch_service(&project()))
        .expect("kill switch");
    ks.labels
        .insert(LABEL_KS_DEGRADED.to_owned(), episode.to_owned());
    world.run.insert_service(ks);
    let new_app = service("new-app", "europe-west1");
    world.run.insert_service(plain_service(
        new_app.clone(),
        Ingress::Internal,
        [
            (LABEL_PREV_INGRESS.to_owned(), "all".to_owned()),
            (LABEL_KS_DEGRADED.to_owned(), episode.to_owned()),
        ]
        .into(),
    ));
    let later = at("2026-11-20T18:40:00Z");
    let err = world
        .plan(&request(None, true), later)
        .expect_err("unrecorded");
    assert!(
        matches!(&err, ReviveError::StateDegraded { unrecorded, .. } if unrecorded == &[key(&new_app)]),
        "{err}"
    );
    let outcome = block_on(zcd_core::ks_guard::repair_from_labels(
        zcd_core::ks_guard::LabelRepairPorts {
            store: &world.objects,
            projects: &world.projects,
            run: &world.run,
            hosting: &world.hosting,
            compute: &world.compute,
        },
        &project(),
        ProjectNumber(NUMBER),
        later,
    ))
    .expect("repaired");
    assert!(
        matches!(
            outcome,
            zcd_core::ks_guard::RepairOutcome::FromLabels { merged: true, .. }
        ),
        "{outcome:?}"
    );
    let resume = world.plan(&request(None, true), later).expect("resume");
    world.apply(&resume, later).expect("resumed");
    assert_eq!(world.ingress(), pre_trip_ingress());
    let restored = world.run.service(&new_app).expect("new-app");
    assert_eq!(restored.ingress, Ingress::All);
    assert!(!restored.labels.contains_key(LABEL_KS_DEGRADED));
    assert!(world.state().restore_pending.is_none());
}

#[test]
fn a_service_tagged_by_another_episode_keeps_its_labels_with_a_warning() {
    let world = World::tripped50();
    let orphan = service("orphan", "europe-west1");
    let labels: Labels = [
        (LABEL_PREV_INGRESS.to_owned(), "all".to_owned()),
        (LABEL_KS_DEGRADED.to_owned(), "20261120t100000z".to_owned()),
    ]
    .into();
    world.run.insert_service(plain_service(
        orphan.clone(),
        Ingress::Internal,
        labels.clone(),
    ));
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let applied = world.apply(&plan, now).expect("apply");
    assert_eq!(world.ingress(), pre_trip_ingress());
    let kept = world.run.service(&orphan).expect("orphan");
    assert_eq!(
        kept.ingress,
        Ingress::Internal,
        "never opened from a stray tag"
    );
    assert_eq!(kept.labels, labels, "the only record of its prior ingress");
    assert!(
        applied.warnings.iter().any(|w| w.contains(&key(&orphan))
            && w.contains("prior ingress all")
            && w.contains("set it back by hand")),
        "{:?}",
        applied.warnings
    );
}

#[test]
fn revive_starts_only_the_vms_of_the_episode_and_keeps_the_labels_of_the_others() {
    let world = World::untripped();
    world.close_everything("50");
    world.tag_episode("20261120t100000z");
    // Stopped by a person (no tag), and by an earlier episode.
    let by_hand =
        InstanceName::parse("projects/zcd-home-4f2a1c/zones/us-central1-a/instances/by-hand")
            .expect("name");
    let older = InstanceName::parse("projects/zcd-home-4f2a1c/zones/us-central1-a/instances/older")
        .expect("name");
    world
        .compute
        .set_status(&by_hand, InstanceStatus::Terminated);
    world.compute.set_status(&older, InstanceStatus::Terminated);
    world
        .compute
        .label_by_hand(&older, vm_tag("20261001t000000z"));
    let mut state = KsState::parse(&golden("fresh.json")).expect("fresh");
    state.last_interval_seen = Some(Timestamp::parse(NOV).expect("interval"));
    world.put_state(&state.to_canonical_bytes().expect("encode"));
    world.put_history(&history_line(NOV, "0.55", 50), NOV);
    block_on(zcd_core::ks_guard::repair_from_labels(
        zcd_core::ks_guard::LabelRepairPorts {
            store: &world.objects,
            projects: &world.projects,
            run: &world.run,
            hosting: &world.hosting,
            compute: &world.compute,
        },
        &project(),
        ProjectNumber(NUMBER),
        at("2026-11-20T18:30:00Z"),
    ))
    .expect("repaired");
    let intent = world.state().intent.expect("intent");
    assert_eq!(intent.vms, [VM.to_owned()].into());
    let now = at("2026-11-20T18:31:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let left: Vec<&ReviveChange> = changes(&plan)
        .iter()
        .filter(|c| matches!(c, ReviveChange::EarlierEpisode { restore: false, .. }))
        .collect();
    assert_eq!(left.len(), 1, "{left:?}");
    let applied = world.apply(&plan, now).expect("apply");
    assert_eq!(world.compute.status(&vm()), Some(InstanceStatus::Running));
    assert_eq!(
        world.compute.status(&by_hand),
        Some(InstanceStatus::Terminated)
    );
    assert_eq!(
        world.compute.status(&older),
        Some(InstanceStatus::Terminated)
    );
    assert_eq!(
        world.compute.labels(&older),
        Some(vm_tag("20261001t000000z"))
    );
    assert!(
        applied
            .warnings
            .iter()
            .any(|w| w.contains("kept the labels of VM") && w.contains("instances/older")),
        "{:?}",
        applied.warnings
    );
}

#[test]
fn earlier_episodes_stay_closed_unless_asked_and_the_flag_changes_the_plan() {
    let earlier = "20261001t000000z";
    let orphan = service("orphan", "europe-west1");
    let older = InstanceName::parse("projects/zcd-home-4f2a1c/zones/us-central1-a/instances/older")
        .expect("name");
    let seed = |world: &World| {
        world.run.insert_service(plain_service(
            orphan.clone(),
            Ingress::Internal,
            [
                (
                    LABEL_PREV_INGRESS.to_owned(),
                    "internal-and-cloud-load-balancing".to_owned(),
                ),
                (LABEL_KS_DEGRADED.to_owned(), earlier.to_owned()),
            ]
            .into(),
        ));
        world.compute.set_status(&older, InstanceStatus::Terminated);
        world.compute.label_by_hand(&older, vm_tag(earlier));
    };
    let now = at("2026-11-20T18:30:00Z");
    // Without the flag: listed, left closed, labels kept.
    let world = World::tripped50();
    seed(&world);
    let plain = world.plan(&request(None, false), now).expect("plan");
    let left = changes(&plain)
        .iter()
        .filter(|c| matches!(c, ReviveChange::EarlierEpisode { restore: false, .. }))
        .count();
    assert_eq!(left, 2);
    world.apply(&plain, now).expect("apply");
    let kept = world.run.service(&orphan).expect("orphan");
    assert_eq!(kept.ingress, Ingress::Internal);
    assert!(
        kept.labels.contains_key(LABEL_KS_DEGRADED) && kept.labels.contains_key(LABEL_PREV_INGRESS),
        "{:?}",
        kept.labels
    );
    assert_eq!(
        world.compute.status(&older),
        Some(InstanceStatus::Terminated)
    );
    assert_eq!(world.compute.labels(&older), Some(vm_tag(earlier)));
    // With the flag: restored at the recorded value, labels gone; another plan id.
    let world = World::tripped50();
    seed(&world);
    let asked = ReviveRequest {
        restore_earlier: true,
        lift_spend_cap: false,
        ..request(None, false)
    };
    let with_flag = world.plan(&asked, now).expect("plan");
    let (RevivePlan::Planned { stored: a, .. }, RevivePlan::Planned { stored: b, .. }) =
        (&plain, &with_flag)
    else {
        panic!("planned");
    };
    assert_ne!(a.id, b.id, "the flag's items are part of the plan");
    assert_eq!(
        changes(&with_flag)
            .iter()
            .filter(|c| matches!(c, ReviveChange::EarlierEpisode { restore: true, .. }))
            .count(),
        2
    );
    world.apply(&with_flag, now).expect("apply");
    let restored = world.run.service(&orphan).expect("orphan");
    assert_eq!(restored.ingress, Ingress::InternalAndCloudLoadBalancing);
    assert!(!restored.labels.contains_key(LABEL_KS_DEGRADED));
    assert_eq!(world.compute.status(&older), Some(InstanceStatus::Running));
    assert_eq!(world.compute.labels(&older), Some(Labels::new()));
}

#[test]
fn with_nothing_tripped_the_flag_alone_restores_earlier_episodes() {
    let world = World::untripped();
    let state = KsState::parse(&golden("fresh.json")).expect("fresh");
    world.put_state(&state.to_canonical_bytes().expect("encode"));
    let orphan = service("orphan", "europe-west1");
    world.run.insert_service(plain_service(
        orphan.clone(),
        Ingress::Internal,
        [
            (LABEL_PREV_INGRESS.to_owned(), "all".to_owned()),
            (LABEL_KS_DEGRADED.to_owned(), "20261001t000000z".to_owned()),
        ]
        .into(),
    ));
    let now = at("2026-11-20T18:30:00Z");
    // Without the flag: nothing to revive, but the item is listed (read only).
    let RevivePlan::Nothing { left_closed, .. } =
        world.plan(&request(None, false), now).expect("plan")
    else {
        panic!("nothing to revive");
    };
    assert_eq!(left_closed.len(), 1, "{left_closed:?}");
    assert!(
        left_closed[0].contains("services/orphan") && left_closed[0].contains("20261001t000000z"),
        "{left_closed:?}"
    );
    let asked = ReviveRequest {
        restore_earlier: true,
        lift_spend_cap: false,
        ..request(None, false)
    };
    let plan = world.plan(&asked, now).expect("plan");
    world.apply(&plan, now).expect("apply");
    let restored = world.run.service(&orphan).expect("orphan");
    assert_eq!(restored.ingress, Ingress::All);
    assert!(restored.labels.is_empty(), "{:?}", restored.labels);
}

#[test]
fn a_label_that_revive_cannot_remove_is_named_with_the_command_and_the_risk() {
    let earlier = "20261001t000000z";
    let orphan = service("orphan", "europe-west1");
    let older = InstanceName::parse("projects/zcd-home-4f2a1c/zones/us-central1-a/instances/older")
        .expect("name");
    let world = World::tripped50();
    world.run.insert_service(plain_service(
        orphan.clone(),
        Ingress::Internal,
        [
            (LABEL_PREV_INGRESS.to_owned(), "all".to_owned()),
            (LABEL_KS_DEGRADED.to_owned(), earlier.to_owned()),
        ]
        .into(),
    ));
    world.compute.set_status(&older, InstanceStatus::Terminated);
    world.compute.label_by_hand(&older, vm_tag(earlier));
    let now = at("2026-11-20T18:30:00Z");
    let asked = ReviveRequest {
        restore_earlier: true,
        lift_spend_cap: false,
        ..request(None, false)
    };
    let plan = world.plan(&asked, now).expect("plan");
    let target = orphan.clone();
    world.run.fail_next(
        move |call| matches!(call, RunCall::SetLabels { name, .. } if *name == target),
        PortError::Unavailable {
            message: "backend error".into(),
        },
    );
    let vm_target = older.clone();
    world.compute.fail_next(
        move |call| matches!(call, ComputeCall::SetInstanceLabels(name) if *name == vm_target),
        PortError::Unavailable {
            message: "backend error".into(),
        },
    );
    let applied = world.apply(&plan, now).expect("apply");
    // Restored all the same; the labels stay, and the warnings say what that risks.
    assert_eq!(
        world.run.service(&orphan).expect("orphan").ingress,
        Ingress::All
    );
    assert_eq!(world.compute.status(&older), Some(InstanceStatus::Running));
    let warning = |needle: &str| {
        applied
            .warnings
            .iter()
            .find(|w| w.contains(needle))
            .cloned()
            .unwrap_or_else(|| panic!("no warning on {needle}: {:?}", applied.warnings))
    };
    let on_service = warning("services/orphan");
    assert!(
        on_service.contains(
            "gcloud run services update orphan --region europe-west1 --project zcd-home-4f2a1c \
             --remove-labels=zcd-prev-ingress,zcd-prev-scaling,zcd-ks-degraded"
        ) && on_service.contains("--restore-earlier-episodes` reopen it later"),
        "{on_service}"
    );
    let on_vm = warning("instances/older");
    assert!(
        on_vm.contains(
            "gcloud compute instances remove-labels older --zone us-central1-a --project \
             zcd-home-4f2a1c --labels=zcd-ks-degraded,zcd-prev-status"
        ) && on_vm.contains("--restore-earlier-episodes` start it later"),
        "{on_vm}"
    );
}

// ---------------------------------------------------------------------------------------------
// An app's paid project (label `zcd-graduate`)
// ---------------------------------------------------------------------------------------------

/// A degraded episode of the guard.
const EPISODE: &str = "20261120t100000z";

/// `bytes` (a state) as the state of a paid project: `graduate` with ceiling 1 EUR and this
/// fixed monthly cost, the hard stop as `on_ceiling` wants it.
fn graduated(bytes: &[u8], fixed: &str, on_ceiling: OnCeiling) -> Vec<u8> {
    let mut state = KsState::parse(bytes).expect("state");
    state.hard_stop.mode = on_ceiling.hard_stop();
    state.set_graduate(Some(GraduateState {
        app: "blog".into(),
        ceiling: Amount::ONE,
        currency: "EUR".into(),
        fixed_monthly: fixed.parse().expect("amount"),
        on_ceiling,
        budget_id: "zcd-1".into(),
        prices_sha256: "0".repeat(64),
        ceiling_alert: None,
    }));
    state.to_canonical_bytes().expect("encode")
}

impl World {
    /// The project as an app's paid project whose guard runs in the old project: label
    /// `zcd-graduate`, `extra` labels (the mirror), no kill-switch service, and a spend-cap
    /// budget that reports `cap`.
    fn paid_external(mut self, extra: &[(&str, &str)], cap: SpendCapOutput) -> Self {
        let mut found = self.projects.project(&project()).expect("project");
        found.labels.insert("zcd-graduate".into(), "blog".into());
        for (key, value) in extra {
            found.labels.insert((*key).into(), (*value).into());
        }
        found.etag = Some("etag-0".into());
        self.projects = FakeProjects::new().with_project(found);
        block_on(self.run.delete_service(&killswitch_service(&project()))).expect("delete");
        self.run.clear_calls();
        let budget = block_on(self.budgets.create_spend_cap_budget(
            &BillingAccountId(ACCOUNT.into()),
            &SpendCapBudgetSpec {
                display_name: spend_cap_display_name(&project()),
                amount: Money {
                    currency_code: "EUR".into(),
                    units: 1,
                    nanos: 0,
                },
                project: ProjectNumber(NUMBER),
                service: CLOUD_RUN_SERVICE_ID.into(),
            },
        ))
        .expect("spend cap budget");
        self.budgets.simulate_output(&budget.name, cap);
        self.budgets.clear_calls();
        self
    }

    /// A 50 % trip of a paid project at ceiling 1 EUR with this fixed monthly cost; this
    /// month's real spend is 0.55.
    fn paid_tripped50(fixed: &str) -> Self {
        let world =
            Self::tripped50().paid_external(&[(LABEL_KS_LEVEL, "50")], SpendCapOutput::Configured);
        world.put_state(&graduated(
            &golden("tripped50.json"),
            fixed,
            OnCeiling::Stop,
        ));
        world
    }

    fn project_labels(&self) -> Labels {
        self.projects.project(&project()).expect("project").labels
    }

    fn spend_cap_budget(&self) -> BudgetName {
        block_on(self.budgets.list_budgets(&BillingAccountId(ACCOUNT.into())))
            .expect("budgets")
            .into_iter()
            .find(|budget| budget.display_name == spend_cap_display_name(&project()))
            .expect("spend cap budget")
            .name
    }
}

fn lift_request() -> ReviveRequest {
    ReviveRequest {
        lift_spend_cap: true,
        ..request(None, false)
    }
}

/// The guard of a paid project mirrors on the project's labels: revive resets them there, with
/// the project's etag, and does not miss a kill-switch service the project never had.
#[test]
fn a_paid_project_gets_its_own_mirror_reset() {
    let world = World::paid_tripped50("0");
    world.projects.clear_calls();
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let RevivePlan::Planned { spec, notes, .. } = &plan else {
        panic!("planned: {plan:?}");
    };
    assert!(spec.changes.contains(&ReviveChange::MirrorProjectLevel {
        from: Some("50".into()),
        degraded: None,
    }));
    assert!(
        !spec
            .changes
            .iter()
            .any(|c| matches!(c, ReviveChange::MirrorLevel { .. }))
    );
    assert!(
        notes.iter().all(|note| !note.contains("does not exist")),
        "{notes:?}"
    );
    let line = spec.describe(&ReviveChange::MirrorProjectLevel {
        from: Some("50".into()),
        degraded: Some(EPISODE.into()),
    });
    assert!(line.contains(&format!("on project {PROJECT}")), "{line}");

    let applied = world.apply(&plan, now).expect("apply");
    assert!(
        applied
            .warnings
            .iter()
            .all(|w| !w.contains("does not exist")),
        "{applied:?}"
    );
    assert_eq!(
        world
            .project_labels()
            .get(LABEL_KS_LEVEL)
            .map(String::as_str),
        Some("0")
    );
    assert!(world.projects.calls().iter().any(|call| matches!(
        call,
        ProjectsCall::SetLabels { etag: Some(etag), .. } if etag == "etag-0"
    )));
    assert_eq!(world.ingress(), pre_trip_ingress());
    // Again: nothing to revive, the mirror says 0.
    assert!(matches!(
        world.plan(&request(None, false), now).expect("again"),
        RevivePlan::Nothing { .. }
    ));
}

/// A label write that loses a race with the guard re-reads the labels and writes again.
#[test]
fn a_paid_projects_mirror_write_retries_a_concurrent_change() {
    let world = World::paid_tripped50("0");
    let now = at("2026-11-20T18:30:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    world.projects.fail_next(
        |call| matches!(call, ProjectsCall::SetLabels { .. }),
        PortError::Conflict {
            resource: format!("projects/{PROJECT}"),
        },
    );
    world.apply(&plan, now).expect("apply");
    assert_eq!(
        world
            .project_labels()
            .get(LABEL_KS_LEVEL)
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(
        world
            .projects
            .calls()
            .iter()
            .filter(|call| matches!(call, ProjectsCall::SetLabels { .. }))
            .count(),
        2
    );
}

/// A degraded episode of a guard in the old project is named on the paid project's labels:
/// revive refuses until `zcd doctor --repair-state` recorded it, as with a kill-switch service.
#[test]
fn a_degraded_mark_on_a_paid_project_stops_the_revive() {
    let world = World::untripped().paid_external(
        &[(LABEL_KS_LEVEL, "50"), (LABEL_KS_DEGRADED, EPISODE)],
        SpendCapOutput::Configured,
    );
    world.put_state(&graduated(&golden("fresh.json"), "0", OnCeiling::Stop));
    let err = world
        .plan(&request(None, false), at("2026-11-20T18:30:00Z"))
        .expect_err("degraded");
    assert!(matches!(err, ReviveError::StateDegraded { .. }), "{err:?}");
}

/// The ceiling threshold still reached this month (spend 0.55 + the fixed cost still to come
/// ≥ 1): refused with the way out, nothing written. Next month: a plain re-arm.
#[test]
fn a_paid_project_at_its_ceiling_is_not_revived_this_month() {
    let world = World::paid_tripped50("2");
    let err = world
        .plan(&request(None, false), at("2026-11-20T18:30:00Z"))
        .expect_err("ceiling still reached");
    let text = err.to_string();
    assert!(matches!(err, ReviveError::CeilingReached { .. }), "{err:?}");
    assert!(text.contains("0.55 EUR spent"), "{text}");
    assert!(text.contains("ceiling 1.00 EUR"), "{text}");
    assert!(text.contains("zcd graduate --stage create"), "{text}");
    assert!(world.state_writes().is_empty());

    // A fixed cost whose rest of the month stays below the ceiling: revived.
    let world = World::paid_tripped50("0.9");
    let plan = world
        .plan(&request(None, false), at("2026-11-20T18:30:00Z"))
        .expect("below the ceiling");
    assert!(changes(&plan).iter().any(|c| matches!(
        c,
        ReviveChange::WriteAck {
            mode: AckMode::Rearm,
            ..
        }
    )));

    // A new billing month: the usual re-arm.
    let world = World::paid_tripped50("2");
    let now = at("2026-12-02T10:00:00Z");
    let plan = world.plan(&request(None, false), now).expect("next month");
    world.apply(&plan, now).expect("apply");
    assert_eq!(world.state().trip_level, TripLevel::L0);
}

/// Spend of `zcd killswitch test` messages is made up: it does not count against the ceiling.
#[test]
fn test_messages_do_not_count_against_the_ceiling() {
    let world = World::paid_tripped50("0");
    world.put_history(
        &format!(
            "{}{}",
            test_line(NOV, "5", 100),
            history_line(NOV, "0.55", 50)
        ),
        NOV,
    );
    world
        .plan(&request(None, false), at("2026-11-20T18:30:00Z"))
        .expect("the test spend is ignored");
    world.put_history(&history_line(NOV, "1.2", 100), NOV);
    assert!(matches!(
        world.plan(&request(None, false), at("2026-11-20T18:30:00Z")),
        Err(ReviveError::CeilingReached { .. })
    ));
}

/// A paid project (label `zcd-graduate`) whose state lost its ceiling settings is not reopened:
/// nothing would stop it at its ceiling. Plan and apply refuse with the way out.
#[test]
fn a_paid_project_without_ceiling_settings_is_not_revived() {
    let world =
        World::tripped50().paid_external(&[(LABEL_KS_LEVEL, "50")], SpendCapOutput::Configured);
    let now = at("2026-11-20T18:30:00Z");
    let err = world
        .plan(&request(None, false), now)
        .expect_err("settings lost");
    assert!(
        matches!(err, ReviveError::CeilingSettingsLost { .. }),
        "{err:?}"
    );
    assert!(
        err.to_string().contains("zcd graduate --stage create"),
        "{err}"
    );
    assert!(world.state_writes().is_empty());

    // The state read only after billing is linked: apply refuses before the ack.
    let world = World::tripped100_unlinked()
        .paid_external(&[(LABEL_KS_LEVEL, "100")], SpendCapOutput::Configured);
    let state = state_object(ProjectNumber(NUMBER));
    for _ in 0..2 {
        let state = state.clone();
        world.objects.fail_next(
            move |call| matches!(call, StateCall::Read(object) if *object == state),
            PortError::PermissionDenied {
                message: "The billing account for the owning project is disabled".into(),
            },
        );
    }
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let err = world.apply(&plan, now).expect_err("settings lost");
    assert!(err.to_string().contains("has no ceiling settings"), "{err}");
    assert_eq!(world.state().trip_level, TripLevel::L100);
}

/// A trip of this month whose spend the history does not tell (the record was lost) is not
/// reopened; a trip by a `zcd killswitch test` message is. An earlier ack of the month counts
/// when it recorded more spend than the history has.
#[test]
fn a_trip_without_its_spend_or_below_an_earlier_ack_is_not_revived() {
    let now = at("2026-11-20T18:30:00Z");
    let world = World::paid_tripped50("0");
    world.put_history("", NOV);
    let err = world
        .plan(&request(None, false), now)
        .expect_err("spend unknown");
    assert!(
        matches!(err, ReviveError::CeilingSpendUnknown { .. }),
        "{err:?}"
    );
    assert!(err.to_string().contains("2026-11"), "{err}");
    world.put_history(&test_line(NOV, "0.5", 50), NOV);
    world
        .plan(&request(None, false), now)
        .expect("a test tripped it");

    // History 0.55, an ack of this month 0.99: 0.99 + the fixed cost still due ≥ 1.
    let world = World::paid_tripped50("0.1");
    world
        .plan(&request(None, false), now)
        .expect("the history alone stays below");
    let mut state = world.state();
    state.ack = Some(Ack {
        mode: AckMode::Rearm,
        acked_through_interval: Some(Timestamp::parse(NOV).expect("ts")),
        tripped_level: TripLevel::L50,
        cost_at_ack: [(
            Timestamp::parse(NOV).expect("ts"),
            "0.99".parse().expect("amount"),
        )]
        .into_iter()
        .collect(),
        budget_amount: None,
        raised_at: None,
    });
    world.put_state(&state.to_canonical_bytes().expect("encode"));
    let err = world
        .plan(&request(None, false), now)
        .expect_err("the ack counts");
    assert!(err.to_string().contains("0.99 EUR spent"), "{err}");
}

/// The newest spend rate the kill switch recorded counts 14 hours; without one the check counts
/// none and says so, in the plan and in apply.
#[test]
fn the_recorded_spend_rate_counts_and_its_absence_is_a_warning() {
    let now = at("2026-11-20T18:30:00Z");
    let rated = |cost: &str, rate: &str, hour: u8| {
        history_line(NOV, cost, 0).replace(
            "\"recorded_at\":\"2026-11-20T10:00:00Z\"",
            &format!("\"rate\":\"{rate}\",\"recorded_at\":\"2026-11-20T{hour}:00:00Z\""),
        )
    };
    let world = World::paid_tripped50("0");
    let RevivePlan::Planned { notes, .. } = world.plan(&request(None, false), now).expect("plan")
    else {
        panic!("planned");
    };
    assert!(
        notes.iter().any(|note| note.contains("no spend rate")),
        "{notes:?}"
    );
    // 0.55 + 14 · 0.05 = 1.25 ≥ 1.
    world.put_history(
        &format!(
            "{}{}",
            history_line(NOV, "0.55", 50),
            rated("0.4", "0.05", 11)
        ),
        NOV,
    );
    let err = world
        .plan(&request(None, false), now)
        .expect_err("the rate reaches it");
    assert!(
        err.to_string()
            .contains("14 h of the recorded spend rate 0.05 EUR an hour"),
        "{err}"
    );
    // A newer, slower rate: 0.55 + 14 · 0.01 < 1, and no warning.
    world.put_history(
        &format!(
            "{}{}{}",
            history_line(NOV, "0.55", 50),
            rated("0.4", "0.05", 11),
            rated("0.45", "0.01", 12)
        ),
        NOV,
    );
    let plan = world.plan(&request(None, false), now).expect("allowed");
    let RevivePlan::Planned { notes, .. } = &plan else {
        panic!("planned");
    };
    assert!(
        notes.iter().all(|note| !note.contains("no spend rate")),
        "{notes:?}"
    );
    // Apply warns as the plan does when no rate is recorded.
    let world = World::paid_tripped50("0");
    let plan = world.plan(&request(None, false), now).expect("plan");
    let applied = world.apply(&plan, now).expect("apply");
    assert!(
        applied
            .warnings
            .iter()
            .any(|warning| warning.contains("no spend rate")),
        "{applied:?}"
    );
}

/// A plan made while billing was unlinked reads the state only once it is linked: apply checks
/// the ceiling then, before the ack, and leaves billing linked with the error.
#[test]
fn the_ceiling_is_checked_again_after_linking() {
    let world = World::tripped100_unlinked()
        .paid_external(&[(LABEL_KS_LEVEL, "100")], SpendCapOutput::Configured);
    world.put_state(&graduated(&world.state_bytes(), "0", OnCeiling::Unlink));
    let state = state_object(ProjectNumber(NUMBER));
    for _ in 0..2 {
        let state = state.clone();
        world.objects.fail_next(
            move |call| matches!(call, StateCall::Read(object) if *object == state),
            PortError::PermissionDenied {
                message: "The billing account for the owning project is disabled".into(),
            },
        );
    }
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&request(None, false), now).expect("plan");
    assert!(changes(&plan).contains(&ReviveChange::ReadStateAfterLink));
    let err = world
        .apply(&plan, now)
        .expect_err("ceiling reached: 1.05 spent");
    let text = err.to_string();
    assert!(text.contains("is now linked"), "{text}");
    assert!(text.contains("still reaches its ceiling"), "{text}");
    assert_eq!(world.state().trip_level, TripLevel::L100);
}

/// `--raise-budget` has no meaning in a paid project: the ceiling decides.
#[test]
fn raise_budget_is_refused_in_a_paid_project() {
    let world = World::paid_tripped50("0");
    let err = world
        .plan(&request(Some("5"), false), at("2026-11-20T18:30:00Z"))
        .expect_err("refused");
    assert!(
        matches!(err, ReviveError::RaiseBudgetGraduated(_)),
        "{err:?}"
    );
    assert!(err.to_string().contains("ceiling"), "{err}");
    assert!(
        !world
            .budgets
            .calls()
            .iter()
            .any(|call| matches!(call, BudgetsCall::SetBudgetAmount { .. }))
    );
    // Also a state with `graduate` on a project that lost its label.
    let world = World::tripped50();
    world.put_state(&graduated(&golden("tripped50.json"), "0", OnCeiling::Stop));
    assert!(matches!(
        world.plan(&request(Some("5"), false), at("2026-11-20T18:30:00Z")),
        Err(ReviveError::RaiseBudgetGraduated(_))
    ));
}

/// While Google enforces the spend cap, revive warns; `--lift-spend-cap` sets it to wait for the
/// next billing month, also when nothing else is tripped.
#[test]
fn lift_spend_cap_sets_awaiting_next_period() {
    let world = World::paid_tripped50("0");
    let cap = world.spend_cap_budget();
    world
        .budgets
        .simulate_output(&cap, SpendCapOutput::Enforced);
    let now = at("2026-11-20T18:30:00Z");
    let RevivePlan::Planned { notes, spec, .. } =
        world.plan(&request(None, false), now).expect("plan")
    else {
        panic!("planned");
    };
    assert!(
        notes.iter().any(|note| note.contains("--lift-spend-cap")),
        "{notes:?}"
    );
    assert!(!spec.lift_spend_cap);

    let plan = world.plan(&lift_request(), now).expect("plan");
    let RevivePlan::Planned { spec, .. } = &plan else {
        panic!("planned");
    };
    let lift = ReviveChange::LiftSpendCap {
        budget: cap.0.clone(),
    };
    assert!(spec.changes.contains(&lift));
    let line = spec.describe(&lift);
    assert!(line.contains("AWAITING_NEXT_PERIOD"), "{line}");
    assert!(line.contains("without Google's ceiling"), "{line}");
    assert!(line.contains("kill switch stays"), "{line}");
    let applied = world.apply(&plan, now).expect("apply");
    assert!(
        applied.done.iter().any(|line| line.contains("lifted")),
        "{applied:?}"
    );
    assert_eq!(
        world.budgets.stored_spend_cap(&cap).map(|cap| cap.input),
        Some(SpendCapInput::AwaitingNextPeriod)
    );
    assert_eq!(world.state().trip_level, TripLevel::L0);

    // Only the cap: the kill switch never tripped.
    let world =
        World::untripped().paid_external(&[(LABEL_KS_LEVEL, "0")], SpendCapOutput::Enforced);
    world.put_state(&graduated(&golden("fresh.json"), "0", OnCeiling::Stop));
    let plan = world.plan(&lift_request(), now).expect("plan");
    assert_eq!(
        changes(&plan),
        [ReviveChange::LiftSpendCap {
            budget: world.spend_cap_budget().0
        }]
    );
    let applied = world.apply(&plan, now).expect("apply");
    assert!(!applied.nothing, "{applied:?}");
    assert_eq!(
        world
            .budgets
            .stored_spend_cap(&world.spend_cap_budget())
            .map(|cap| cap.input),
        Some(SpendCapInput::AwaitingNextPeriod)
    );
}

/// `--lift-spend-cap` only lifts a cap Google enforces, only in a paid project.
#[test]
fn lift_spend_cap_is_refused_without_an_enforced_cap() {
    let now = at("2026-11-20T18:30:00Z");
    let world = World::paid_tripped50("0");
    let err = world.plan(&lift_request(), now).expect_err("configured");
    assert!(matches!(err, ReviveError::SpendCapRefused(_)), "{err:?}");
    assert!(err.to_string().contains("nothing to lift"), "{err}");

    let world = World::tripped50();
    let err = world
        .plan(&lift_request(), now)
        .expect_err("zero-cost project");
    assert!(
        err.to_string().contains("not an app's paid project"),
        "{err}"
    );
    assert!(world.state_writes().is_empty());
}

/// An edited plan cannot add or drop the lift.
#[test]
fn a_plan_that_lifts_without_the_flag_is_rejected() {
    let world = World::paid_tripped50("0");
    let cap = world.spend_cap_budget();
    world
        .budgets
        .simulate_output(&cap, SpendCapOutput::Enforced);
    let now = at("2026-11-21T09:00:00Z");
    let plan = world.plan(&lift_request(), now).expect("plan");
    let err = apply_edited(&world, &plan, |spec| spec.lift_spend_cap = false);
    assert!(matches!(err, ReviveError::PlanRejected(_)), "{err:?}");
    let plain = world.plan(&request(None, false), now).expect("plan");
    let err = apply_edited(&world, &plain, |spec| spec.lift_spend_cap = true);
    assert!(matches!(err, ReviveError::PlanRejected(_)), "{err:?}");
    assert_eq!(
        world.budgets.stored_spend_cap(&cap).map(|cap| cap.input),
        Some(SpendCapInput::Configured)
    );
}
