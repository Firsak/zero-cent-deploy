//! Deploy guard and `zcd doctor --repair-state` on fakes.

use std::time::UNIX_EPOCH;

use zcd_core::ks_guard::{
    EXIT_STATE_INVALID, EXIT_TRIPPED, InvalidReason, LabelRepairPorts, MirrorSource, RepairError,
    RepairOutcome, Verdict, check_human, check_level_label, check_mirror_ahead, check_state,
    killswitch_service, repair_from_labels, repair_state,
};
use zcd_core::ks_state::{
    HardStop, HardStopMode, Intent, IntentStatus, KsState, LABEL_KS_DEGRADED, LABEL_PREV_STATUS,
    PREV_STATUS_RUNNING, PriorIngress, TripLevel, degraded_release_message, state_object,
};
use zcd_core::ports::{
    HostingConfig, Ingress, InstanceName, InstanceStatus, Labels, PortError, ProjectId,
    ProjectNumber, Service, Site, SiteId, WritePrecondition,
};
use zcd_testkit::{
    FakeCompute, FakeHosting, FakeRun, FakeStateStore, RunCall, StateCall, block_on,
};

const NUMBER: ProjectNumber = ProjectNumber(123_456_789_012);

fn project() -> ProjectId {
    ProjectId::parse("zcd-home-4f2a1c").expect("project id")
}

fn fresh() -> KsState {
    KsState::fresh(HardStop {
        mode: HardStopMode::On,
        consented_by: Some("owner@example.com".into()),
        consented_at: None,
        project_id: "zcd-home-4f2a1c".into(),
    })
}

fn rebuilt_tripped() -> KsState {
    let mut state = fresh();
    state.rebuilt = true;
    state.trip_level = TripLevel::L50;
    state.hard_stop.consented_by = None;
    state.intent = Some(Intent {
        billing_account: None,
        services: [(
            "projects/zcd-home-4f2a1c/locations/europe-west1/services/my-blog".to_owned(),
            PriorIngress::All,
        )]
        .into(),
        sites: Default::default(),
        vms: Default::default(),
        status: IntentStatus::Acting,
        unlink_requested_at: None,
        scaling: Default::default(),
        alerted: Default::default(),
    });
    state
}

fn store_with(state: &KsState) -> FakeStateStore {
    let store = FakeStateStore::new();
    store.put(
        &state_object(NUMBER),
        &state.to_canonical_bytes().expect("encode"),
    );
    store
}

#[test]
fn human_path_reads_the_state_object() {
    assert_eq!(
        block_on(check_state(&store_with(&fresh()), NUMBER)),
        Verdict::Clear
    );

    let mut tripped = fresh();
    tripped.trip_level = TripLevel::L100;
    tripped.intent = rebuilt_tripped().intent;
    let verdict = block_on(check_state(&store_with(&tripped), NUMBER));
    assert_eq!(verdict, Verdict::Tripped(TripLevel::L100));
    assert_eq!(verdict.exit_code(), Some(EXIT_TRIPPED));
    assert!(verdict.to_string().contains("zcd revive"));

    let missing = block_on(check_state(&FakeStateStore::new(), NUMBER));
    assert_eq!(missing, Verdict::Invalid(InvalidReason::Missing));
    assert_eq!(missing.exit_code(), Some(EXIT_STATE_INVALID));

    let corrupt = FakeStateStore::new();
    corrupt.put(&state_object(NUMBER), b"{\"schema\": 1");
    let verdict = block_on(check_state(&corrupt, NUMBER));
    assert!(
        matches!(verdict, Verdict::Invalid(InvalidReason::Corrupt(_))),
        "{verdict:?}"
    );
    assert_eq!(verdict.exit_code(), Some(EXIT_STATE_INVALID));

    // Rebuilt wins over the trip level: the state must be confirmed first.
    let verdict = block_on(check_state(&store_with(&rebuilt_tripped()), NUMBER));
    assert_eq!(verdict, Verdict::Invalid(InvalidReason::Rebuilt));
    assert_eq!(verdict.exit_code(), Some(EXIT_STATE_INVALID));

    let unreadable = store_with(&fresh());
    unreadable.fail_next(
        |call| matches!(call, StateCall::Read(_)),
        PortError::Unavailable {
            message: "timeout".into(),
        },
    );
    let verdict = block_on(check_state(&unreadable, NUMBER));
    assert!(
        matches!(verdict, Verdict::Invalid(InvalidReason::Unreadable(_))),
        "fail closed: {verdict:?}"
    );
    assert_eq!(verdict.exit_code(), Some(EXIT_STATE_INVALID));
    assert!(verdict.to_string().contains("fail closed"));
}

fn killswitch(labels: &[(&str, &str)]) -> Service {
    Service {
        name: killswitch_service(&project()),
        ingress: Ingress::Internal,
        labels: labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<Labels>(),
        uri: None,
        latest_ready_revision: None,
        scaling: Default::default(),
        traffic: Vec::new(),
        image: None,
        sidecars: Vec::new(),
        unexpected_containers: Vec::new(),
    }
}

#[test]
fn ci_path_reads_the_mirror_label_and_fails_closed() {
    let run = FakeRun::new().with_service(killswitch(&[("zcd-ks-level", "0")]));
    assert_eq!(
        block_on(check_level_label(MirrorSource::Service(&run), &project())),
        Verdict::Clear
    );
    assert_eq!(
        run.calls(),
        [RunCall::GetService(killswitch_service(&project()))],
        "one read, no state bucket access"
    );

    let run = FakeRun::new().with_service(killswitch(&[("zcd-ks-level", "50")]));
    assert_eq!(
        block_on(check_level_label(MirrorSource::Service(&run), &project())),
        Verdict::Tripped(TripLevel::L50)
    );

    for labels in [&[][..], &[("zcd-ks-level", "5")][..]] {
        let run = FakeRun::new().with_service(killswitch(labels));
        let verdict = block_on(check_level_label(MirrorSource::Service(&run), &project()));
        assert!(
            matches!(verdict, Verdict::Invalid(InvalidReason::LabelMissing(_))),
            "{labels:?}: {verdict:?}"
        );
        assert_eq!(verdict.exit_code(), Some(EXIT_STATE_INVALID));
    }

    let verdict = block_on(check_level_label(
        MirrorSource::Service(&FakeRun::new()),
        &project(),
    ));
    assert_eq!(verdict, Verdict::Invalid(InvalidReason::ServiceMissing));
    assert_eq!(verdict.exit_code(), Some(EXIT_STATE_INVALID));

    let run = FakeRun::new().with_service(killswitch(&[("zcd-ks-level", "0")]));
    run.fail_next(
        |_| true,
        PortError::PermissionDenied {
            message: "run.services.get".into(),
        },
    );
    let verdict = block_on(check_level_label(MirrorSource::Service(&run), &project()));
    assert!(
        matches!(verdict, Verdict::Invalid(InvalidReason::Unreadable(_))),
        "{verdict:?}"
    );
}

#[test]
fn repair_state_clears_rebuilt_after_describing_it() {
    let store = store_with(&rebuilt_tripped());
    let outcome = block_on(repair_state(&store, NUMBER)).expect("repaired");
    let RepairOutcome::Repaired { summary } = outcome else {
        panic!("expected a repair, got {outcome:?}");
    };
    assert!(summary.contains("trip level: 50"), "{summary}");
    assert!(
        summary.contains("my-blog: restore ingress to all"),
        "{summary}"
    );
    assert!(
        summary.contains("rebuilt from the zcd-hard-stop label"),
        "{summary}"
    );
    let stored = store.object(&state_object(NUMBER)).expect("state");
    let state = KsState::parse(&stored.bytes).expect("valid");
    assert!(!state.rebuilt);
    assert_eq!(state.trip_level, TripLevel::L50, "only the flag changes");
    // The write was conditional on the generation that was read.
    assert!(store.calls().iter().any(|call| matches!(
        call,
        StateCall::Write {
            precondition: WritePrecondition::GenerationMatch(_),
            ..
        }
    )));
    // Now the guard reports the trip instead of the rebuilt state.
    assert_eq!(
        block_on(check_state(&store, NUMBER)),
        Verdict::Tripped(TripLevel::L50)
    );
    assert_eq!(
        block_on(repair_state(&store, NUMBER)).expect("idempotent"),
        RepairOutcome::NothingToRepair
    );
}

#[test]
fn repair_state_retries_a_concurrent_write_and_refuses_missing_or_corrupt() {
    let store = store_with(&rebuilt_tripped());
    store.fail_next(
        |call| matches!(call, StateCall::Write { .. }),
        PortError::Conflict {
            resource: "state".into(),
        },
    );
    assert!(matches!(
        block_on(repair_state(&store, NUMBER)),
        Ok(RepairOutcome::Repaired { .. })
    ));
    let reads = store
        .calls()
        .iter()
        .filter(|call| matches!(call, StateCall::Read(_)))
        .count();
    assert_eq!(reads, 2, "re-read after the 412");

    assert!(matches!(
        block_on(repair_state(&FakeStateStore::new(), NUMBER)),
        Err(RepairError::Missing)
    ));
    let corrupt = FakeStateStore::new();
    corrupt.put(&state_object(NUMBER), b"[]");
    let err = block_on(repair_state(&corrupt, NUMBER)).expect_err("corrupt");
    assert!(matches!(err, RepairError::Corrupt(_)), "{err}");
    assert!(
        corrupt
            .calls()
            .iter()
            .all(|call| !matches!(call, StateCall::Write { .. })),
        "a corrupt object is never overwritten"
    );
}

#[test]
fn human_path_refuses_a_mirror_above_the_state_and_names_a_degraded_kill_switch() {
    let store = store_with(&fresh());
    let run = FakeRun::new().with_service(killswitch(&[("zcd-ks-level", "0")]));
    assert_eq!(
        block_on(check_human(
            &store,
            MirrorSource::Service(&run),
            &project(),
            NUMBER
        )),
        Verdict::Clear
    );

    let run = FakeRun::new().with_service(killswitch(&[
        ("zcd-ks-level", "50"),
        (LABEL_KS_DEGRADED, "20261114t161500z"),
    ]));
    let verdict = block_on(check_human(
        &store,
        MirrorSource::Service(&run),
        &project(),
        NUMBER,
    ));
    assert_eq!(
        verdict,
        Verdict::Invalid(InvalidReason::MirrorAhead {
            mirror: TripLevel::L50,
            since: "20261114t161500z".into(),
        })
    );
    assert_eq!(verdict.exit_code(), Some(EXIT_STATE_INVALID));
    let text = verdict.to_string();
    assert!(
        text.contains("closed the project at 50% (since 2026-11-14T16:15:00Z)"),
        "{text}"
    );
    assert!(text.contains("zcd doctor --repair-state"), "{text}");

    // Without the label: refused as a trip (exit 20).
    let run = FakeRun::new().with_service(killswitch(&[("zcd-ks-level", "100")]));
    let verdict = block_on(check_human(
        &store,
        MirrorSource::Service(&run),
        &project(),
        NUMBER,
    ));
    assert_eq!(verdict, Verdict::Tripped(TripLevel::L100));
    // A tripped state wins over the mirror (exit 20).
    let mut tripped = rebuilt_tripped();
    tripped.rebuilt = false;
    let verdict = block_on(check_human(
        &store_with(&tripped),
        MirrorSource::Service(&run),
        &project(),
        NUMBER,
    ));
    assert_eq!(verdict, Verdict::Tripped(TripLevel::L50));
}

fn closed(name: &str, labels: &[(&str, &str)]) -> Service {
    Service {
        name: zcd_core::ports::ServiceName {
            project: project(),
            region: "europe-west1".into(),
            service: name.into(),
        },
        ..killswitch(labels)
    }
}

const EPISODE: &str = "20261114t161500z";

/// `zcd-home` disabled by the kill switch in [`EPISODE`], `zcd-hand` disabled by a person.
fn disabled_sites() -> FakeHosting {
    let site = |id: &str| Site {
        id: SiteId(id.into()),
        project: project(),
        default_url: format!("https://{id}.web.app"),
    };
    let hosting = FakeHosting::new()
        .with_site(site("zcd-home"))
        .with_live_config(&SiteId("zcd-home".into()), HostingConfig::default())
        .with_site(site("zcd-hand"))
        .with_live_config(&SiteId("zcd-hand".into()), HostingConfig::default());
    hosting.simulate_site_disable_with(
        &SiteId("zcd-home".into()),
        &degraded_release_message(EPISODE),
    );
    hosting.simulate_site_disable(&SiteId("zcd-hand".into()));
    hosting
}

#[test]
fn repair_from_labels_records_the_trip_and_names_a_retention_policy_when_refused() {
    let run = FakeRun::new()
        .with_service(killswitch(&[
            ("zcd-ks-level", "50"),
            (LABEL_KS_DEGRADED, EPISODE),
        ]))
        .with_service(closed(
            "my-blog",
            &[("zcd-prev-ingress", "all"), (LABEL_KS_DEGRADED, EPISODE)],
        ))
        .with_service(closed(
            "notes",
            &[
                ("zcd-prev-scaling", "auto-min1-max20"),
                (LABEL_KS_DEGRADED, EPISODE),
            ],
        ))
        // A stale label, and one of an earlier episode: neither is part of this one.
        .with_service(closed("private", &[("zcd-prev-ingress", "all")]))
        .with_service(closed(
            "older",
            &[
                ("zcd-prev-ingress", "all"),
                (LABEL_KS_DEGRADED, "20261001t000000z"),
            ],
        ))
        // Internal without any label (zcd-dispatch, a private worker): not part of it either.
        .with_service(closed("zcd-dispatch", &[]));
    let hosting = disabled_sites();
    let store = store_with(&fresh());
    // Stopped in this episode, by a person, and in an earlier episode.
    let vm = |name: &str| {
        InstanceName::parse(&format!(
            "projects/zcd-home-4f2a1c/zones/europe-west1-b/instances/{name}"
        ))
        .expect("vm name")
    };
    let compute = FakeCompute::new()
        .with_instance(vm("db"), InstanceStatus::Terminated)
        .with_instance(vm("by-hand"), InstanceStatus::Terminated)
        .with_instance(vm("old-db"), InstanceStatus::Terminated);
    let tag = |episode: &str| -> Labels {
        [
            (LABEL_KS_DEGRADED.to_owned(), episode.to_owned()),
            (LABEL_PREV_STATUS.to_owned(), PREV_STATUS_RUNNING.to_owned()),
        ]
        .into()
    };
    compute.label_by_hand(&vm("db"), tag(EPISODE));
    compute.label_by_hand(&vm("old-db"), tag("20261001t000000z"));
    let ports = LabelRepairPorts {
        store: &store,
        projects: &zcd_testkit::FakeProjects::new(),
        run: &run,
        hosting: &hosting,
        compute: &compute,
    };
    // Refused for good: the error names what to remove.
    store.fail_next(
        |call| matches!(call, StateCall::Write { .. }),
        PortError::PermissionDenied {
            message: "Object is subject to bucket's retention policy".into(),
        },
    );
    let err =
        block_on(repair_from_labels(ports, &project(), NUMBER, UNIX_EPOCH)).expect_err("refused");
    let text = err.to_string();
    assert!(matches!(err, RepairError::Unwritable { .. }), "{text}");
    assert!(text.contains("--clear-retention-period"), "{text}");
    assert!(
        text.contains("--no-event-based-hold --no-temporary-hold"),
        "{text}"
    );

    let outcome =
        block_on(repair_from_labels(ports, &project(), NUMBER, UNIX_EPOCH)).expect("repaired");
    let RepairOutcome::FromLabels {
        summary,
        unknown,
        merged,
    } = outcome
    else {
        panic!("expected a repair from labels, got {outcome:?}");
    };
    assert!(!merged);
    assert!(summary.contains("trip level: 50"), "{summary}");
    assert!(
        summary.contains("my-blog: restore ingress to all"),
        "{summary}"
    );
    assert!(
        summary.contains("notes: restore service-level scaling to automatic, min 1, max 20"),
        "{summary}"
    );
    assert!(unknown.contains("ALERT stop-vm-unrecorded"), "{unknown}");
    assert!(
        unknown.contains(
            "instances/old-db carries zcd-ks-degraded=20261001t000000z of another episode"
        ),
        "{unknown}"
    );
    assert!(!unknown.contains("by-hand"), "{unknown}");
    assert!(
        unknown.contains("site zcd-hand is disabled, but not by the kill switch in this episode"),
        "{unknown}"
    );
    assert!(!unknown.contains("zcd-dispatch"), "{unknown}");
    assert!(
        unknown.contains(
            "services/older carries zcd-ks-degraded=20261001t000000z of another episode (prior ingress all)"
        ),
        "{unknown}"
    );
    let state =
        KsState::parse(&store.object(&state_object(NUMBER)).expect("state").bytes).expect("valid");
    assert_eq!(state.trip_level, TripLevel::L50);
    let intent = state.intent.as_ref().expect("intent");
    let names: Vec<&str> = intent
        .services
        .keys()
        .chain(intent.scaling.keys())
        .map(|key| key.rsplit('/').next().unwrap_or_default())
        .collect();
    assert_eq!(names, ["my-blog", "notes"]);
    assert_eq!(intent.sites.keys().collect::<Vec<_>>(), ["zcd-home"]);
    assert_eq!(
        intent.vms.iter().collect::<Vec<_>>(),
        ["projects/zcd-home-4f2a1c/zones/europe-west1-b/instances/db"]
    );
    // Labels are left to `zcd revive`.
    assert_eq!(compute.labels(&vm("db")), Some(tag(EPISODE)));
    assert!(
        intent.sites["zcd-home"]
            .prior_version
            .as_deref()
            .is_some_and(|version| version.starts_with("sites/zcd-home/versions/")),
        "{intent:?}"
    );
    assert_eq!(
        state.tripped_at.as_ref().map(|at| at.as_str()),
        Some("2026-11-14T16:15:00Z")
    );
    assert_eq!(
        state.hard_stop.mode,
        HardStopMode::On,
        "the consent is kept"
    );
    // Once recorded, `zcd revive` takes over.
    assert_eq!(
        block_on(repair_from_labels(ports, &project(), NUMBER, UNIX_EPOCH)).expect("again"),
        RepairOutcome::NothingToRepair
    );
    // No label: nothing to repair.
    let plain = FakeRun::new().with_service(killswitch(&[("zcd-ks-level", "0")]));
    let ports = LabelRepairPorts {
        store: &store_with(&fresh()),
        projects: &zcd_testkit::FakeProjects::new(),
        run: &plain,
        hosting: &hosting,
        compute: &FakeCompute::new(),
    };
    assert_eq!(
        block_on(repair_from_labels(ports, &project(), NUMBER, UNIX_EPOCH)).expect("nothing"),
        RepairOutcome::NothingToRepair
    );
}

#[test]
fn repair_from_labels_adds_what_the_episode_closed_to_a_recorded_trip() {
    let run = FakeRun::new()
        .with_service(killswitch(&[
            ("zcd-ks-level", "50"),
            (LABEL_KS_DEGRADED, EPISODE),
        ]))
        .with_service(closed(
            "new-app",
            &[("zcd-prev-ingress", "all"), (LABEL_KS_DEGRADED, EPISODE)],
        ));
    let hosting = FakeHosting::new();
    let mut tripped = rebuilt_tripped();
    tripped.rebuilt = false;
    let store = store_with(&tripped);
    let ports = LabelRepairPorts {
        store: &store,
        projects: &zcd_testkit::FakeProjects::new(),
        run: &run,
        hosting: &hosting,
        compute: &FakeCompute::new(),
    };
    let outcome = block_on(repair_from_labels(ports, &project(), NUMBER, UNIX_EPOCH)).expect("ok");
    assert!(
        matches!(outcome, RepairOutcome::FromLabels { merged: true, .. }),
        "{outcome:?}"
    );
    let state =
        KsState::parse(&store.object(&state_object(NUMBER)).expect("state").bytes).expect("valid");
    let intent = state.intent.as_ref().expect("intent");
    let key = "projects/zcd-home-4f2a1c/locations/europe-west1/services/new-app";
    assert_eq!(intent.services.get(key), Some(&PriorIngress::All));
    // What the trip recorded stays; a second run has nothing to add.
    assert_eq!(state.trip_level, tripped.trip_level);
    assert_eq!(
        block_on(repair_from_labels(ports, &project(), NUMBER, UNIX_EPOCH)).expect("again"),
        RepairOutcome::NothingToRepair
    );
}

#[test]
fn route_and_domain_refuse_a_mirror_ahead_but_not_a_missing_kill_switch() {
    assert_eq!(
        block_on(check_mirror_ahead(
            MirrorSource::Service(&FakeRun::new()),
            &project()
        )),
        Verdict::Clear
    );
    let run = FakeRun::new().with_service(killswitch(&[]));
    assert_eq!(
        block_on(check_mirror_ahead(MirrorSource::Service(&run), &project())),
        Verdict::Clear
    );
    let run = FakeRun::new().with_service(killswitch(&[("zcd-ks-level", "50")]));
    assert_eq!(
        block_on(check_mirror_ahead(MirrorSource::Service(&run), &project())),
        Verdict::Tripped(TripLevel::L50)
    );
    let run = FakeRun::new().with_service(killswitch(&[
        ("zcd-ks-level", "100"),
        (LABEL_KS_DEGRADED, EPISODE),
    ]));
    let verdict = block_on(check_mirror_ahead(MirrorSource::Service(&run), &project()));
    assert_eq!(verdict.exit_code(), Some(EXIT_STATE_INVALID), "{verdict}");
}

fn paid_project(labels: &[(&str, &str)]) -> zcd_core::ports::Project {
    zcd_core::ports::Project {
        id: project(),
        number: NUMBER,
        display_name: "zcd".into(),
        labels: [("zcd-graduate", "blog")]
            .iter()
            .chain(labels)
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        state: zcd_core::ports::ProjectState::Active,
        parent: None,
        etag: None,
    }
}

/// The three verdicts of a paid project with `project` labels and, when `service` is `Some`, a
/// kill-switch service with those labels: CI, a person's deploy, route and domain.
fn paid_verdicts(
    project_labels: &[(&str, &str)],
    service: Option<&[(&str, &str)]>,
) -> [Verdict; 3] {
    use zcd_testkit::FakeProjects;

    let run = match service {
        Some(labels) => FakeRun::new().with_service(killswitch(labels)),
        None => FakeRun::new(),
    };
    let paid = paid_project(project_labels);
    let projects = FakeProjects::new().with_project(paid.clone());
    let mirror = MirrorSource::of(&paid.labels, &run, &projects);
    assert!(matches!(mirror, MirrorSource::Paid { .. }));
    let store = store_with(&fresh());
    [
        block_on(check_level_label(mirror, &project())),
        block_on(check_human(&store, mirror, &project(), NUMBER)),
        block_on(check_mirror_ahead(mirror, &project())),
    ]
}

/// A paid project (label `zcd-graduate`) whose guard runs in the old project: the mirror is on
/// the project's own labels, and the project has no kill-switch service.
#[test]
fn a_paid_project_with_an_external_guard_reads_its_own_labels() {
    for (labels, ci, human) in [
        (&[("zcd-ks-level", "0")][..], Verdict::Clear, Verdict::Clear),
        (
            &[("zcd-ks-level", "50")][..],
            Verdict::Tripped(TripLevel::L50),
            Verdict::Tripped(TripLevel::L50),
        ),
        (
            &[("zcd-ks-level", "100"), (LABEL_KS_DEGRADED, EPISODE)][..],
            Verdict::Tripped(TripLevel::L100),
            Verdict::Invalid(InvalidReason::MirrorAhead {
                mirror: TripLevel::L100,
                since: EPISODE.into(),
            }),
        ),
        (
            &[][..],
            Verdict::Invalid(InvalidReason::ProjectLabelMissing(None)),
            Verdict::Invalid(InvalidReason::ProjectLabelMissing(None)),
        ),
        (
            &[("zcd-ks-level", "7")][..],
            Verdict::Invalid(InvalidReason::ProjectLabelMissing(Some("7".into()))),
            Verdict::Invalid(InvalidReason::ProjectLabelMissing(Some("7".into()))),
        ),
    ] {
        let [got_ci, got_human, ahead] = paid_verdicts(labels, None);
        assert_eq!(got_ci, ci, "{labels:?}");
        assert_eq!(got_human, human, "{labels:?}");
        match &human {
            Verdict::Invalid(InvalidReason::ProjectLabelMissing(_)) => {
                assert_eq!(ahead, Verdict::Clear, "route and domain go on")
            }
            verdict => assert_eq!(&ahead, verdict, "{labels:?}"),
        }
    }

    let missing = Verdict::Invalid(InvalidReason::ProjectLabelMissing(None));
    assert_eq!(missing.exit_code(), Some(EXIT_STATE_INVALID));
    let text = missing.to_string();
    assert!(text.contains("label of this paid project"), "{text}");
    assert!(text.contains("zcd-killswitch service"), "{text}");
    assert!(text.contains("fail closed"), "{text}");
}

/// A paid project whose guard had to run inside it (Google refused a budget that notifies
/// another project's topic): the mirror is on its own kill-switch service only.
#[test]
fn a_paid_project_with_an_internal_guard_reads_its_service() {
    for (service, ci, human) in [
        (&[("zcd-ks-level", "0")][..], Verdict::Clear, Verdict::Clear),
        (
            &[("zcd-ks-level", "50")][..],
            Verdict::Tripped(TripLevel::L50),
            Verdict::Tripped(TripLevel::L50),
        ),
        (
            &[("zcd-ks-level", "100"), (LABEL_KS_DEGRADED, EPISODE)][..],
            Verdict::Tripped(TripLevel::L100),
            Verdict::Invalid(InvalidReason::MirrorAhead {
                mirror: TripLevel::L100,
                since: EPISODE.into(),
            }),
        ),
        (
            &[][..],
            Verdict::Invalid(InvalidReason::ProjectLabelMissing(None)),
            Verdict::Invalid(InvalidReason::ProjectLabelMissing(None)),
        ),
        (
            &[("zcd-ks-level", "x")][..],
            Verdict::Invalid(InvalidReason::ProjectLabelMissing(Some("x".into()))),
            Verdict::Invalid(InvalidReason::ProjectLabelMissing(Some("x".into()))),
        ),
    ] {
        let [got_ci, got_human, _] = paid_verdicts(&[], Some(service));
        assert_eq!(got_ci, ci, "{service:?}");
        assert_eq!(got_human, human, "{service:?}");
    }
}

/// Both places carry a mirror: the higher level wins, `zcd-ks-degraded` in either counts, and
/// an unknown value in either fails closed.
#[test]
fn a_paid_project_with_both_mirrors_takes_the_higher_level() {
    let level = |value: &'static str| [("zcd-ks-level", value)];
    for (own, service, ci) in [
        ("0", "50", Verdict::Tripped(TripLevel::L50)),
        ("50", "0", Verdict::Tripped(TripLevel::L50)),
        ("100", "50", Verdict::Tripped(TripLevel::L100)),
        ("50", "100", Verdict::Tripped(TripLevel::L100)),
        ("0", "0", Verdict::Clear),
        (
            "0",
            "7",
            Verdict::Invalid(InvalidReason::ProjectLabelMissing(Some("7".into()))),
        ),
        (
            "7",
            "100",
            Verdict::Invalid(InvalidReason::ProjectLabelMissing(Some("7".into()))),
        ),
    ] {
        let [got_ci, got_human, _] = paid_verdicts(&level(own), Some(&level(service)));
        assert_eq!(got_ci, ci, "project {own}, service {service}");
        assert_eq!(got_human, ci, "project {own}, service {service}");
    }
    // Degraded on the service, the higher level on the project.
    let [ci, human, ahead] = paid_verdicts(
        &[("zcd-ks-level", "100")],
        Some(&[("zcd-ks-level", "50"), (LABEL_KS_DEGRADED, EPISODE)]),
    );
    assert_eq!(ci, Verdict::Tripped(TripLevel::L100));
    let expected = Verdict::Invalid(InvalidReason::MirrorAhead {
        mirror: TripLevel::L100,
        since: EPISODE.into(),
    });
    assert_eq!(human, expected);
    assert_eq!(ahead, expected);
}

/// The merge itself: only the two mirror labels come back.
#[test]
fn mirrors_of_a_paid_project_merge_to_two_labels() {
    use zcd_core::ks_guard::merge_mirrors;
    let labels = |pairs: &[(&str, &str)]| -> Labels {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };
    let own = labels(&[("zcd-graduate", "blog"), ("zcd-ks-level", "0")]);
    let service = labels(&[
        ("zcd-ks-level", "50"),
        (LABEL_KS_DEGRADED, EPISODE),
        ("other", "x"),
    ]);
    assert_eq!(
        merge_mirrors(&own, Some(&service)),
        labels(&[("zcd-ks-level", "50"), (LABEL_KS_DEGRADED, EPISODE)])
    );
    assert_eq!(merge_mirrors(&own, None), labels(&[("zcd-ks-level", "0")]));
    assert_eq!(merge_mirrors(&Labels::new(), None), Labels::new());
    // The project's degraded mark wins over the service's.
    let own = labels(&[(LABEL_KS_DEGRADED, "20261201t000000z")]);
    assert_eq!(
        merge_mirrors(&own, Some(&service)),
        labels(&[
            ("zcd-ks-level", "50"),
            (LABEL_KS_DEGRADED, "20261201t000000z")
        ])
    );
}

/// A zero-cost project keeps its mirror on the kill-switch service; a paid project that cannot
/// be read fails closed.
#[test]
fn the_mirror_source_follows_the_project_label() {
    use zcd_testkit::{FakeProjects, ProjectsCall};

    let run = FakeRun::new().with_service(killswitch(&[("zcd-ks-level", "50")]));
    let projects = FakeProjects::new();
    let mirror = MirrorSource::of(&Labels::new(), &run, &projects);
    assert!(matches!(mirror, MirrorSource::Service(_)));
    assert_eq!(
        block_on(check_level_label(mirror, &project())),
        Verdict::Tripped(TripLevel::L50)
    );
    assert!(projects.calls().is_empty());

    let paid = paid_project(&[("zcd-ks-level", "0")]);
    let mirror = MirrorSource::of(&paid.labels, &run, &projects);
    let verdict = block_on(check_level_label(mirror, &project()));
    assert!(
        matches!(&verdict, Verdict::Invalid(InvalidReason::Unreadable(text)) if text.contains("does not exist")),
        "{verdict:?}"
    );
    assert_eq!(projects.calls(), [ProjectsCall::GetProject(project())]);

    let projects = FakeProjects::new().with_project(paid.clone());
    projects.fail_next(
        |_| true,
        PortError::PermissionDenied {
            message: "resourcemanager.projects.get".into(),
        },
    );
    let mirror = MirrorSource::of(&paid.labels, &run, &projects);
    assert!(matches!(
        block_on(check_level_label(mirror, &project())),
        Verdict::Invalid(InvalidReason::Unreadable(_))
    ));
}

/// A paid project whose guard runs in the old project marks a degraded episode on the project's
/// own labels: `zcd doctor --repair-state` records the trip from there.
#[test]
fn repair_from_labels_reads_a_paid_projects_own_mirror() {
    use zcd_testkit::FakeProjects;

    let run = FakeRun::new().with_service(closed(
        "new-app",
        &[("zcd-prev-ingress", "all"), (LABEL_KS_DEGRADED, EPISODE)],
    ));
    let projects = FakeProjects::new().with_project(paid_project(&[
        ("zcd-ks-level", "100"),
        (LABEL_KS_DEGRADED, EPISODE),
    ]));
    let hosting = FakeHosting::new();
    let store = store_with(&fresh());
    let ports = LabelRepairPorts {
        store: &store,
        projects: &projects,
        run: &run,
        hosting: &hosting,
        compute: &FakeCompute::new(),
    };
    let outcome = block_on(repair_from_labels(ports, &project(), NUMBER, UNIX_EPOCH)).expect("ok");
    assert!(
        matches!(outcome, RepairOutcome::FromLabels { merged: false, .. }),
        "{outcome:?}"
    );
    let state =
        KsState::parse(&store.object(&state_object(NUMBER)).expect("state").bytes).expect("valid");
    assert_eq!(state.trip_level, TripLevel::L100);
    let key = "projects/zcd-home-4f2a1c/locations/europe-west1/services/new-app";
    assert_eq!(
        state.intent.as_ref().expect("intent").services.get(key),
        Some(&PriorIngress::All)
    );

    // The same project without the mark: nothing to repair, even with a service tag.
    let projects = FakeProjects::new().with_project(paid_project(&[("zcd-ks-level", "0")]));
    let store = store_with(&fresh());
    let ports = LabelRepairPorts {
        store: &store,
        projects: &projects,
        run: &run,
        hosting: &hosting,
        compute: &FakeCompute::new(),
    };
    assert_eq!(
        block_on(repair_from_labels(ports, &project(), NUMBER, UNIX_EPOCH)).expect("nothing"),
        RepairOutcome::NothingToRepair
    );
}

/// A paid project's kill-switch service that cannot be read fails closed like the project.
#[test]
fn a_paid_projects_unreadable_service_fails_closed() {
    use zcd_testkit::FakeProjects;

    let run = FakeRun::new();
    run.fail_next(
        |_| true,
        PortError::PermissionDenied {
            message: "run.services.get".into(),
        },
    );
    let paid = paid_project(&[("zcd-ks-level", "0")]);
    let projects = FakeProjects::new().with_project(paid.clone());
    let mirror = MirrorSource::of(&paid.labels, &run, &projects);
    assert!(matches!(
        block_on(check_level_label(mirror, &project())),
        Verdict::Invalid(InvalidReason::Unreadable(_))
    ));
}
