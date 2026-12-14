//! `zcd doctor --repair-state`: after the kill
//! switch rebuilt its state from mirror labels (`rebuilt=true`), deploys refuse with exit 21
//! until a human looks at what was rebuilt and confirms it. After a time when the kill switch
//! could not write its state at all (`zcd-ks-degraded` on its service, the state still at 0),
//! it records the trip the labels show instead. The PreToolUse hook asks before this runs; every
//! write is a CAS (`ifGenerationMatch`).

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::SystemTime;

use zcd_core::ks_guard::{
    LabelRepairPorts, RepairOutcome, is_paid_project, repair_from_labels, repair_state,
};
use zcd_core::ks_state::{KsState, state_object};
use zcd_core::ports::{
    ComputeApi, HostingApi, PortError, ProjectId, ProjectsApi, RunApi, StateStore,
};
use zcd_gcp::{
    ComputeRest, CredentialsEnv, GcpClient, HostingRest, NetworkPolicy, ProjectsRest, RunRest,
    StorageRest, TokenChain,
};

/// What `zcd doctor --repair-state` reads and writes through.
pub struct RepairApis {
    pub projects: ProjectsRest,
    pub storage: Arc<StorageRest>,
    pub run: RunRest,
    pub hosting: HostingRest,
    pub compute: ComputeRest,
}

/// Repairs the state of `project` with the given adapters.
pub async fn repair(
    projects: &dyn ProjectsApi,
    store: &dyn StateStore,
    run: &dyn RunApi,
    hosting: &dyn HostingApi,
    compute: &dyn ComputeApi,
    project: &ProjectId,
    now: SystemTime,
) -> Result<String, String> {
    let found = projects
        .get_project(project)
        .await
        .map_err(|err| format!("cannot read project {project}: {err}"))?
        .ok_or_else(|| format!("project {project} does not exist"))?;
    let mut outcome = repair_state(store, found.number)
        .await
        .map_err(|err| err.to_string())?;
    if outcome == RepairOutcome::NothingToRepair {
        outcome = repair_from_labels(
            LabelRepairPorts {
                store,
                projects,
                run,
                hosting,
                compute,
            },
            project,
            found.number,
            now,
        )
        .await
        .map_err(|err| err.to_string())?;
    }
    let mut out = String::new();
    match outcome {
        RepairOutcome::NothingToRepair => {
            let _ = writeln!(
                out,
                "zcd doctor --repair-state: the kill-switch state of {project} was not rebuilt \
                 and records every trip its labels show; nothing to repair."
            );
        }
        RepairOutcome::FromLabels {
            summary,
            unknown,
            merged,
        } => {
            let _ = writeln!(
                out,
                "zcd doctor --repair-state: the kill switch of {project} closed services or \
                 sites while its state object refused every write; {}:\n",
                if merged {
                    "they are added to the trip the state recorded"
                } else {
                    "the labels show this trip"
                }
            );
            out.push_str(&summary);
            let _ = writeln!(out, "\nleft as it is or recorded nowhere:\n{unknown}");
            let _ = writeln!(
                out,
                "the trip is written to the state (CAS). Run `zcd revive --project {project}`: \
                 it restores what is listed above and removes the zcd-ks-degraded label."
            );
        }
        RepairOutcome::Repaired { summary } => {
            let _ = writeln!(
                out,
                "zcd doctor --repair-state: the kill switch had rebuilt the state of {project} \
                 from mirror labels:\n"
            );
            out.push_str(&summary);
            let _ = writeln!(
                out,
                "\nrebuilt=false written (CAS). This state is now authoritative; if it is \
                 tripped, `zcd revive` restores from it."
            );
        }
    }
    // A paid project whose state has no ceiling settings: `zcd revive` refuses to reopen it.
    if is_paid_project(&found.labels)
        && let Ok(Some(stored)) = store.read(&state_object(found.number)).await
        && KsState::parse(&stored.bytes).is_ok_and(|state| state.graduate.is_none())
    {
        let _ = writeln!(
            out,
            "\nwarning: {project} is an app's paid project (label zcd-graduate), but its \
             kill-switch state has no ceiling settings: ceiling settings lost; run `zcd graduate \
             --stage create` first. Until then `zcd revive` refuses to reopen it."
        );
    }
    Ok(out)
}

/// Real adapters for [`repair`]; quota project = `project`.
pub fn google_apis(network: NetworkPolicy, project: &ProjectId) -> Result<RepairApis, PortError> {
    let tokens = Arc::new(TokenChain::default_chain(
        network,
        CredentialsEnv::from_env(),
    ));
    let client = Arc::new(
        GcpClient::builder(tokens, project.clone())
            .network(network)
            .build()?,
    );
    Ok(RepairApis {
        projects: ProjectsRest::new(client.clone()),
        storage: Arc::new(StorageRest::new(client.clone())),
        run: RunRest::new(client.clone()),
        compute: ComputeRest::new(client.clone())?,
        hosting: HostingRest::new(client, project.clone()),
    })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use zcd_core::ks_guard::killswitch_service;
    use zcd_core::ks_state::{
        HardStop, HardStopMode, KsState, LABEL_KS_DEGRADED, LABEL_KS_LEVEL, TripLevel, state_object,
    };
    use zcd_core::ports::{
        HostingConfig, Ingress, Labels, Project, ProjectNumber, ProjectState, Service, ServiceName,
        ServiceScaling, Site, SiteId,
    };
    use zcd_testkit::{FakeCompute, FakeHosting, FakeProjects, FakeRun, FakeStateStore, block_on};

    use super::*;

    /// 2026-11-14T16:30:00Z.
    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_794_673_800)
    }

    fn service(name: &str, ingress: Ingress, labels: &[(&str, &str)]) -> Service {
        Service {
            name: ServiceName {
                project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
                region: if name == "zcd-killswitch" {
                    "us-central1".into()
                } else {
                    "europe-west1".into()
                },
                service: name.into(),
            },
            ingress,
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<Labels>(),
            uri: None,
            latest_ready_revision: None,
            scaling: ServiceScaling::default(),
            traffic: Vec::new(),
            image: None,
            sidecars: Vec::new(),
            unexpected_containers: Vec::new(),
        }
    }

    fn projects(project: &ProjectId) -> FakeProjects {
        FakeProjects::new().with_project(Project {
            id: project.clone(),
            number: ProjectNumber(123_456_789_012),
            display_name: "zcd".into(),
            labels: Default::default(),
            state: ProjectState::Active,
            parent: None,
            etag: None,
        })
    }

    #[test]
    fn records_the_trip_the_labels_show_after_writes_were_refused() {
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        let state = KsState::fresh(HardStop {
            mode: HardStopMode::On,
            consented_by: Some("owner@example.com".into()),
            consented_at: None,
            project_id: project.to_string(),
        });
        let store = FakeStateStore::new();
        let object = state_object(ProjectNumber(123_456_789_012));
        store.put(&object, &state.to_canonical_bytes().expect("encode"));
        let run = FakeRun::new()
            .with_service(service(
                "zcd-killswitch",
                Ingress::Internal,
                &[
                    (LABEL_KS_LEVEL, "100"),
                    (LABEL_KS_DEGRADED, "20261114t161500z"),
                ],
            ))
            .with_service(service(
                "blog",
                Ingress::Internal,
                &[
                    ("zcd-prev-ingress", "all"),
                    (LABEL_KS_DEGRADED, "20261114t161500z"),
                ],
            ))
            .with_service(service(
                "api",
                Ingress::Internal,
                &[
                    ("zcd-prev-ingress", "internal-and-cloud-load-balancing"),
                    (LABEL_KS_DEGRADED, "20261114t161500z"),
                ],
            ))
            .with_service(service("worker", Ingress::Internal, &[]))
            .with_service(service("open", Ingress::All, &[]));
        let site = SiteId("zcd-home-4f2a1c".into());
        let hosting = FakeHosting::new()
            .with_site(Site {
                id: site.clone(),
                project: project.clone(),
                default_url: "https://zcd-home-4f2a1c.web.app".into(),
            })
            .with_live_config(&site, HostingConfig::default());
        hosting.simulate_site_disable_with(
            &site,
            &zcd_core::ks_state::degraded_release_message("20261114t161500z"),
        );
        let out = block_on(repair(
            &projects(&project),
            &store,
            &run,
            &hosting,
            &FakeCompute::new(),
            &project,
            now(),
        ))
        .expect("repaired");
        insta::assert_snapshot!("repair_state_from_labels", out);
        let written = KsState::parse(&store.object(&object).expect("state").bytes).expect("parse");
        assert_eq!(written.trip_level, TripLevel::L100);
        assert!(!written.rebuilt);
        let intent = written.intent.expect("intent");
        assert_eq!(intent.services.len(), 2);
        assert!(intent.billing_account.is_none());
        assert!(intent.sites[&site.0].prior_version.is_some());
        // The labels are left to `zcd revive`; a second run has nothing left to do.
        assert!(
            run.service(&killswitch_service(&project))
                .expect("ks")
                .labels
                .contains_key(LABEL_KS_DEGRADED)
        );
        let again = block_on(repair(
            &projects(&project),
            &store,
            &run,
            &hosting,
            &FakeCompute::new(),
            &project,
            now(),
        ))
        .expect("idempotent");
        assert!(again.contains("nothing to repair"), "{again}");
    }

    #[test]
    fn prints_what_was_rebuilt_and_clears_the_flag() {
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        let projects = FakeProjects::new().with_project(Project {
            id: project.clone(),
            number: ProjectNumber(123_456_789_012),
            display_name: "zcd".into(),
            labels: Default::default(),
            state: ProjectState::Active,
            parent: None,
            etag: None,
        });
        let mut state = KsState::fresh(HardStop {
            mode: HardStopMode::Off,
            consented_by: None,
            consented_at: None,
            project_id: project.to_string(),
        });
        state.rebuilt = true;
        let store = FakeStateStore::new();
        store.put(
            &state_object(ProjectNumber(123_456_789_012)),
            &state.to_canonical_bytes().expect("encode"),
        );
        let (run, hosting) = (FakeRun::new(), FakeHosting::new());
        let out = block_on(repair(
            &projects,
            &store,
            &run,
            &hosting,
            &FakeCompute::new(),
            &project,
            now(),
        ))
        .expect("repaired");
        insta::assert_snapshot!("repair_state_rebuilt", out);
        let again = block_on(repair(
            &projects,
            &store,
            &run,
            &hosting,
            &FakeCompute::new(),
            &project,
            now(),
        ))
        .expect("idempotent");
        assert!(again.contains("nothing to repair"), "{again}");
    }

    #[test]
    fn warns_when_a_paid_projects_state_lost_its_ceiling_settings() {
        let project = ProjectId::parse("zcd-home-4f2a1c").expect("project");
        let paid = |labels: &[(&str, &str)]| {
            FakeProjects::new().with_project(Project {
                id: project.clone(),
                number: ProjectNumber(123_456_789_012),
                display_name: "zcd".into(),
                labels: labels
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
                state: ProjectState::Active,
                parent: None,
                etag: None,
            })
        };
        let mut state = KsState::fresh(HardStop {
            mode: HardStopMode::Off,
            consented_by: None,
            consented_at: None,
            project_id: project.to_string(),
        });
        state.rebuilt = true;
        let store = FakeStateStore::new();
        store.put(
            &state_object(ProjectNumber(123_456_789_012)),
            &state.to_canonical_bytes().expect("encode"),
        );
        let (run, hosting) = (FakeRun::new(), FakeHosting::new());
        let out = block_on(repair(
            &paid(&[("zcd-graduate", "blog")]),
            &store,
            &run,
            &hosting,
            &FakeCompute::new(),
            &project,
            now(),
        ))
        .expect("repaired");
        assert!(out.contains("rebuilt=false written"), "{out}");
        assert!(
            out.contains("ceiling settings lost; run `zcd graduate --stage create` first"),
            "{out}"
        );
        // Again, nothing to repair: the warning stays while the settings are missing.
        let again = block_on(repair(
            &paid(&[("zcd-graduate", "blog")]),
            &store,
            &run,
            &hosting,
            &FakeCompute::new(),
            &project,
            now(),
        ))
        .expect("idempotent");
        assert!(again.contains("ceiling settings lost"), "{again}");
        // Not a paid project: no warning.
        let plain = block_on(repair(
            &paid(&[]),
            &store,
            &run,
            &hosting,
            &FakeCompute::new(),
            &project,
            now(),
        ))
        .expect("plain");
        assert!(!plain.contains("ceiling settings lost"), "{plain}");
    }
}
