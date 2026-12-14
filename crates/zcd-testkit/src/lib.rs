//! In-memory fakes of every zcd-core port plus fixture loading for tests.
//!
//! Every fake:
//! * keeps its state in memory and mirrors the real API's observable rules that zcd depends on
//!   (whole-map label replacement on Cloud Run, rejected re-release of the live Hosting version,
//!   `ifGenerationMatch` on GCS, etags on IAM policies, project labels and custom roles, ...);
//! * records each call as a typed enum (`calls()`), oldest first;
//! * can be told to fail the next matching call (`fail_next(|call| ..., error)`), leaving its
//!   state untouched;
//! * needs no async runtime and no network: futures complete on their first poll, so zcd-core
//!   tests drive them with [`block_on`].
//!
//! | Port (zcd-core) | Fake |
//! |---|---|
//! | `TokenSource` | [`StaticTokenSource`] |
//! | `RunApi` | [`FakeRun`] |
//! | `HostingApi` | [`FakeHosting`] |
//! | `BillingApi` | [`FakeBilling`] (account permissions, link quota) |
//! | `BudgetsApi` | [`FakeBudgets`] (spend caps) |
//! | `CloudSqlApi` | [`FakeCloudSql`] |
//! | `RunJobsApi` | [`FakeRunJobs`] (scripted executions) |
//! | `OciRegistryApi`, `ImageCopyFallback` | [`FakeOci`] |
//! | `FirestoreDataApi` | [`FakeFirestoreData`] (collection groups, orphans) |
//! | `CatalogApi` | [`FakeCatalog`] (synthetic prices) |
//! | `RemoteBranchFile` | [`FakeRemoteBranch`] |
//! | `ArApi` | [`FakeAr`] |
//! | `ComputeApi` | [`FakeCompute`] (shares [`SubnetHolds`] with [`FakeRun`]) |
//! | `FirestoreApi` | [`FakeFirestore`] |
//! | `ImageBuilder`, `AppImageBuilder` | [`FakeImageBuilder`] (optionally pushes into a [`FakeAr`]) |
//! | `LocalSmoke` | [`FakeLocalSmoke`] |
//! | `HttpProbe` | [`FakeHttpProbe`] |
//! | `StateStore` | [`FakeStateStore`] |
//! | `BucketsApi` | [`FakeBuckets`] |
//! | `ServiceUsageApi` | [`FakeServiceUsage`] (refuses `NEVER_ENABLE` like the adapter) |
//! | `ProjectsApi` | [`FakeProjects`] |
//! | `IamApi` | [`FakeIam`] |
//! | `PubSubApi` | [`FakePubSub`] |
//! | `LoggingApi` | [`FakeLogging`] |
//! | `FirebaseApi` | [`FakeFirebase`] |
//! | `MonitoringApi` | [`FakeMonitoring`] |
//! | `AssetApi` | [`FakeAsset`] |
//! | `SecretsApi` | [`FakeSecrets`] |
//! | `SchedulerApi` | [`FakeScheduler`] |
//! | `GitHubApi` | [`FakeGitHub`] (one scripted answer) |
//! | `DnsApi` | [`FakeDns`] |
//! | `NeonApi` | [`FakeNeon`] |
//! | `WorkloadIdentityApi` | [`FakeWorkloadIdentity`] |
//! | `plan::PlanStore` | [`MemoryPlanStore`] |
//! | `changes::RepoFiles` | [`MemoryRepo`] |
//! | `plan::CurrentState` | [`FakeCurrentState`] |
//! | `reconcile::Pause` | [`RecordingPause`] (never waits, records the durations) |
//! | `reconcile::Clock`, `reconcile::Pause` | [`SteppingClock`], [`ClockPause`] (a pause moves the clock) |
//!
//! Fixtures: [`fixture!`] and [`recorded!`] load JSON relative to the calling crate's root.
//! [`InventoryFakes::two_projects`] is the sample world of the inventory (`zcd ls`, dashboard).

pub mod alerting;
pub mod ar;
pub mod billing;
pub mod buckets;
pub mod build;
pub mod catalog;
pub mod clock;
pub mod cloudsql;
pub mod compute;
pub mod dns;
pub mod firestore;
pub mod firestore_data;
pub mod fixtures;
pub mod git_remote;
pub mod hosting;
pub mod iam;
pub mod inventory;
pub mod local;
pub mod neon;
pub mod observe;
pub mod oci;
pub mod pause;
pub mod platform;
pub mod probe;
pub mod pubsub;
pub mod record;
pub mod registry;
pub mod run;
pub mod run_jobs;
pub mod scheduler;
pub mod secrets;
pub mod state;
pub mod token;
pub mod vpc;
pub mod wif;

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

pub use alerting::{AlertingCall, FakeAlerting};
pub use ar::{ArCall, FakeAr};
pub use billing::{BillingCall, BudgetsCall, FakeBilling, FakeBudgets};
pub use buckets::{BucketsCall, FakeBuckets};
pub use build::{FakeImageBuilder, FakeLocalSmoke, ImageBuilderCall, LocalSmokeCall};
pub use catalog::{CatalogCall, FakeCatalog};
pub use clock::{ClockPause, SteppingClock};
pub use cloudsql::{CloudSqlCall, FakeCloudSql};
pub use compute::{ComputeCall, FakeCompute, metadata_fingerprint};
pub use dns::{DnsCall, FakeDns};
pub use firestore::{FakeFirestore, FirestoreCall};
pub use firestore_data::{FakeFirestoreData, FirestoreDataCall};
pub use fixtures::{FixtureError, RecordedResponse};
pub use git_remote::{FakeRemoteBranch, RemoteBranchCall};
pub use hosting::{FakeHosting, HostingCall};
pub use iam::{FakeIam, IamCall};
pub use inventory::InventoryFakes;
pub use local::{
    CurrentStateCall, FakeCurrentState, MemoryPlanStore, MemoryRepo, PlanStoreCall, RepoCall,
};
pub use neon::{FakeNeon, NeonCall};
pub use observe::{AssetCall, FakeAsset, FakeMonitoring, MonitoringCall};
pub use oci::{FakeOci, OciCall, oci_digest};
pub use pause::RecordingPause;
pub use platform::{
    FakeFirebase, FakeLogging, FakeProjects, FakeServiceUsage, FirebaseCall, LoggingCall,
    ProjectsCall, ServiceUsageCall,
};
pub use probe::{FakeHttpProbe, HttpProbeCall, http_response};
pub use pubsub::{FakePubSub, PubSubCall};
pub use record::Recorder;
pub use registry::{FakeRegistry, RegistryCall};
pub use run::{FakeRun, RunCall};
pub use run_jobs::{FakeRunJobs, RunJobsCall, ScriptedExecution, StartedExecution};
pub use scheduler::{FakeGitHub, FakeScheduler, GitHubCall, SchedulerCall};
pub use secrets::{FakePasswords, FakeSecrets, SecretsCall};
pub use state::{FakeStateStore, StateCall};
pub use token::{FAKE_TOKEN, StaticTokenSource, TokenCall};
pub use vpc::SubnetHolds;
pub use wif::{FakeWorkloadIdentity, WifCall};

/// Runs a future that must complete on its first poll: everything built only from these fakes
/// does, because no fake ever waits. A pending future means real I/O sneaked into the test.
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => {
            panic!("future is pending: zcd-testkit fakes never wait, so something did real I/O")
        }
    }
}
