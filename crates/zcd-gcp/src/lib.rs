//! REST adapters for the zcd-core ports (REST everywhere, google-cloud-auth only
//! for tokens).
//!
//! Layers:
//! * [`auth`]: token sources (ADC, `gcloud` fallback, chain) behind the `TokenSource` port, and
//!   the refusal policy for `GOOGLE_APPLICATION_CREDENTIALS` ([`CredentialsEnv`]);
//! * [`http`]: the one HTTP client: `ZCD_OFFLINE`, bearer token, `x-goog-user-project`
//!   replacement, retries with exponential backoff, typed errors;
//! * [`errors`]: Google error JSON → `PortError` (403 `SERVICE_DISABLED`, 404, ...);
//! * [`lro`]: long-running operations with a polling deadline;
//! * [`offline`]: the `ZCD_OFFLINE` policy;
//! * [`program`]: the file to start for a local program by name (`gcloud.cmd` on Windows);
//! * [`labels`]: label codec and read-modify-write merge;
//! * [`enablement`]: waiting out 403 `SERVICE_DISABLED` right after an API was enabled;
//! * `wire` (crate-private): shared codecs (IAM policy, protobuf durations/timestamps/int64,
//!   base64);
//! * [`run`]: `RunApi` over Cloud Run Admin v2;
//! * [`hosting`]: `HostingApi` over Firebase Hosting v1beta1;
//! * [`billing`]: `BillingApi` over Cloud Billing v1;
//! * [`budgets`]: `BudgetsApi` over Cloud Billing Budget v1;
//! * [`compute`]: `ComputeApi` over Compute Engine v1 (`zcd revive` starts VMs);
//! * [`service_usage`]: `ServiceUsageApi` over Service Usage v1;
//! * [`projects`]: `ProjectsApi` over Resource Manager v3;
//! * [`iam`]: `IamApi` over IAM v1;
//! * [`pubsub`]: `PubSubApi` over Pub/Sub v1;
//! * [`storage`]: `BucketsApi` and `StateStore` over the Cloud Storage JSON API v1;
//! * [`ar`]: `ArApi` over Artifact Registry v1;
//! * [`logging`]: `LoggingApi` over Cloud Logging v2;
//! * [`firebase`]: `FirebaseApi` over Firebase Management v1beta1;
//! * [`firestore`]: `FirestoreApi` over the Firestore Admin API v1 and Firebase Rules v1;
//! * [`monitoring`]: `MonitoringApi` over Cloud Monitoring v3 (kill-switch heartbeat, Hosting
//!   egress);
//! * [`secrets`]: `SecretsApi` over Secret Manager v1;
//! * [`asset`]: `AssetApi` over Cloud Asset Inventory v1 (`searchAllResources`);
//! * [`scheduler`]: `SchedulerApi` over Cloud Scheduler v1 (scheduled rebuilds);
//! * [`wif`]: `WorkloadIdentityApi` over IAM v1 Workload Identity pools and providers;
//! * [`cloudsql`]: `CloudSqlApi` over the Cloud SQL Admin API v1;
//! * [`run_jobs`]: `RunJobsApi` over Cloud Run Admin v2 jobs and executions (log over Logging);
//! * [`catalog`]: `CatalogApi` over the Cloud Billing Catalog API v1;
//! * [`oci`], [`firestore_data`]: the other adapters of a paid app's own project (not
//!   implemented yet).
//!
//! `ImageBuilder` gets its docker adapter in `zcd-cli`; `DnsApi` (Cloudflare) lives in
//! `zcd-ext`.

pub mod alerting;
pub mod ar;
pub mod asset;
pub mod auth;
pub mod billing;
pub mod budgets;
pub mod catalog;
pub mod cloudsql;
pub mod compute;
pub mod enablement;
pub mod errors;
pub mod firebase;
pub mod firestore;
pub mod firestore_data;
pub mod hosting;
pub mod http;
pub mod iam;
pub mod labels;
pub mod logging;
pub mod lro;
pub mod monitoring;
pub mod oci;
pub mod offline;
pub mod program;
pub mod projects;
pub mod pubsub;
pub mod run;
pub mod run_jobs;
pub mod scheduler;
pub mod secrets;
pub mod service_usage;
pub mod storage;
pub mod wif;
pub(crate) mod wire;

pub use alerting::AlertingRest;
pub use ar::ArRest;
pub use asset::AssetRest;
pub use auth::{AdcTokenSource, CredentialsEnv, GcloudTokenSource, TokenChain};
pub use billing::BillingRest;
pub use budgets::BudgetsRest;
pub use catalog::CatalogRest;
pub use cloudsql::CloudSqlRest;
pub use compute::ComputeRest;
pub use enablement::EnablementWait;
pub use firebase::FirebaseRest;
pub use firestore::FirestoreRest;
pub use hosting::HostingRest;
pub use http::{Endpoints, GcpClient, QuotaProject, RetryPolicy};
pub use iam::IamRest;
pub use logging::LoggingRest;
pub use lro::LroPolicy;
pub use monitoring::MonitoringRest;
pub use offline::NetworkPolicy;
pub use projects::ProjectsRest;
pub use pubsub::PubSubRest;
pub use run::RunRest;
pub use run_jobs::RunJobsRest;
pub use scheduler::SchedulerRest;
pub use secrets::SecretsRest;
pub use service_usage::ServiceUsageRest;
pub use storage::StorageRest;
pub use wif::WifRest;
