//! Where the dashboard reads from: Google Cloud with the user's credentials in `zcd dashboard`
//! (the CLI builds the adapters), in-memory fakes in tests.

use std::time::{Duration, SystemTime};

use jiff::tz::TimeZone;
use zcd_core::audit::{AuditPorts, LocalFacts};
use zcd_core::ports::{FirestoreApi, NeonApi, ProjectId};

/// The source of every page. Each read of the dashboard asks for the [`Reads`] it needs (the
/// project search, or one zcd project) and drops them when it ends.
pub trait Backend: Send + Sync + 'static {
    /// Reads sent without a quota project: the search for zcd projects, and Neon.
    fn search(&self) -> Result<Box<dyn Reads>, String>;
    /// Reads of one project, sent with that project as the quota project.
    fn project(&self, project: &ProjectId) -> Result<Box<dyn Reads>, String>;
    /// What the audit knows of this machine: the zcd version and binary, the credentials
    /// variable. The dashboard audits every project without a repository, so it has no
    /// `zcd.toml`, nginx configs or workflows.
    fn local_facts(&self) -> LocalFacts;
    /// The time pages are rendered at (the billing month, "data as of").
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
    /// The time zone of the times a page shows ("as of 14:02:31"): the machine's.
    fn time_zone(&self) -> TimeZone {
        TimeZone::system()
    }
    /// Time every call waits before it is sent: zero for Google; tests of the page budget
    /// simulate API latency with it.
    fn latency(&self) -> Duration {
        Duration::ZERO
    }
}

/// The read ports of one scope (the project search, or one project). The dashboard puts every
/// port behind a guard that ends the call at the page deadline and refuses mutating methods.
pub trait Reads: Send + Sync {
    /// Every port the audit reads; the inventory and the panels use a subset.
    fn ports(&self) -> AuditPorts<'_>;
    /// Firestore, when this version of zcd can list it (`None`: the Data screen says so).
    fn firestore(&self) -> Option<&dyn FirestoreApi>;
    /// Neon, when a Neon API key is set.
    fn neon(&self) -> Option<&dyn NeonApi>;
}
