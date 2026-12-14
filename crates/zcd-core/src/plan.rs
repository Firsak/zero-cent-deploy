//! Plan/apply consent mechanism.
//!
//! * A mutating command with irreversible effects first builds a [`Plan`]: canonical JSON,
//!   `plan-id = sha256(canonical JSON)`, the target project, a 15-minute TTL and the digest of
//!   the state the plan was computed against. The plan is stored through a [`PlanStore`]
//!   (default directory: `$XDG_STATE_HOME/zcd/plans/`, see [`default_plan_dir`]).
//! * `zcd apply <plan-id>` loads the plan ([`load_plan`]) and re-checks it ([`verify_for_apply`]):
//!   a different target project, an expired TTL and drift of the live state are refused with
//!   distinct errors. The live state comes from a [`CurrentState`] implementation, so tests can
//!   simulate drift.
//!
//! Plan bodies: a change plan for a user repository ([`crate::changes`]) and the `zcd init`
//! plan ([`crate::reconcile::init`]); the other reconcilers (`down`, `revive`, ...) add their
//! own [`PlanBody`] variants. `zcd apply` dispatches on [`PlanBody::kind`].

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::changes::{ChangeError, ChangeSet, RepoError};
use crate::ports::{PortError, ProjectId};
use crate::reconcile::app_secrets::SecretRmSpec;
use crate::reconcile::ci::CiSpec;
use crate::reconcile::deploy::DeploySpec;
use crate::reconcile::domain::DomainSpec;
use crate::reconcile::down::DownSpec;
use crate::reconcile::firestore::FirestoreSpec;
use crate::reconcile::graduate::GraduateSpec;
use crate::reconcile::init::InitSpec;
use crate::reconcile::neon::NeonLinkSpec;
use crate::reconcile::postgres::PostgresSpec;
use crate::reconcile::revive::ReviveSpec;
use crate::reconcile::route::RouteSpec;

/// Version of the plan file format.
pub const PLAN_SCHEMA: u32 = 1;
/// Plan lifetime (TTL 15 min).
pub const PLAN_TTL_SECS: u64 = 15 * 60;
/// How far a plan's `created_at` may lie in the future of the applying clock (small clock steps,
/// e.g. an NTP correction between plan and apply). Anything later is a forged or corrupt plan.
pub const MAX_CLOCK_SKEW_SECS: u64 = 60;

/// `sha256` of a plan's canonical JSON: 64 lowercase hex characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlanId(String);

impl PlanId {
    /// Parses a plan id typed by a user. Strict on purpose: the id becomes a file name.
    pub fn parse(input: &str) -> Result<Self, PlanError> {
        let valid = input.len() == 64
            && input
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if valid {
            Ok(Self(input.to_owned()))
        } else {
            Err(PlanError::InvalidId {
                input: input.to_owned(),
            })
        }
    }

    /// The id of a canonical plan document.
    pub fn of_canonical(canonical_json: &[u8]) -> Self {
        Self(sha256_hex(canonical_json))
    }

    /// The hex string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PlanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A stored plan. Every field is covered by the plan id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// [`PLAN_SCHEMA`].
    pub schema: u32,
    /// Project the plan was made for; `apply` refuses any other target.
    pub project: ProjectId,
    /// Unix seconds.
    pub created_at: u64,
    /// Unix seconds; `apply` at or after this instant is refused.
    pub expires_at: u64,
    /// Digest of the [`CurrentState`] snapshot the plan was computed against.
    pub state_sha256: String,
    /// What applying the plan does.
    pub body: PlanBody,
}

/// Operation-specific part of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "spec", rename_all = "kebab-case")]
pub enum PlanBody {
    /// File changes in a user repository as unified diffs.
    RepoChanges(ChangeSet),
    /// `zcd init` of the shared host project.
    Init(Box<InitSpec>),
    /// `zcd revive` after the kill switch tripped.
    Revive(Box<ReviveSpec>),
    /// `zcd down <name>`.
    Down(Box<DownSpec>),
    /// First `zcd deploy` of an app: creates its service and makes it public.
    Deploy(Box<DeploySpec>),
    /// `zcd route` on a shared Hosting site.
    Route(Box<RouteSpec>),
    /// `zcd domain --apply-dns|--cutover|--rollback`.
    Domain(Box<DomainSpec>),
    /// `zcd ci`: WIF, CI roles and the workflow file of one app.
    Ci(Box<CiSpec>),
    /// `zcd neon link`: the database secret of an `api-neon` app.
    NeonLink(Box<NeonLinkSpec>),
    /// `zcd firestore init`: the Firestore database of an `api-firestore` app.
    FirestoreInit(Box<FirestoreSpec>),
    /// `zcd postgres init`: the database VM of an `api-postgres-micro` app.
    PostgresInit(Box<PostgresSpec>),
    /// `zcd secret rm`: deletes one app secret.
    SecretRm(Box<SecretRmSpec>),
    /// One stage of `zcd graduate`: moving an app to a paid project of its own.
    Graduate(Box<GraduateSpec>),
    /// One stage of `zcd downgrade`: moving it back.
    Downgrade(Box<GraduateSpec>),
}

impl PlanBody {
    /// The serialised `kind` tag (`repo-changes`, `init`, `revive`, `down`, `deploy`, `route`,
    /// `domain`, `ci`, `neon-link`, `firestore-init`, `postgres-init`, `secret-rm`, `graduate`,
    /// `downgrade`), used to dispatch `zcd apply`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::RepoChanges(_) => "repo-changes",
            Self::Init(_) => "init",
            Self::Revive(_) => "revive",
            Self::Down(_) => "down",
            Self::Deploy(_) => "deploy",
            Self::Route(_) => "route",
            Self::Domain(_) => "domain",
            Self::Ci(_) => "ci",
            Self::NeonLink(_) => "neon-link",
            Self::FirestoreInit(_) => "firestore-init",
            Self::PostgresInit(_) => "postgres-init",
            Self::SecretRm(_) => "secret-rm",
            Self::Graduate(_) => "graduate",
            Self::Downgrade(_) => "downgrade",
        }
    }
}

/// A plan together with its id, as written to the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPlan {
    pub id: PlanId,
    pub plan: Plan,
}

/// Digest of the live state a plan depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSnapshot {
    sha256: String,
}

impl StateSnapshot {
    /// Digest of the canonical JSON of `observed`.
    pub fn of<T: Serialize>(observed: &T) -> Result<Self, StateError> {
        let canonical =
            canonical_json(observed).map_err(|err| StateError::Encode(err.to_string()))?;
        Ok(Self {
            sha256: sha256_hex(canonical.as_bytes()),
        })
    }

    /// Hex sha256 of the snapshot.
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

/// Failure to observe the live state.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error(transparent)]
    Port(#[from] PortError),
    #[error(transparent)]
    Repo(#[from] RepoError),
    #[error("cannot encode the observed state: {0}")]
    Encode(String),
    /// The observer was given a plan of another kind.
    #[error("a {expected} observer cannot snapshot a `{found}` plan")]
    WrongKind {
        expected: &'static str,
        found: &'static str,
    },
}

/// Observes the live state relevant to a plan. Called once when the plan is built and again on
/// apply; any difference is drift.
#[async_trait]
pub trait CurrentState: Send + Sync {
    /// Snapshot of everything `body` would touch in `project`.
    async fn snapshot(
        &self,
        project: &ProjectId,
        body: &PlanBody,
    ) -> Result<StateSnapshot, StateError>;
}

/// Storage of plan documents keyed by id. The file-system implementation is
/// [`crate::store::DirPlanStore`]; tests may use an in-memory map.
pub trait PlanStore: Send + Sync {
    /// Stores the canonical JSON of a plan.
    fn save(&self, id: &PlanId, canonical_json: &[u8]) -> io::Result<()>;
    /// Loads a plan document, `None` if there is none.
    fn load(&self, id: &PlanId) -> io::Result<Option<Vec<u8>>>;
    /// Deletes a plan (after a successful apply). Missing plans are not an error.
    fn remove(&self, id: &PlanId) -> io::Result<()>;
}

/// Errors while building or storing a plan.
#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    #[error("`{input}` is not a plan id (expected 64 lowercase hex characters)")]
    InvalidId { input: String },
    #[error("cannot observe the current state: {0}")]
    State(#[from] StateError),
    #[error(transparent)]
    Changes(#[from] ChangeError),
    #[error("cannot encode the plan: {0}")]
    Encode(String),
    #[error("cannot store the plan: {0}")]
    Store(#[source] io::Error),
}

/// Why `zcd apply` refused or failed. Drift, wrong project and expiry are distinct variants.
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("plan {id} not found (already applied, or never created on this machine)")]
    NotFound { id: PlanId },
    #[error("plan {id} is unreadable or was modified: {reason}")]
    Corrupt { id: PlanId, reason: String },
    #[error("plan {id} was made for project `{planned}`, refusing to apply it to `{target}`")]
    WrongProject {
        id: PlanId,
        planned: ProjectId,
        target: ProjectId,
    },
    #[error(
        "plan {id} expired at {expired_at} (unix seconds, now {now}); plans live 15 minutes, run the command again"
    )]
    Expired {
        id: PlanId,
        expired_at: u64,
        now: u64,
    },
    #[error(
        "plan {id} is stale: the current state changed since it was made (planned {planned}, now {current}); run the command again"
    )]
    Drift {
        id: PlanId,
        planned: String,
        current: String,
    },
    #[error("cannot observe the current state: {0}")]
    State(#[from] StateError),
    #[error(transparent)]
    Changes(#[from] ChangeError),
    #[error("plan store failure: {0}")]
    Store(#[source] io::Error),
    /// The plan is of another kind than the command applying it handles.
    #[error("plan {id} is a `{found}` plan, not a `{expected}` plan")]
    WrongKind {
        id: PlanId,
        expected: &'static str,
        found: &'static str,
    },
}

/// Builds a plan for `body` against the current state and stores it.
pub async fn create_plan(
    project: &ProjectId,
    body: PlanBody,
    state: &dyn CurrentState,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<StoredPlan, PlanError> {
    let snapshot = state.snapshot(project, &body).await?;
    store_plan(project, body, snapshot, store, now)
}

/// Stores a plan for `body` whose state digest the caller already computed (a reconciler that
/// observed the live state to decide on `body` passes that same observation, instead of having
/// [`create_plan`] read everything a second time). `snapshot` must come from the same
/// [`CurrentState`] that `zcd apply` uses, or every apply reports drift.
pub fn store_plan(
    project: &ProjectId,
    body: PlanBody,
    snapshot: StateSnapshot,
    store: &dyn PlanStore,
    now: SystemTime,
) -> Result<StoredPlan, PlanError> {
    let created_at = unix_seconds(now);
    let plan = Plan {
        schema: PLAN_SCHEMA,
        project: project.clone(),
        created_at,
        expires_at: created_at.saturating_add(PLAN_TTL_SECS),
        state_sha256: snapshot.sha256,
        body,
    };
    let canonical = canonical_json(&plan).map_err(|err| PlanError::Encode(err.to_string()))?;
    let id = PlanId::of_canonical(canonical.as_bytes());
    store
        .save(&id, canonical.as_bytes())
        .map_err(PlanError::Store)?;
    Ok(StoredPlan { id, plan })
}

/// Loads a plan and checks that the stored bytes still hash to its id.
pub fn load_plan(store: &dyn PlanStore, id: &PlanId) -> Result<Plan, ApplyError> {
    let bytes = store
        .load(id)
        .map_err(ApplyError::Store)?
        .ok_or_else(|| ApplyError::NotFound { id: id.clone() })?;
    let corrupt = |reason: String| ApplyError::Corrupt {
        id: id.clone(),
        reason,
    };
    let actual = sha256_hex(&bytes);
    if actual != id.as_str() {
        return Err(corrupt(format!("content hashes to {actual}")));
    }
    let plan: Plan = serde_json::from_slice(&bytes).map_err(|err| corrupt(err.to_string()))?;
    if plan.schema != PLAN_SCHEMA {
        return Err(corrupt(format!("unsupported plan schema {}", plan.schema)));
    }
    // The TTL is fixed: a plan file edited to live longer (or forever) is not a zcd plan.
    if plan.created_at.checked_add(PLAN_TTL_SECS) != Some(plan.expires_at) {
        return Err(corrupt(format!(
            "expires_at {} is not created_at {} + {PLAN_TTL_SECS} s",
            plan.expires_at, plan.created_at
        )));
    }
    Ok(plan)
}

/// Re-checks a loaded plan right before it is applied: target project, creation time, TTL, then
/// drift. A plan created more than [`MAX_CLOCK_SKEW_SECS`] in the future is refused as corrupt:
/// it would otherwise stay valid for longer than the TTL.
pub async fn verify_for_apply(
    id: &PlanId,
    plan: &Plan,
    target: &ProjectId,
    state: &dyn CurrentState,
    now: SystemTime,
) -> Result<(), ApplyError> {
    if &plan.project != target {
        return Err(ApplyError::WrongProject {
            id: id.clone(),
            planned: plan.project.clone(),
            target: target.clone(),
        });
    }
    check_lifetime(id, plan, now)?;
    let current = state.snapshot(&plan.project, &plan.body).await?;
    if current.sha256 != plan.state_sha256 {
        return Err(ApplyError::Drift {
            id: id.clone(),
            planned: plan.state_sha256.clone(),
            current: current.sha256,
        });
    }
    Ok(())
}

/// The time checks of [`verify_for_apply`], without the live state: a plan created more than
/// [`MAX_CLOCK_SKEW_SECS`] after `now` is corrupt, one at or after its `expires_at` is expired.
/// `zcd plan show` uses it to refuse what `zcd apply` would refuse.
pub fn check_lifetime(id: &PlanId, plan: &Plan, now: SystemTime) -> Result<(), ApplyError> {
    let now = unix_seconds(now);
    if plan.created_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(ApplyError::Corrupt {
            id: id.clone(),
            reason: format!(
                "created_at {} is more than {MAX_CLOCK_SKEW_SECS} s after now ({now})",
                plan.created_at
            ),
        });
    }
    if now >= plan.expires_at {
        return Err(ApplyError::Expired {
            id: id.clone(),
            expired_at: plan.expires_at,
            now,
        });
    }
    Ok(())
}

/// Canonical JSON: object keys sorted by byte order at every level, no insignificant
/// whitespace. Sorting is done here explicitly, so it holds even if a dependency enables
/// serde_json's `preserve_order` feature. Plans contain no floating-point numbers.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let value = serde_json::to_value(value)?;
    let mut out = String::new();
    write_canonical(&value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), serde_json::Error> {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key)?);
                out.push(':');
                write_canonical(item, out)?;
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        scalar => out.push_str(&serde_json::to_string(scalar)?),
    }
    Ok(())
}

/// Lowercase hex sha256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest.iter() {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Default plan directory `$XDG_STATE_HOME/zcd/plans`, falling back to
/// `$HOME/.local/state/zcd/plans` when `XDG_STATE_HOME` is unset, empty or relative (XDG Base
/// Directory spec). `None` when neither gives an absolute path. Pure: callers pass the
/// environment values in.
pub fn default_plan_dir(xdg_state_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    let base = match xdg_state_home.map(Path::new) {
        Some(dir) if dir.is_absolute() => dir.to_path_buf(),
        _ => {
            let home = Path::new(home?);
            if !home.is_absolute() {
                return None;
            }
            home.join(".local").join("state")
        }
    };
    Some(base.join("zcd").join("plans"))
}

/// Seconds since the Unix epoch; a clock before 1970 counts as 0 (such a clock makes every
/// plan look fresh only until it is corrected, and never makes an expired plan valid again).
fn unix_seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::time::Duration;

    use super::*;
    use crate::test_support::block_on;

    /// In-memory plan store.
    #[derive(Default)]
    struct MemoryStore(Mutex<BTreeMap<String, Vec<u8>>>);

    impl MemoryStore {
        fn put_raw(&self, id: &PlanId, bytes: Vec<u8>) {
            self.0
                .lock()
                .expect("store lock")
                .insert(id.as_str().to_owned(), bytes);
        }
    }

    impl PlanStore for MemoryStore {
        fn save(&self, id: &PlanId, canonical_json: &[u8]) -> io::Result<()> {
            self.put_raw(id, canonical_json.to_vec());
            Ok(())
        }
        fn load(&self, id: &PlanId) -> io::Result<Option<Vec<u8>>> {
            Ok(self.0.lock().expect("store lock").get(id.as_str()).cloned())
        }
        fn remove(&self, id: &PlanId) -> io::Result<()> {
            self.0.lock().expect("store lock").remove(id.as_str());
            Ok(())
        }
    }

    /// Fake live state whose value a test can change to simulate drift.
    struct FakeState(Mutex<String>);

    #[async_trait]
    impl CurrentState for FakeState {
        async fn snapshot(
            &self,
            _project: &ProjectId,
            _body: &PlanBody,
        ) -> Result<StateSnapshot, StateError> {
            StateSnapshot::of(&*self.0.lock().expect("state lock"))
        }
    }

    fn project(id: &str) -> ProjectId {
        ProjectId::parse(id).expect("valid project id")
    }

    fn body() -> PlanBody {
        PlanBody::RepoChanges(ChangeSet {
            repository: "/repo".into(),
            changes: Vec::new(),
        })
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    const T0: u64 = 1_800_000_000;

    fn make_plan(store: &MemoryStore, state: &FakeState) -> StoredPlan {
        block_on(create_plan(
            &project("zcd-home-4f2a1c"),
            body(),
            state,
            store,
            at(T0),
        ))
        .expect("plan created")
    }

    #[test]
    fn canonical_json_sorts_keys_at_every_level() {
        let value = serde_json::json!({"b": 1, "a": {"y": [true, null], "x": "é\n"}});
        assert_eq!(
            canonical_json(&value).expect("encodes"),
            r#"{"a":{"x":"é\n","y":[true,null]},"b":1}"#
        );
    }

    #[test]
    fn plan_id_is_sha256_of_the_stored_canonical_json() {
        let store = MemoryStore::default();
        let state = FakeState(Mutex::new("v1".into()));
        let stored = make_plan(&store, &state);
        let bytes = store.load(&stored.id).expect("load").expect("present");
        assert_eq!(sha256_hex(&bytes), stored.id.as_str());
        assert_eq!(
            String::from_utf8(bytes).expect("utf-8"),
            canonical_json(&stored.plan).expect("encodes")
        );
        assert_eq!(stored.plan.expires_at - stored.plan.created_at, 15 * 60);
        assert_eq!(load_plan(&store, &stored.id).expect("loads"), stored.plan);
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn apply_accepts_a_fresh_unchanged_plan() {
        let store = MemoryStore::default();
        let state = FakeState(Mutex::new("v1".into()));
        let stored = make_plan(&store, &state);
        let plan = load_plan(&store, &stored.id).expect("loads");
        block_on(verify_for_apply(
            &stored.id,
            &plan,
            &project("zcd-home-4f2a1c"),
            &state,
            at(T0 + PLAN_TTL_SECS - 1),
        ))
        .expect("valid plan");
    }

    #[test]
    fn apply_rejects_drift() {
        let store = MemoryStore::default();
        let state = FakeState(Mutex::new("v1".into()));
        let stored = make_plan(&store, &state);
        *state.0.lock().expect("state lock") = "v2".into();
        let err = block_on(verify_for_apply(
            &stored.id,
            &stored.plan,
            &project("zcd-home-4f2a1c"),
            &state,
            at(T0 + 1),
        ))
        .expect_err("drift");
        assert!(matches!(err, ApplyError::Drift { .. }), "{err:?}");
        assert!(err.to_string().contains("is stale"), "{err}");
    }

    #[test]
    fn apply_rejects_another_project() {
        let store = MemoryStore::default();
        let state = FakeState(Mutex::new("v1".into()));
        let stored = make_plan(&store, &state);
        let err = block_on(verify_for_apply(
            &stored.id,
            &stored.plan,
            &project("zcd-other-123456"),
            &state,
            at(T0 + 1),
        ))
        .expect_err("wrong project");
        assert!(matches!(err, ApplyError::WrongProject { .. }), "{err:?}");
        assert_eq!(
            err.to_string(),
            format!(
                "plan {} was made for project `zcd-home-4f2a1c`, refusing to apply it to `zcd-other-123456`",
                stored.id
            )
        );
    }

    #[test]
    fn apply_rejects_an_expired_plan() {
        let store = MemoryStore::default();
        let state = FakeState(Mutex::new("v1".into()));
        let stored = make_plan(&store, &state);
        let err = block_on(verify_for_apply(
            &stored.id,
            &stored.plan,
            &project("zcd-home-4f2a1c"),
            &state,
            at(T0 + PLAN_TTL_SECS),
        ))
        .expect_err("expired");
        assert!(
            matches!(err, ApplyError::Expired { expired_at, now, .. } if expired_at == T0 + 900 && now == T0 + 900),
            "{err:?}"
        );
    }

    #[test]
    fn load_rejects_tampered_and_missing_plans() {
        let store = MemoryStore::default();
        let state = FakeState(Mutex::new("v1".into()));
        let stored = make_plan(&store, &state);

        let mut tampered = canonical_json(&stored.plan).expect("encodes");
        tampered = tampered.replace("zcd-home-4f2a1c", "zcd-evil-4f2a1c");
        store.put_raw(&stored.id, tampered.into_bytes());
        assert!(matches!(
            load_plan(&store, &stored.id),
            Err(ApplyError::Corrupt { .. })
        ));

        store.remove(&stored.id).expect("remove");
        assert!(matches!(
            load_plan(&store, &stored.id),
            Err(ApplyError::NotFound { .. })
        ));
    }

    /// Stores `plan` as a well-formed document whose id matches its bytes (a hand edit of the
    /// plan directory that also recomputed the id).
    fn store_forged(store: &MemoryStore, plan: &Plan) -> PlanId {
        let canonical = canonical_json(plan).expect("encodes");
        let id = PlanId::of_canonical(canonical.as_bytes());
        store.put_raw(&id, canonical.into_bytes());
        id
    }

    #[test]
    fn load_rejects_a_ttl_other_than_fifteen_minutes() {
        let store = MemoryStore::default();
        let state = FakeState(Mutex::new("v1".into()));
        let stored = make_plan(&store, &state);
        for expires_at in [T0 + PLAN_TTL_SECS + 1, T0 + PLAN_TTL_SECS - 1, u64::MAX, T0] {
            let forged = Plan {
                expires_at,
                ..stored.plan.clone()
            };
            let id = store_forged(&store, &forged);
            let err = load_plan(&store, &id).expect_err("forged TTL");
            assert!(
                matches!(&err, ApplyError::Corrupt { reason, .. } if reason.contains("is not created_at")),
                "{expires_at}: {err:?}"
            );
        }
        // created_at so large that created_at + TTL overflows.
        let overflow = Plan {
            created_at: u64::MAX - 10,
            expires_at: u64::MAX,
            ..stored.plan.clone()
        };
        let id = store_forged(&store, &overflow);
        assert!(matches!(
            load_plan(&store, &id),
            Err(ApplyError::Corrupt { .. })
        ));
    }

    #[test]
    fn apply_rejects_a_plan_created_in_the_future() {
        let store = MemoryStore::default();
        let state = FakeState(Mutex::new("v1".into()));
        let target = project("zcd-home-4f2a1c");
        let stored = make_plan(&store, &state);

        // Up to MAX_CLOCK_SKEW_SECS ahead is tolerated (the applying clock stepped back).
        block_on(verify_for_apply(
            &stored.id,
            &stored.plan,
            &target,
            &state,
            at(T0 - MAX_CLOCK_SKEW_SECS),
        ))
        .expect("small skew is fine");

        // A far-future plan passes the TTL-shape check but would live far longer than 15 min.
        let future = Plan {
            created_at: T0 + 86_400,
            expires_at: T0 + 86_400 + PLAN_TTL_SECS,
            ..stored.plan.clone()
        };
        let id = store_forged(&store, &future);
        let loaded = load_plan(&store, &id).expect("well-formed");
        let err = block_on(verify_for_apply(&id, &loaded, &target, &state, at(T0)))
            .expect_err("created in the future");
        assert!(
            matches!(&err, ApplyError::Corrupt { reason, .. } if reason.contains("more than 60 s after now")),
            "{err:?}"
        );
        let err = block_on(verify_for_apply(
            &stored.id,
            &stored.plan,
            &target,
            &state,
            at(T0 - MAX_CLOCK_SKEW_SECS - 1),
        ))
        .expect_err("61 s ahead");
        assert!(matches!(err, ApplyError::Corrupt { .. }), "{err:?}");
    }

    #[test]
    fn plan_ids_are_strict() {
        let valid = "a".repeat(64);
        assert!(PlanId::parse(&valid).is_ok());
        for bad in [
            "../../etc/passwd".to_owned(),
            "A".repeat(64),
            "a".repeat(63),
            format!("{}/", "a".repeat(63)),
        ] {
            assert!(matches!(
                PlanId::parse(&bad),
                Err(PlanError::InvalidId { .. })
            ));
        }
    }

    #[test]
    fn default_plan_dir_follows_xdg() {
        let os = |s: &'static str| Some(OsStr::new(s));
        // An absolute path on this host (Windows needs a drive).
        let abs = |path: &str| {
            if cfg!(windows) {
                format!("C:{path}")
            } else {
                path.to_owned()
            }
        };
        let (state, home) = (abs("/state"), abs("/home/u"));
        assert_eq!(
            default_plan_dir(Some(OsStr::new(&state)), Some(OsStr::new(&home))),
            Some(PathBuf::from(abs("/state/zcd/plans")))
        );
        // Unset, empty or relative XDG_STATE_HOME falls back to ~/.local/state.
        for xdg in [None, os(""), os("relative/state")] {
            assert_eq!(
                default_plan_dir(xdg, Some(OsStr::new(&home))),
                Some(PathBuf::from(abs("/home/u/.local/state/zcd/plans")))
            );
        }
        assert_eq!(default_plan_dir(None, None), None);
        assert_eq!(default_plan_dir(None, os("home")), None);
    }
}
