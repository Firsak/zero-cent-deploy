//! `zcd.toml` schema v1: types, validation and JSON Schema.
//!
//! Parsing happens in two steps:
//! 1. `toml` + serde turn the text into a [`Manifest`]. Syntax errors, wrong value types,
//!    unknown keys (`deny_unknown_fields`) and unknown enum values, such as an unknown
//!    `recipe`, are reported by the TOML parser with line and column ([`ManifestError::Parse`]).
//! 2. [`Manifest::validate`] checks the rules serde cannot express and reports **every**
//!    violation at once ([`ManifestError::Invalid`]), so an agent or a human can fix the
//!    file in one pass.
//!
//! [`json_schema`] derives the JSON Schema from the same types (`zcd schema`), so the
//! schema and the parser cannot drift apart. Optional keys are described by their value type
//! (`#[schemars(with = ...)]`) because TOML has no `null`.

use std::collections::BTreeMap;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::ks_state::{Amount, OnCeiling};
use crate::ports::{ProjectId, SqlDiskKind};
use crate::reconcile::graduate::ceiling::{fits_minor_units, minor_units};

/// The only `schema` version this build understands.
pub const SCHEMA_VERSION: u32 = 1;

/// Pattern for `name`: it becomes the `zcd-project` label value and the Cloud Run service name.
pub const NAME_PATTERN: &str = "^[a-z][a-z0-9-]{0,38}$";
/// Pattern for `project` (GCP project ID rules).
pub const PROJECT_ID_PATTERN: &str = "^[a-z][a-z0-9-]{4,28}[a-z0-9]$";
/// Pattern for `region` (GCP region names such as `us-central1`, `europe-west1`).
pub const REGION_PATTERN: &str = "^[a-z]+-[a-z]+[0-9]+$";
/// Pattern for `run.memory` (Cloud Run memory limit in MiB or GiB).
pub const MEMORY_PATTERN: &str = "^[1-9][0-9]*(Mi|Gi)$";
/// Pattern for `db.env`.
pub const ENV_NAME_PATTERN: &str = "^[A-Z_][A-Z0-9_]*$";
/// `[db].env` when zcd.toml names none (also without a `[db]` table).
pub const DEFAULT_DB_ENV: &str = "DATABASE_URL";
/// Pattern for the names in `[secrets].names`: environment variable names the app reads.
pub const SECRET_NAME_PATTERN: &str = "^[A-Z_][A-Z0-9_]*$";
/// Longest name in `[secrets].names`: the secret ID `zcd-<app>-<NAME>` stays far below Secret
/// Manager's 255 characters.
pub const MAX_SECRET_NAME_CHARS: usize = 100;
/// Env var names Cloud Run sets or keeps for itself: an app secret never takes them.
pub const RESERVED_ENV_NAMES: [&str; 1] = ["PORT"];
/// Env var prefixes that belong to Cloud Run, Google or zcd itself (`ZCD_PREVIEW_HTPASSWD`).
pub const RESERVED_ENV_PREFIXES: [&str; 4] = ["K_", "CLOUD_RUN_", "X_GOOGLE_", "ZCD_"];
/// The only build platform Cloud Run can run.
pub const CLOUD_RUN_PLATFORM: &str = "linux/amd64";
/// Cloud Run CPU counts accepted in `run.cpu`.
pub const CLOUD_RUN_CPUS: [u8; 5] = [1, 2, 4, 6, 8];
/// Label naming the app on every resource zcd makes for it (Cloud Run services, secrets): the
/// value is the manifest's `name`. `zcd down` and the audit find an app's resources by it.
pub const LABEL_PROJECT: &str = "zcd-project";
/// `[run].port` of the `static` recipe when zcd.toml names none: the nginx image of the static
/// template listens there (the preview overlay proxies to it).
pub const STATIC_DEFAULT_PORT: u16 = 80;
/// `[run].port` of the other recipes when zcd.toml names none: the Cloud Run default.
pub const DEFAULT_PORT: u16 = 8080;
/// Most decimal places of any ISO 4217 minor unit (CLF, UYW): a `[graduate]` amount with more
/// fits no billing account currency.
pub const MAX_MINOR_UNITS: usize = 4;
/// CPU counts accepted in `graduate.cpu`.
pub const GRADUATE_CPUS: [u8; 4] = [1, 2, 4, 8];
/// Most `graduate.min_instances`.
pub const GRADUATE_MAX_MIN_INSTANCES: u32 = 10;
/// Most `graduate.max_instances`.
pub const GRADUATE_MAX_INSTANCES: u32 = 100;
/// Least `graduate.memory`, in MiB.
pub const GRADUATE_MIN_MEMORY_MIB: u32 = 512;
/// Least `[graduate.cloud_sql].disk_gb`.
pub const CLOUD_SQL_MIN_DISK_GB: u32 = 10;
/// Methods `graduate.maintenance_allow` may name. `GET`, `HEAD` and `OPTIONS` always reach the app
/// in maintenance mode, so they need no entry.
pub const MAINTENANCE_ALLOW_METHODS: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];
/// Pattern of a `graduate.maintenance_allow` entry: a method, one space and an exact path or a
/// prefix ending in `/*`.
pub const MAINTENANCE_ALLOW_PATTERN: &str =
    r"^(POST|PUT|PATCH|DELETE) ((/[A-Za-z0-9._~-]+)+(/|/\*)?|/|/\*)$";
/// Largest `graduate.maintenance_page`: the largest value Secret Manager stores (64 KiB).
pub const MAINTENANCE_PAGE_MAX_BYTES: usize = 65_536;
/// Longest Firestore collection ID, in bytes.
pub const MAX_COLLECTION_ID_BYTES: usize = 1_500;

/// Contents of `zcd.toml` (schema v1). Field docs become the JSON Schema descriptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    title = "zcd.toml",
    description = "Zero Cent Deploy application manifest, schema v1."
)]
pub struct Manifest {
    /// Schema version of this file. Only `1` exists.
    #[schemars(extend("const" = 1))]
    pub schema: u32,
    /// Application name. Becomes the `zcd-project` label and the Cloud Run service name.
    #[schemars(pattern(NAME_PATTERN))]
    pub name: String,
    /// Deployment recipe.
    pub recipe: Recipe,
    /// Host GCP project ID: the project that `zcd init` created or adopted (printed in its plan).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String", pattern(PROJECT_ID_PATTERN))]
    pub project: Option<String>,
    /// GCP region of the Cloud Run service. Chosen per recipe when absent; `api-postgres-micro`
    /// requires `us-central1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String", pattern(REGION_PATTERN))]
    pub region: Option<String>,
    /// Deploy into an own GCP project with its own budget and kill switch. An isolated
    /// app is not routed under the shared domain.
    #[serde(default)]
    pub isolated: bool,
    /// Container build settings.
    #[serde(default)]
    pub build: Build,
    /// Cloud Run service settings.
    #[serde(default)]
    pub run: Run,
    /// Production deploy triggers.
    #[serde(default)]
    pub deploy: Deploy,
    /// Path-based route under a Firebase Hosting site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Route")]
    pub route: Option<Route>,
    /// Password-protected preview service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Preview")]
    pub preview: Option<Preview>,
    /// Database binding. Only allowed with `api-*` recipes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Db")]
    pub db: Option<Db>,
    /// App secrets: the names of the environment variables the production service gets from
    /// Secret Manager. Values never go into zcd.toml: `zcd secret set <app> <NAME>` reads them
    /// in your terminal.
    #[serde(default, skip_serializing_if = "Secrets::is_empty")]
    pub secrets: Secrets,
    /// Past the free tier: the app runs in a GCP project of its own, with paid settings and a
    /// monthly ceiling (`zcd graduate`). Present while the app is graduating or graduated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Graduate")]
    pub graduate: Option<Graduate>,
}

/// `[secrets]`: names of the app secrets (`zcd secret set` stores the values) and how they are
/// stored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Secrets {
    /// Environment variable names, such as `API_KEY`. In `separate` mode each one is the secret
    /// `zcd-<app name>-<NAME>` in Secret Manager; in `bundle` mode all are keys of the one secret
    /// `zcd-<app name>-bundle`. `zcd deploy` attaches the current version.
    #[schemars(inner(pattern(SECRET_NAME_PATTERN), length(min = 1, max = 100)))]
    pub names: Vec<String>,
    /// `separate` (default): one secret and one environment variable per name, so any app works
    /// unchanged; each takes one of the 6 free active secret versions of the billing account.
    /// `bundle`: all values in one secret, passed as the JSON object `ZCD_SECRETS` that the app
    /// loads at startup (`zcd secret snippet <language>` prints a loader); one version per app.
    #[serde(skip_serializing_if = "SecretsMode::is_default")]
    #[schemars(extend("default" = "separate"))]
    pub mode: SecretsMode,
}

/// How the app secrets are stored in Secret Manager.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SecretsMode {
    /// One secret per name, each passed as its own environment variable.
    #[default]
    Separate,
    /// One secret per app holding a JSON object, passed as `ZCD_SECRETS`.
    Bundle,
}

impl SecretsMode {
    /// The name used in `zcd.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Separate => "separate",
            Self::Bundle => "bundle",
        }
    }

    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl fmt::Display for SecretsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Secrets {
    /// `true` without any name.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

/// Deployment recipe (`recipes/*.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Recipe {
    /// Static site served by nginx in Cloud Run behind Firebase Hosting.
    Static,
    /// API in Cloud Run with Firestore.
    ApiFirestore,
    /// API in Cloud Run with a Neon Postgres database.
    ApiNeon,
    /// API in Cloud Run with Postgres on a free e2-micro VM in `us-central1`.
    ApiPostgresMicro,
}

impl Recipe {
    /// The name used in `zcd.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Recipe::Static => "static",
            Recipe::ApiFirestore => "api-firestore",
            Recipe::ApiNeon => "api-neon",
            Recipe::ApiPostgresMicro => "api-postgres-micro",
        }
    }

    /// The database kind an `api-*` recipe implies; `None` for `static`.
    pub fn db_kind(self) -> Option<DbKind> {
        match self {
            Recipe::Static => None,
            Recipe::ApiFirestore => Some(DbKind::Firestore),
            Recipe::ApiNeon => Some(DbKind::Neon),
            Recipe::ApiPostgresMicro => Some(DbKind::PostgresMicro),
        }
    }

    /// Region the recipe imposes, if any (the free e2-micro exists only in a few US
    /// regions and the Cloud Run service must sit next to it).
    pub fn required_region(self) -> Option<&'static str> {
        match self {
            Recipe::ApiPostgresMicro => Some("us-central1"),
            Recipe::Static | Recipe::ApiFirestore | Recipe::ApiNeon => None,
        }
    }
}

impl fmt::Display for Recipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `[build]`: how the container image is built (docker buildx).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Build {
    /// Dockerfile path relative to the repository root. zcd never rewrites an existing Dockerfile.
    pub dockerfile: String,
    /// Build context relative to the repository root.
    pub context: String,
    /// Target platform. Cloud Run runs only `linux/amd64`.
    #[schemars(extend("const" = "linux/amd64"))]
    pub platform: String,
    /// Build arguments (`--build-arg NAME=value`).
    pub args: BTreeMap<String, String>,
    /// Go only: the main package the generated Dockerfile builds, relative to the build context,
    /// for example `./cmd/server`. Without it zcd builds the module root, which must have a
    /// `main.go` with `package main`. Not used with an existing Dockerfile.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub main_package: Option<String>,
}

impl Default for Build {
    fn default() -> Self {
        Self {
            dockerfile: "Dockerfile".to_owned(),
            context: ".".to_owned(),
            platform: CLOUD_RUN_PLATFORM.to_owned(),
            args: BTreeMap::new(),
            main_package: None,
        }
    }
}

/// `[run]`: Cloud Run service settings. Defaults are the cheapest settings: scale to zero, at
/// most 2 instances, 1 vCPU, 256Mi.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Run {
    /// Container port. Defaults to 80 for `static` (the nginx image zcd generates listens
    /// there) and to 8080, the Cloud Run default, for the other recipes.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "u16", range(min = 1))]
    pub port: Option<u16>,
    /// Memory limit, for example `256Mi` or `1Gi`.
    #[schemars(pattern(MEMORY_PATTERN))]
    pub memory: String,
    /// vCPU count.
    #[schemars(extend("enum" = [1, 2, 4, 6, 8]))]
    pub cpu: u8,
    /// Minimum instances. 0 keeps the service scaled to zero (free tier).
    pub min_instances: u32,
    /// Maximum instances; must be at least 1 and not below `min_instances`.
    #[schemars(range(min = 1))]
    pub max_instances: u32,
    /// Start command of a node, python or go app, one line run by the image's shell, for example
    /// `gunicorn --bind :$PORT app:app`; it must listen on `$PORT`. zcd writes it into the
    /// Dockerfile it generates (required for python without a Procfile `web:` line; replaces
    /// `npm start` or the built Go binary). Not used with an existing Dockerfile.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub command: Option<String>,
}

impl Default for Run {
    fn default() -> Self {
        Self {
            port: None,
            memory: "256Mi".to_owned(),
            cpu: 1,
            min_instances: 0,
            max_instances: 2,
            command: None,
        }
    }
}

/// `[deploy]`: when production is (re)deployed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Deploy {
    /// Branch whose pushes deploy production. Defaults to the repository default branch.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub branch: Option<String>,
    /// Cron entries (five fields, UTC) for scheduled rebuilds of production.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub schedule: Vec<String>,
    /// What runs `schedule`: `cloud` (default) or `github`.
    #[serde(skip_serializing_if = "Scheduler::is_default")]
    #[schemars(extend("default" = "cloud"))]
    pub scheduler: Scheduler,
}

/// What starts the scheduled rebuilds of `[deploy].schedule`.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Scheduler {
    /// Cloud Scheduler calls a small internal Cloud Run service that starts the workflow through
    /// GitHub's `workflow_dispatch` API, with a fine-grained GitHub token stored in Secret
    /// Manager (`zcd ci --set-github-token`). 3 jobs per billing account are free.
    #[default]
    Cloud,
    /// GitHub Actions' own `schedule` trigger, with a fallback slot two hours after each entry.
    /// Needs no token, but GitHub delays or drops scheduled runs at busy times, and some
    /// accounts never get them.
    Github,
}

impl Scheduler {
    /// The name used in `zcd.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cloud => "cloud",
            Self::Github => "github",
        }
    }

    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl fmt::Display for Scheduler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Deploy {
    /// Cron entries that Cloud Scheduler runs: `schedule` with `scheduler = "cloud"`, else none.
    pub fn cloud_schedule(&self) -> &[String] {
        match self.scheduler {
            Scheduler::Cloud => &self.schedule,
            Scheduler::Github => &[],
        }
    }

    /// Cron entries that GitHub's own `schedule` trigger runs: `schedule` with
    /// `scheduler = "github"`, else none.
    pub fn github_schedule(&self) -> &[String] {
        match self.scheduler {
            Scheduler::Github => &self.schedule,
            Scheduler::Cloud => &[],
        }
    }
}

/// `[route]`: where Firebase Hosting routes to the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// Domain whose Hosting site carries the route. `zcd route` uses it to find the site;
    /// only `zcd domain` binds the domain itself.
    pub domain: String,
    /// Path prefix, for example `/my-blog`. Must equal the nginx rewrite and the Astro
    /// base (checked by `zcd audit`).
    pub path: String,
}

/// `[preview]`: preview service built from another branch, behind basic auth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Preview {
    /// Branch whose pushes deploy the preview. Must differ from `deploy.branch`.
    pub branch: String,
    /// Extra build arguments for the preview image.
    #[serde(default)]
    pub args: BTreeMap<String, String>,
    /// Domain of the preview Hosting site: `zcd route --preview` uses it to find the site
    /// (`<site>.web.app` or a custom domain; without it the site `<project>-preview`), and
    /// `zcd domain --preview` binds a custom domain to that site. Must differ from
    /// `route.domain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub domain: Option<String>,
    /// Authentication in front of the preview.
    #[serde(default)]
    pub auth: PreviewAuth,
}

/// Preview authentication mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum PreviewAuth {
    /// nginx basic auth with the password from Secret Manager (preview overlay).
    #[default]
    Basic,
}

/// `[db]`: database binding of an `api-*` recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Db {
    /// Database kind; must match the recipe.
    pub kind: DbKind,
    /// Environment variable that carries the connection string.
    #[serde(default = "default_db_env")]
    #[schemars(pattern(ENV_NAME_PATTERN))]
    pub env: String,
}

fn default_db_env() -> String {
    DEFAULT_DB_ENV.to_owned()
}

/// Database kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DbKind {
    /// Firestore `(default)` database.
    Firestore,
    /// Neon serverless Postgres.
    Neon,
    /// Postgres on an e2-micro VM.
    PostgresMicro,
}

impl DbKind {
    /// The name used in `zcd.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            DbKind::Firestore => "firestore",
            DbKind::Neon => "neon",
            DbKind::PostgresMicro => "postgres-micro",
        }
    }
}

impl fmt::Display for DbKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `[graduate]`: the app past the free tier, in a GCP project of its own with its own budget.
/// Amounts are in the billing account's currency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Graduate {
    /// Monthly ceiling, greater than 0, with no more decimal places than the currency has
    /// (EUR 2, JPY 0). `on_ceiling` says what happens before the month's spend reaches it.
    #[serde(with = "money_number")]
    #[schemars(with = "f64", extend("exclusiveMinimum" = 0))]
    pub ceiling: Amount,
    /// What happens at the ceiling: `alert` only reports, `stop` (default) stops the app until
    /// `zcd revive`, `unlink` also unlinks billing at 100 %; `unlink` needs
    /// `zcd graduate --accept-hard-stop=<app>` and is refused with a database in the project
    /// (`cloud-sql`, `firestore`).
    #[serde(default = "default_on_ceiling")]
    #[schemars(with = "String", extend("enum" = ["alert", "stop", "unlink"]))]
    pub on_ceiling: OnCeiling,
    /// Google's spend cap for Cloud Run, greater than 0, or `auto` (default): the ceiling minus
    /// fixed costs, the reserve for spend outside Cloud Run and the spend while Google enforces
    /// the cap. Not used with `on_ceiling = "alert"`.
    #[serde(default, with = "cap_number", skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "cloud_run_cap_schema")]
    pub cloud_run_cap: Option<Amount>,
    /// Minimum instances, 0 to 10, set on the service; not above `max_instances`.
    #[serde(default = "default_graduate_min_instances")]
    #[schemars(range(max = 10))]
    pub min_instances: u32,
    /// Maximum instances, 1 to 100.
    #[serde(default = "default_graduate_max_instances")]
    #[schemars(range(min = 1, max = 100))]
    pub max_instances: u32,
    /// vCPUs per instance, billed per request.
    #[serde(default = "default_graduate_cpu")]
    #[schemars(extend("enum" = [1, 2, 4, 8]))]
    pub cpu: u8,
    /// Memory per instance: at least `512Mi`, `2Gi` with 4 vCPUs and `4Gi` with 8, at most 4Gi
    /// per vCPU.
    #[serde(default = "default_graduate_memory")]
    #[schemars(pattern(MEMORY_PATTERN))]
    pub memory: String,
    /// Database of the graduated app. Without it, the recipe's: `none` for `static`, `neon` for
    /// `api-neon`, `firestore` for `api-firestore`, `cloud-sql` for `api-postgres-micro`. An
    /// `api-neon` app can also move to `cloud-sql`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "GraduateDatabase")]
    pub database: Option<GraduateDatabase>,
    /// IDs of the app's top-level Firestore collections (`database = "firestore"`); zcd finds
    /// their subcollections itself. Required when the app shares its Firestore database with
    /// other apps; without it an isolated app moves the whole `(default)` database.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(inner(length(min = 1)))]
    pub firestore_collections: Vec<String>,
    /// New address of the app when it has no domain of its own; without it,
    /// `<project>.web.app`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub domain: Option<String>,
    /// Read-only requests other than `GET`, `HEAD` and `OPTIONS` that still reach the app in
    /// maintenance mode, such as `"POST /api/search"`, or a prefix: `"POST /api/query/*"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(inner(pattern(MAINTENANCE_ALLOW_PATTERN)))]
    pub maintenance_allow: Vec<String>,
    /// Path in the repository of an own HTML maintenance page (UTF-8, at most 64 KiB); without
    /// it, a built-in English page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub maintenance_page: Option<String>,
    /// Cloud SQL settings (`database = "cloud-sql"` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "GraduateCloudSql")]
    pub cloud_sql: Option<GraduateCloudSql>,
}

fn default_on_ceiling() -> OnCeiling {
    OnCeiling::Stop
}

fn default_graduate_min_instances() -> u32 {
    1
}

fn default_graduate_max_instances() -> u32 {
    10
}

fn default_graduate_cpu() -> u8 {
    1
}

fn default_graduate_memory() -> String {
    "512Mi".to_owned()
}

fn cloud_run_cap_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "oneOf": [
            { "type": "number", "exclusiveMinimum": 0 },
            { "const": "auto" }
        ],
        "default": "auto"
    })
}

impl Graduate {
    /// `memory` in MiB; `None` when it is not a memory size or does not fit `u32`.
    pub fn memory_mib(&self) -> Option<u32> {
        memory_mib(&self.memory)
    }

    /// `ceiling` and an explicit `cloud_run_cap` checked against the billing account's
    /// currency (upper-case ISO 4217 code): no more decimal places than its minor unit. zcd.toml
    /// cannot name the currency, so the graduate plan calls this once it has read the account.
    pub fn currency_issues(&self, currency: &str) -> Vec<ManifestIssue> {
        let Some(digits) = minor_units(currency) else {
            return vec![ManifestIssue::UnknownCurrency {
                currency: currency.to_owned(),
            }];
        };
        [
            ("graduate.ceiling", Some(self.ceiling)),
            ("graduate.cloud_run_cap", self.cloud_run_cap),
        ]
        .into_iter()
        .filter_map(|(field, amount)| Some((field, amount?)))
        .filter(|(_, amount)| !fits_minor_units(*amount, currency))
        .map(|(field, amount)| ManifestIssue::AmountFinerThanCurrency {
            field,
            amount,
            currency: currency.to_owned(),
            digits,
        })
        .collect()
    }
}

/// Database of a graduated app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum GraduateDatabase {
    /// No database (`static`).
    #[serde(rename = "none")]
    NoDatabase,
    /// The app's Neon database, unchanged (a paid Neon plan is set in the Neon console).
    Neon,
    /// Firestore `(default)` database in the new project.
    Firestore,
    /// Cloud SQL for PostgreSQL in the new project.
    CloudSql,
}

impl GraduateDatabase {
    /// The name used in `zcd.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoDatabase => "none",
            Self::Neon => "neon",
            Self::Firestore => "firestore",
            Self::CloudSql => "cloud-sql",
        }
    }

    /// The databases a graduated app of `recipe` can have; the first one is its default.
    pub fn supported(recipe: Recipe) -> &'static [Self] {
        match recipe {
            Recipe::Static => &[Self::NoDatabase],
            Recipe::ApiNeon => &[Self::Neon, Self::CloudSql],
            Recipe::ApiFirestore => &[Self::Firestore],
            // The VM's private network does not reach another project.
            Recipe::ApiPostgresMicro => &[Self::CloudSql],
        }
    }

    /// `true` for a database inside the graduated app's project (`cloud-sql`, `firestore`).
    pub fn is_in_project(self) -> bool {
        matches!(self, Self::CloudSql | Self::Firestore)
    }
}

impl fmt::Display for GraduateDatabase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `[graduate.cloud_sql]`: the Cloud SQL instance of `database = "cloud-sql"`. The disk never
/// grows by itself, so the monthly cost stays what the plan shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct GraduateCloudSql {
    /// Machine tier.
    pub tier: CloudSqlTier,
    /// Disk type; it cannot change after the instance exists.
    pub disk: CloudSqlDisk,
    /// Disk size in GB, at least 10.
    #[schemars(range(min = 10))]
    pub disk_gb: u32,
    /// Automatic daily backups.
    pub backups: bool,
    /// Deletion protection: the instance cannot be deleted until zcd turns it off.
    pub deletion_protection: bool,
}

impl Default for GraduateCloudSql {
    fn default() -> Self {
        Self {
            tier: CloudSqlTier::DbF1Micro,
            disk: CloudSqlDisk::Hdd,
            disk_gb: CLOUD_SQL_MIN_DISK_GB,
            backups: true,
            deletion_protection: true,
        }
    }
}

/// Cloud SQL machine tier.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum CloudSqlTier {
    /// Shared core, 0.6 GB memory.
    #[default]
    #[serde(rename = "db-f1-micro")]
    DbF1Micro,
    /// Shared core, 1.7 GB memory.
    #[serde(rename = "db-g1-small")]
    DbG1Small,
}

impl CloudSqlTier {
    /// The tier name of the Cloud SQL Admin API (also the `zcd.toml` value).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DbF1Micro => "db-f1-micro",
            Self::DbG1Small => "db-g1-small",
        }
    }
}

/// Cloud SQL disk type.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CloudSqlDisk {
    /// Standard hard disk.
    #[default]
    Hdd,
    /// Solid-state disk.
    Ssd,
}

impl CloudSqlDisk {
    /// The disk kind of the Cloud SQL port.
    pub fn kind(self) -> SqlDiskKind {
        match self {
            Self::Hdd => SqlDiskKind::Hdd,
            Self::Ssd => SqlDiskKind::Ssd,
        }
    }
}

/// Serde form of a `[graduate]` amount: a number in TOML and JSON, kept as an exact decimal. A
/// float becomes its shortest decimal text (`12.5`, never `12.4999…`), which is what the file
/// says.
mod money_number {
    use serde::de::{self, Unexpected, Visitor};
    use serde::{Deserializer, Serializer};

    use crate::ks_state::Amount;

    pub(super) fn serialize<S: Serializer>(amount: &Amount, s: S) -> Result<S::Ok, S::Error> {
        let text = amount.to_string();
        if let Ok(units) = text.parse::<i64>() {
            return s.serialize_i64(units);
        }
        // Every amount read from a file came from such a float, so this round-trips.
        let float: f64 = text.parse().map_err(serde::ser::Error::custom)?;
        s.serialize_f64(float)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Amount, D::Error> {
        d.deserialize_any(MoneyVisitor { auto: false })?
            .ok_or_else(|| de::Error::custom("expected a number"))
    }

    /// Reads a number; with `auto`, also the string `"auto"` (`None`).
    pub(super) struct MoneyVisitor {
        pub(super) auto: bool,
    }

    impl<'de> Visitor<'de> for MoneyVisitor {
        type Value = Option<Amount>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(if self.auto {
                "a number or \"auto\""
            } else {
                "a number"
            })
        }

        fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
            Ok(Some(Amount::from_units(value)))
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
            decimal(&value.to_string()).map(Some)
        }

        fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
            if !value.is_finite() {
                return Err(E::invalid_value(Unexpected::Float(value), &self));
            }
            if value == 0.0 {
                return Ok(Some(Amount::ZERO));
            }
            // `Display` of f64 is the shortest text that reads back as the same float, without
            // an exponent.
            decimal(&value.to_string()).map(Some)
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            if self.auto && value == "auto" {
                Ok(None)
            } else {
                Err(E::invalid_value(Unexpected::Str(value), &self))
            }
        }
    }

    fn decimal<E: de::Error>(text: &str) -> Result<Amount, E> {
        text.parse().map_err(|_| {
            E::custom(format!(
                "{text} has more digits than zcd keeps (at most 20 before and 18 after the \
                 decimal point)"
            ))
        })
    }
}

/// Serde form of `graduate.cloud_run_cap`: a number, or `"auto"` (`None`).
mod cap_number {
    use serde::{Deserializer, Serializer};

    use super::money_number::{self, MoneyVisitor};
    use crate::ks_state::Amount;

    pub(super) fn serialize<S: Serializer>(cap: &Option<Amount>, s: S) -> Result<S::Ok, S::Error> {
        match cap {
            Some(amount) => money_number::serialize(amount, s),
            None => s.serialize_str("auto"),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Amount>, D::Error> {
        d.deserialize_any(MoneyVisitor { auto: true })
    }
}

/// Why `zcd.toml` was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    /// Not TOML, wrong value type, unknown key or unknown enum value (message from the parser,
    /// with line and column).
    #[error("invalid zcd.toml: {0}")]
    Parse(String),
    /// Well-formed, but breaks one or more schema v1 rules.
    #[error("invalid zcd.toml:\n{}", format_issues(.0))]
    Invalid(Vec<ManifestIssue>),
}

fn format_issues(issues: &[ManifestIssue]) -> String {
    issues
        .iter()
        .map(|issue| format!("  - {issue}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// One violated schema v1 rule. The message starts with the offending key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestIssue {
    #[error("schema: unsupported version {found}, this zcd reads only schema = 1")]
    UnsupportedSchema { found: u32 },
    #[error(
        "name: `{name}` does not match ^[a-z][a-z0-9-]{{0,38}}$ (a lowercase letter, then at most 38 lowercase letters, digits or '-')"
    )]
    InvalidName { name: String },
    #[error(
        "project: `{project}` is not a GCP project ID (6-30 lowercase letters, digits or '-', starting with a letter and not ending with '-')"
    )]
    InvalidProject { project: String },
    #[error("region: `{region}` is not a GCP region name such as `us-central1`")]
    InvalidRegion { region: String },
    #[error("region: recipe `{recipe}` requires `{required}`, found `{found}`")]
    RegionForcedByRecipe {
        recipe: Recipe,
        required: &'static str,
        found: String,
    },
    #[error("{field}: `{path}` must be a relative path inside the repository ({reason})")]
    InvalidRelativePath {
        field: &'static str,
        path: String,
        reason: &'static str,
    },
    #[error("build.platform: `{platform}` is not supported, Cloud Run runs only `linux/amd64`")]
    UnsupportedPlatform { platform: String },
    #[error("{field}: argument name `{key}` does not match ^[A-Za-z_][A-Za-z0-9_]*$")]
    InvalidArgName { field: &'static str, key: String },
    #[error("build.main_package: `{package}` {reason}")]
    InvalidMainPackage {
        package: String,
        reason: &'static str,
    },
    #[error("run.port: must be between 1 and 65535, found 0")]
    ZeroPort,
    #[error("run.command: {reason}")]
    InvalidCommand { reason: &'static str },
    #[error("run.memory: `{memory}` is not a memory size such as `256Mi` or `1Gi`")]
    InvalidMemory { memory: String },
    #[error("run.cpu: {cpu} is not a Cloud Run CPU count, use 1, 2, 4, 6 or 8")]
    InvalidCpu { cpu: u8 },
    #[error(
        "run.max_instances: must be at least 1 (0 would let Cloud Run apply its default limit)"
    )]
    ZeroMaxInstances,
    #[error("run.min_instances ({min}) must not exceed run.max_instances ({max})")]
    MinAboveMax { min: u32, max: u32 },
    #[error("{field}: `{branch}` is not a valid git branch name")]
    InvalidBranch { field: &'static str, branch: String },
    #[error(
        "deploy.schedule[{index}]: `{entry}` is not a 5-field cron expression (minute hour day-of-month month day-of-week, UTC)"
    )]
    InvalidCron { index: usize, entry: String },
    #[error("route.path: `{path}` {reason}")]
    InvalidRoutePath { path: String, reason: &'static str },
    #[error("{field}: `{domain}` is not a lowercase DNS host name such as `example.com`")]
    InvalidDomain { field: &'static str, domain: String },
    #[error(
        "preview.branch: `{branch}` is also deploy.branch; preview and production must deploy from different branches"
    )]
    PreviewOnDeployBranch { branch: String },
    #[error(
        "preview.domain: `{domain}` is also route.domain; the preview needs a domain (and Hosting site) of its own"
    )]
    PreviewDomainIsRouteDomain { domain: String },
    #[error("db: the [db] table is only allowed with api-* recipes, recipe is `{recipe}`")]
    DbNotAllowed { recipe: Recipe },
    #[error("db.kind: `{kind}` does not match recipe `{recipe}` (expected `{expected}`)")]
    DbKindMismatch {
        recipe: Recipe,
        kind: DbKind,
        expected: DbKind,
    },
    #[error("db.env: `{name}` is not an environment variable name (^[A-Z_][A-Z0-9_]*$)")]
    InvalidEnvName { name: String },
    #[error("secrets.names: `{name}` {reason}")]
    InvalidSecretName { name: String, reason: String },
    #[error("secrets.names: `{name}` is listed more than once")]
    DuplicateSecretName { name: String },
    #[error("{field}: must be greater than 0, found {amount}")]
    AmountNotPositive { field: &'static str, amount: Amount },
    #[error(
        "{field}: {amount} has more than {MAX_MINOR_UNITS} decimal places, more than any currency has"
    )]
    AmountTooFine { field: &'static str, amount: Amount },
    #[error(
        "{field}: {amount} has more decimal places than the billing account currency {currency} has ({digits})"
    )]
    AmountFinerThanCurrency {
        field: &'static str,
        amount: Amount,
        currency: String,
        digits: u32,
    },
    #[error(
        "graduate.ceiling: the billing account currency `{currency}` is not an ISO 4217 code with a minor unit"
    )]
    UnknownCurrency { currency: String },
    #[error(
        "graduate.on_ceiling: `unlink` is not allowed with a database in the project (`{database}`): unlinking billing puts its data at risk; use `stop` or `alert`"
    )]
    UnlinkWithDatabase { database: GraduateDatabase },
    #[error("graduate.min_instances: must be at most {GRADUATE_MAX_MIN_INSTANCES}, found {min}")]
    GraduateMinInstances { min: u32 },
    #[error("graduate.max_instances: must be between 1 and {GRADUATE_MAX_INSTANCES}, found {max}")]
    GraduateMaxInstances { max: u32 },
    #[error("graduate.min_instances ({min}) must not exceed graduate.max_instances ({max})")]
    GraduateMinAboveMax { min: u32, max: u32 },
    #[error("graduate.cpu: {cpu} is not one of 1, 2, 4 or 8")]
    GraduateCpu { cpu: u8 },
    #[error("graduate.memory: `{memory}` {reason}")]
    GraduateMemory { memory: String, reason: String },
    #[error(
        "graduate.database: `{database}` is not available for recipe `{recipe}` (use {supported})"
    )]
    DatabaseNotForRecipe {
        recipe: Recipe,
        database: GraduateDatabase,
        supported: String,
    },
    #[error(
        "graduate.firestore_collections: only used with database = \"firestore\", the database is `{database}`"
    )]
    CollectionsWithoutFirestore { database: GraduateDatabase },
    #[error("graduate.firestore_collections: `{id}` {reason}")]
    InvalidCollectionId { id: String, reason: &'static str },
    #[error("graduate.firestore_collections: `{id}` is listed more than once")]
    DuplicateCollectionId { id: String },
    #[error("graduate.maintenance_allow[{index}]: `{entry}` {reason}")]
    InvalidMaintenanceAllow {
        index: usize,
        entry: String,
        reason: &'static str,
    },
    #[error(
        "graduate.cloud_sql: the [graduate.cloud_sql] table is only used with database = \"cloud-sql\", the database is `{database}`"
    )]
    CloudSqlWithoutCloudSql { database: GraduateDatabase },
    #[error("graduate.cloud_sql.disk_gb: must be at least {CLOUD_SQL_MIN_DISK_GB}, found {gb}")]
    CloudSqlDiskTooSmall { gb: u32 },
    #[error(
        "run.min_instances: must be 0 with [graduate], found {min}; graduate.min_instances sets the minimum instances of a graduated app"
    )]
    RunMinInstancesWithGraduate { min: u32 },
}

/// A `zcd.toml` setting zcd accepts but does not use; callers print it as a warning.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestWarning {
    #[error("run.{field}: ignored with [graduate]; graduate.{field} sets it")]
    RunSettingIgnored { field: &'static str },
    #[error(
        "graduate.cloud_run_cap: not used with on_ceiling = \"alert\", which sets no spend cap"
    )]
    CapWithAlert,
}

impl Manifest {
    /// The container port: `[run].port`, else the recipe's default ([`STATIC_DEFAULT_PORT`] for
    /// `static`, [`DEFAULT_PORT`] otherwise).
    pub fn port(&self) -> u16 {
        self.run.port.unwrap_or(match self.recipe {
            Recipe::Static => STATIC_DEFAULT_PORT,
            Recipe::ApiFirestore | Recipe::ApiNeon | Recipe::ApiPostgresMicro => DEFAULT_PORT,
        })
    }

    /// Parses and validates `zcd.toml` text.
    pub fn from_toml_str(text: &str) -> Result<Self, ManifestError> {
        let manifest: Manifest =
            toml::from_str(text).map_err(|err| ManifestError::Parse(err.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Checks every schema v1 rule that serde cannot express and returns all violations.
    pub fn validate(&self) -> Result<(), ManifestError> {
        let mut issues = Vec::new();

        if self.schema != SCHEMA_VERSION {
            issues.push(ManifestIssue::UnsupportedSchema { found: self.schema });
        }
        if !is_valid_name(&self.name) {
            issues.push(ManifestIssue::InvalidName {
                name: self.name.clone(),
            });
        }
        if let Some(project) = &self.project
            && ProjectId::parse(project).is_err()
        {
            issues.push(ManifestIssue::InvalidProject {
                project: project.clone(),
            });
        }
        self.validate_region(&mut issues);
        self.validate_build(&mut issues);
        self.validate_run(&mut issues);
        self.validate_deploy_and_preview(&mut issues);
        if let Some(route) = &self.route {
            if let Some(reason) = route_path_problem(&route.path) {
                issues.push(ManifestIssue::InvalidRoutePath {
                    path: route.path.clone(),
                    reason,
                });
            }
            if !is_valid_domain(&route.domain) {
                issues.push(ManifestIssue::InvalidDomain {
                    field: "route.domain",
                    domain: route.domain.clone(),
                });
            }
        }
        self.validate_db(&mut issues);
        self.validate_secrets(&mut issues);
        self.validate_graduate(&mut issues);

        if issues.is_empty() {
            Ok(())
        } else {
            Err(ManifestError::Invalid(issues))
        }
    }

    fn validate_region(&self, issues: &mut Vec<ManifestIssue>) {
        let Some(region) = &self.region else {
            return;
        };
        if !is_valid_region(region) {
            issues.push(ManifestIssue::InvalidRegion {
                region: region.clone(),
            });
        } else if let Some(required) = self.recipe.required_region()
            && region != required
        {
            issues.push(ManifestIssue::RegionForcedByRecipe {
                recipe: self.recipe,
                required,
                found: region.clone(),
            });
        }
    }

    fn validate_build(&self, issues: &mut Vec<ManifestIssue>) {
        for (field, path) in [
            ("build.dockerfile", &self.build.dockerfile),
            ("build.context", &self.build.context),
        ] {
            if let Some(reason) = relative_path_problem(path) {
                issues.push(ManifestIssue::InvalidRelativePath {
                    field,
                    path: path.clone(),
                    reason,
                });
            }
        }
        if self.build.platform != CLOUD_RUN_PLATFORM {
            issues.push(ManifestIssue::UnsupportedPlatform {
                platform: self.build.platform.clone(),
            });
        }
        push_arg_issues("build.args", &self.build.args, issues);
        if let Some(package) = &self.build.main_package
            && let Some(reason) = main_package_problem(package)
        {
            issues.push(ManifestIssue::InvalidMainPackage {
                package: package.clone(),
                reason,
            });
        }
    }

    fn validate_run(&self, issues: &mut Vec<ManifestIssue>) {
        let run = &self.run;
        if run.port == Some(0) {
            issues.push(ManifestIssue::ZeroPort);
        }
        if !is_valid_memory(&run.memory) {
            issues.push(ManifestIssue::InvalidMemory {
                memory: run.memory.clone(),
            });
        }
        if !CLOUD_RUN_CPUS.contains(&run.cpu) {
            issues.push(ManifestIssue::InvalidCpu { cpu: run.cpu });
        }
        if run.max_instances == 0 {
            issues.push(ManifestIssue::ZeroMaxInstances);
        }
        if run.min_instances > run.max_instances {
            issues.push(ManifestIssue::MinAboveMax {
                min: run.min_instances,
                max: run.max_instances,
            });
        }
        if let Some(command) = &run.command {
            if command.trim().is_empty() {
                issues.push(ManifestIssue::InvalidCommand {
                    reason: "must not be empty",
                });
            } else if command.chars().any(char::is_control) {
                issues.push(ManifestIssue::InvalidCommand {
                    reason: "must be one line without control characters",
                });
            }
        }
    }

    fn validate_deploy_and_preview(&self, issues: &mut Vec<ManifestIssue>) {
        if let Some(branch) = &self.deploy.branch
            && !is_valid_branch(branch)
        {
            issues.push(ManifestIssue::InvalidBranch {
                field: "deploy.branch",
                branch: branch.clone(),
            });
        }
        for (index, entry) in self.deploy.schedule.iter().enumerate() {
            if !is_valid_cron(entry) {
                issues.push(ManifestIssue::InvalidCron {
                    index,
                    entry: entry.clone(),
                });
            }
        }
        let Some(preview) = &self.preview else {
            return;
        };
        if !is_valid_branch(&preview.branch) {
            issues.push(ManifestIssue::InvalidBranch {
                field: "preview.branch",
                branch: preview.branch.clone(),
            });
        } else if self.deploy.branch.as_deref() == Some(preview.branch.as_str()) {
            // CI maps pushes to deploy.branch to the production identity only, so a
            // preview on the same branch could never be deployed.
            issues.push(ManifestIssue::PreviewOnDeployBranch {
                branch: preview.branch.clone(),
            });
        }
        push_arg_issues("preview.args", &preview.args, issues);
        if let Some(domain) = &preview.domain {
            if !is_valid_domain(domain) {
                issues.push(ManifestIssue::InvalidDomain {
                    field: "preview.domain",
                    domain: domain.clone(),
                });
            } else if self
                .route
                .as_ref()
                .is_some_and(|route| route.domain == *domain)
            {
                // Its site would be production's: the preview's routes, basic auth and
                // `no-store` would mix with the production site.
                issues.push(ManifestIssue::PreviewDomainIsRouteDomain {
                    domain: domain.clone(),
                });
            }
        }
    }

    fn validate_db(&self, issues: &mut Vec<ManifestIssue>) {
        let Some(db) = &self.db else {
            return;
        };
        match self.recipe.db_kind() {
            None => issues.push(ManifestIssue::DbNotAllowed {
                recipe: self.recipe,
            }),
            Some(expected) if expected != db.kind => issues.push(ManifestIssue::DbKindMismatch {
                recipe: self.recipe,
                kind: db.kind,
                expected,
            }),
            Some(_) => {}
        }
        if !is_valid_env_name(&db.env) {
            issues.push(ManifestIssue::InvalidEnvName {
                name: db.env.clone(),
            });
        }
    }
}

impl Manifest {
    /// The env vars zcd itself sets on this app's production service: `[db].env` of an
    /// `api-neon` or `api-postgres-micro` app, `GOOGLE_CLOUD_PROJECT` and `FIRESTORE_DATABASE`
    /// of an `api-firestore` app. An app secret never takes one of them.
    pub fn zcd_env_names(&self) -> Vec<&str> {
        match self.recipe {
            Recipe::ApiNeon | Recipe::ApiPostgresMicro => vec![
                self.db
                    .as_ref()
                    .map_or(DEFAULT_DB_ENV, |db| db.env.as_str()),
            ],
            Recipe::ApiFirestore => vec![
                crate::reconcile::firestore::ENV_PROJECT,
                crate::reconcile::firestore::ENV_DATABASE,
            ],
            Recipe::Static => Vec::new(),
        }
    }

    /// Why `name` cannot be an app secret of this app ([`secret_name_problem`], or an env var
    /// zcd sets itself, [`Manifest::zcd_env_names`]); `None` when it can.
    pub fn secret_name_problem(&self, name: &str) -> Option<String> {
        if let Some(problem) = secret_name_problem(name) {
            return Some(problem);
        }
        self.zcd_env_names().contains(&name).then(|| {
            format!(
                "is an environment variable zcd sets itself for recipe `{}`",
                self.recipe
            )
        })
    }

    fn validate_secrets(&self, issues: &mut Vec<ManifestIssue>) {
        let mut seen = std::collections::BTreeSet::new();
        for name in &self.secrets.names {
            if let Some(reason) = self.secret_name_problem(name) {
                issues.push(ManifestIssue::InvalidSecretName {
                    name: name.clone(),
                    reason,
                });
            } else if !seen.insert(name.as_str()) {
                issues.push(ManifestIssue::DuplicateSecretName { name: name.clone() });
            }
        }
    }
}

impl Manifest {
    /// The database of a graduated app: `[graduate].database`, else the recipe's default
    /// ([`GraduateDatabase::supported`]); `None` without `[graduate]`.
    pub fn graduate_database(&self) -> Option<GraduateDatabase> {
        let graduate = self.graduate.as_ref()?;
        Some(
            graduate
                .database
                .unwrap_or(GraduateDatabase::supported(self.recipe)[0]),
        )
    }

    /// Settings this file has that zcd does not use: `[run].cpu`, `memory` and `max_instances`
    /// different from their defaults while `[graduate]` sets them, and `cloud_run_cap` with
    /// `on_ceiling = "alert"`.
    pub fn warnings(&self) -> Vec<ManifestWarning> {
        let Some(graduate) = &self.graduate else {
            return Vec::new();
        };
        let default = Run::default();
        let mut warnings: Vec<ManifestWarning> = [
            ("cpu", self.run.cpu != default.cpu),
            ("memory", self.run.memory != default.memory),
            (
                "max_instances",
                self.run.max_instances != default.max_instances,
            ),
        ]
        .into_iter()
        .filter(|(_, changed)| *changed)
        .map(|(field, _)| ManifestWarning::RunSettingIgnored { field })
        .collect();
        if graduate.on_ceiling == OnCeiling::Alert && graduate.cloud_run_cap.is_some() {
            warnings.push(ManifestWarning::CapWithAlert);
        }
        warnings
    }

    fn validate_graduate(&self, issues: &mut Vec<ManifestIssue>) {
        let (Some(graduate), Some(database)) = (&self.graduate, self.graduate_database()) else {
            return;
        };
        if self.run.min_instances != 0 {
            issues.push(ManifestIssue::RunMinInstancesWithGraduate {
                min: self.run.min_instances,
            });
        }
        for (field, amount) in [
            ("graduate.ceiling", Some(graduate.ceiling)),
            ("graduate.cloud_run_cap", graduate.cloud_run_cap),
        ] {
            let Some(amount) = amount else { continue };
            if !amount.is_positive() {
                issues.push(ManifestIssue::AmountNotPositive { field, amount });
            } else if decimal_places(amount) > MAX_MINOR_UNITS {
                issues.push(ManifestIssue::AmountTooFine { field, amount });
            }
        }
        if graduate.on_ceiling == OnCeiling::Unlink && database.is_in_project() {
            issues.push(ManifestIssue::UnlinkWithDatabase { database });
        }
        if graduate.min_instances > GRADUATE_MAX_MIN_INSTANCES {
            issues.push(ManifestIssue::GraduateMinInstances {
                min: graduate.min_instances,
            });
        }
        if !(1..=GRADUATE_MAX_INSTANCES).contains(&graduate.max_instances) {
            issues.push(ManifestIssue::GraduateMaxInstances {
                max: graduate.max_instances,
            });
        } else if graduate.min_instances <= GRADUATE_MAX_MIN_INSTANCES
            && graduate.min_instances > graduate.max_instances
        {
            issues.push(ManifestIssue::GraduateMinAboveMax {
                min: graduate.min_instances,
                max: graduate.max_instances,
            });
        }
        if !GRADUATE_CPUS.contains(&graduate.cpu) {
            issues.push(ManifestIssue::GraduateCpu { cpu: graduate.cpu });
        } else if let Some(reason) = graduate_memory_problem(&graduate.memory, graduate.cpu) {
            issues.push(ManifestIssue::GraduateMemory {
                memory: graduate.memory.clone(),
                reason,
            });
        }
        let supported = GraduateDatabase::supported(self.recipe);
        if !supported.contains(&database) {
            issues.push(ManifestIssue::DatabaseNotForRecipe {
                recipe: self.recipe,
                database,
                supported: supported
                    .iter()
                    .map(|database| format!("`{database}`"))
                    .collect::<Vec<_>>()
                    .join(" or "),
            });
        }
        validate_graduate_collections(graduate, database, issues);
        if let Some(domain) = &graduate.domain
            && !is_valid_domain(domain)
        {
            issues.push(ManifestIssue::InvalidDomain {
                field: "graduate.domain",
                domain: domain.clone(),
            });
        }
        for (index, entry) in graduate.maintenance_allow.iter().enumerate() {
            if let Some(reason) = maintenance_allow_problem(entry) {
                issues.push(ManifestIssue::InvalidMaintenanceAllow {
                    index,
                    entry: entry.clone(),
                    reason,
                });
            }
        }
        if let Some(page) = &graduate.maintenance_page
            && let Some(reason) = relative_path_problem(page)
        {
            issues.push(ManifestIssue::InvalidRelativePath {
                field: "graduate.maintenance_page",
                path: page.clone(),
                reason,
            });
        }
        if let Some(cloud_sql) = &graduate.cloud_sql {
            if database != GraduateDatabase::CloudSql {
                issues.push(ManifestIssue::CloudSqlWithoutCloudSql { database });
            }
            if cloud_sql.disk_gb < CLOUD_SQL_MIN_DISK_GB {
                issues.push(ManifestIssue::CloudSqlDiskTooSmall {
                    gb: cloud_sql.disk_gb,
                });
            }
        }
    }
}

fn validate_graduate_collections(
    graduate: &Graduate,
    database: GraduateDatabase,
    issues: &mut Vec<ManifestIssue>,
) {
    if graduate.firestore_collections.is_empty() {
        return;
    }
    if database != GraduateDatabase::Firestore {
        issues.push(ManifestIssue::CollectionsWithoutFirestore { database });
    }
    let mut seen = std::collections::BTreeSet::new();
    for id in &graduate.firestore_collections {
        if let Some(reason) = collection_id_problem(id) {
            issues.push(ManifestIssue::InvalidCollectionId {
                id: id.clone(),
                reason,
            });
        } else if !seen.insert(id.as_str()) {
            issues.push(ManifestIssue::DuplicateCollectionId { id: id.clone() });
        }
    }
}

/// Why the bytes of `graduate.maintenance_page` cannot be the maintenance page: larger than
/// [`MAINTENANCE_PAGE_MAX_BYTES`] or not UTF-8. `None` when they can. The graduate plan calls
/// this when it reads the file.
pub fn maintenance_page_problem(bytes: &[u8]) -> Option<String> {
    if bytes.len() > MAINTENANCE_PAGE_MAX_BYTES {
        Some(format!(
            "is {} bytes, more than the {MAINTENANCE_PAGE_MAX_BYTES} bytes (64 KiB) Secret Manager \
             stores",
            bytes.len()
        ))
    } else if std::str::from_utf8(bytes).is_err() {
        Some("is not UTF-8 text".to_owned())
    } else {
        None
    }
}

/// Why `entry` cannot be a `graduate.maintenance_allow` entry; `None` when it can. The path may
/// hold only `[A-Za-z0-9._~/-]` and a final `/*`, so nothing else reaches the nginx config of the
/// maintenance filter. It is compared with nginx's normalized path, so `//`, `.` and `..` could
/// never match and are refused.
pub fn maintenance_allow_problem(entry: &str) -> Option<&'static str> {
    let Some((method, path)) = entry.split_once(' ') else {
        return Some("must be a method and a path, such as `POST /api/search`");
    };
    if !MAINTENANCE_ALLOW_METHODS.contains(&method) {
        return Some(if ["GET", "HEAD", "OPTIONS"].contains(&method) {
            "names a method that always reaches the app in maintenance mode"
        } else {
            "must start with POST, PUT, PATCH or DELETE (upper case) and one space"
        });
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Some("needs a path starting with '/'");
    };
    let body = match rest.strip_suffix('*') {
        Some(prefix) if prefix.is_empty() || prefix.ends_with('/') => prefix,
        Some(_) => return Some("may use '*' only as a final `/*`"),
        None => rest,
    };
    if !body
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._~/-".contains(c))
    {
        return Some("may contain only letters, digits, '.', '_', '~', '-', '/' and a final `/*`");
    }
    let core = body.strip_suffix('/').unwrap_or(body);
    if body.starts_with('/') || (!core.is_empty() && core.split('/').any(str::is_empty)) {
        return Some("must not contain '//'");
    }
    if core
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Some("must not contain '.' or '..' segments");
    }
    None
}

/// Why `id` cannot be a top-level Firestore collection ID; `None` when it can.
fn collection_id_problem(id: &str) -> Option<&'static str> {
    if id.is_empty() {
        Some("must not be empty")
    } else if id.len() > MAX_COLLECTION_ID_BYTES {
        Some("is longer than 1500 bytes")
    } else if id.contains('/') {
        Some("must be a top-level collection ID without '/'")
    } else if id == "." || id == ".." {
        Some("must not be '.' or '..'")
    } else if id.len() >= 4 && id.starts_with("__") && id.ends_with("__") {
        Some("is reserved by Firestore (`__…__`)")
    } else {
        None
    }
}

/// Why `memory` cannot be `graduate.memory` with `cpu` vCPUs; `None` when it can.
fn graduate_memory_problem(memory: &str, cpu: u8) -> Option<String> {
    let Some(mib) = memory_mib(memory) else {
        return Some("is not a memory size such as `512Mi` or `2Gi`".to_owned());
    };
    let least = match cpu {
        8 => 4_096,
        4 => 2_048,
        _ => GRADUATE_MIN_MEMORY_MIB,
    };
    let most = 4_096 * u32::from(cpu);
    if mib < least {
        Some(format!(
            "is below {}, the least with {cpu} vCPU",
            mib_text(least)
        ))
    } else if mib > most {
        Some(format!(
            "is above {}, the most with {cpu} vCPU",
            mib_text(most)
        ))
    } else {
        None
    }
}

/// `512Mi`, `2Gi`.
fn mib_text(mib: u32) -> String {
    if mib.is_multiple_of(1_024) {
        format!("{}Gi", mib / 1_024)
    } else {
        format!("{mib}Mi")
    }
}

/// A memory size of [`MEMORY_PATTERN`] in MiB; `None` otherwise or above `u32`.
pub(crate) fn memory_mib(memory: &str) -> Option<u32> {
    if !is_valid_memory(memory) {
        return None;
    }
    let (number, factor) = match memory.strip_suffix("Gi") {
        Some(number) => (number, 1_024),
        None => (memory.strip_suffix("Mi")?, 1),
    };
    number.parse::<u32>().ok()?.checked_mul(factor)
}

/// Decimal places of `amount` in its canonical text.
fn decimal_places(amount: Amount) -> usize {
    amount
        .to_string()
        .split_once('.')
        .map_or(0, |(_, fraction)| fraction.len())
}

/// Why `name` cannot be the name of an app secret, whatever the app: not an env var name of
/// [`SECRET_NAME_PATTERN`], longer than [`MAX_SECRET_NAME_CHARS`], or a name Cloud Run, Google or
/// zcd keeps for itself (`PORT`, `K_*`, `CLOUD_RUN_*`, `X_GOOGLE_*`, `ZCD_*`). `None` when it can.
pub fn secret_name_problem(name: &str) -> Option<String> {
    if !is_valid_env_name(name) {
        return Some(format!(
            "is not an environment variable name ({SECRET_NAME_PATTERN}: upper-case letters, \
             digits and '_', not starting with a digit)"
        ));
    }
    if name.len() > MAX_SECRET_NAME_CHARS {
        return Some(format!("is longer than {MAX_SECRET_NAME_CHARS} characters"));
    }
    if RESERVED_ENV_NAMES.contains(&name) {
        return Some("is set by Cloud Run itself".to_owned());
    }
    RESERVED_ENV_PREFIXES
        .iter()
        .find(|prefix| name.starts_with(*prefix))
        .map(|prefix| {
            format!("starts with `{prefix}`, which Cloud Run, Google or zcd keep for themselves")
        })
}

/// JSON Schema (draft 2020-12) of `zcd.toml`, printed by `zcd schema`.
pub fn json_schema() -> schemars::Schema {
    schemars::schema_for!(Manifest)
}

/// [`json_schema`] as pretty-printed JSON. Infallible: `Value`'s alternate `Display` is the
/// pretty printer.
pub fn json_schema_pretty() -> String {
    format!("{:#}", json_schema().as_value())
}

fn push_arg_issues(
    field: &'static str,
    args: &BTreeMap<String, String>,
    issues: &mut Vec<ManifestIssue>,
) {
    for key in args.keys() {
        if !is_identifier(key, |c| c.is_ascii_alphabetic()) {
            issues.push(ManifestIssue::InvalidArgName {
                field,
                key: key.clone(),
            });
        }
    }
}

/// `^[a-z][a-z0-9-]{0,38}$`
fn is_valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('a'..='z'))
        && name.len() <= 39
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// `^[a-z]+-[a-z]+[0-9]+$`
fn is_valid_region(region: &str) -> bool {
    let Some((area, rest)) = region.split_once('-') else {
        return false;
    };
    let letters = rest.trim_end_matches(|c: char| c.is_ascii_digit());
    let digits = &rest[letters.len()..];
    !area.is_empty()
        && area.chars().all(|c| c.is_ascii_lowercase())
        && !letters.is_empty()
        && letters.chars().all(|c| c.is_ascii_lowercase())
        && !digits.is_empty()
}

/// `^[1-9][0-9]*(Mi|Gi)$`
fn is_valid_memory(memory: &str) -> bool {
    let Some(number) = memory
        .strip_suffix("Mi")
        .or_else(|| memory.strip_suffix("Gi"))
    else {
        return false;
    };
    !number.is_empty() && !number.starts_with('0') && number.chars().all(|c| c.is_ascii_digit())
}

/// Identifier: first char accepted by `first`, the rest `[A-Za-z0-9_]` (or `[A-Z0-9_]` for env).
fn is_identifier(name: &str, first: impl Fn(char) -> bool) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c == '_' || first(c))
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `^[A-Z_][A-Z0-9_]*$`
fn is_valid_env_name(name: &str) -> bool {
    is_identifier(name, |c| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Repository-relative path such as `Dockerfile`, `docker/app.Dockerfile` or `.`.
fn relative_path_problem(path: &str) -> Option<&'static str> {
    if path.is_empty() {
        Some("it is empty")
    } else if path.starts_with('/') {
        Some("it is absolute")
    } else if path.contains('\\') {
        Some("use '/' as the separator")
    } else if path.split('/').any(|segment| segment == "..") {
        Some("'..' leaves the repository")
    } else {
        None
    }
}

/// `build.main_package`: a relative path inside the build context, such as `./cmd/server`, naming
/// exactly one Go package.
fn main_package_problem(package: &str) -> Option<&'static str> {
    let segments = || package.split('/');
    if package.is_empty() {
        Some("must not be empty")
    } else if package.starts_with('/') {
        Some("must be relative to the build context")
    } else if !package
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
    {
        Some("may contain only letters, digits, '.', '_', '-' and '/'")
    } else if segments().any(|segment| segment == "..") {
        Some("must stay inside the build context (no '..')")
    } else if segments().any(|segment| segment == "...") {
        Some("names several packages ('...'); name one main package")
    } else {
        None
    }
}

/// Simplified `git check-ref-format --branch` rules.
fn is_valid_branch(branch: &str) -> bool {
    !branch.is_empty()
        && !branch.starts_with(['-', '/'])
        && !branch.ends_with(['/', '.'])
        && !branch.ends_with(".lock")
        && !branch.contains("..")
        && !branch.contains("//")
        && !branch.contains("@{")
        && !branch
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "~^:?*[\\".contains(c))
}

/// Five whitespace-separated fields of `0-9 * , - /` (GitHub Actions cron syntax).
fn is_valid_cron(entry: &str) -> bool {
    let fields: Vec<&str> = entry.split_whitespace().collect();
    fields.len() == 5
        && fields.iter().all(|field| {
            field
                .chars()
                .all(|c| c.is_ascii_digit() || "*,-/".contains(c))
        })
}

/// `route.path`: `/` or `/segment[/segment...]` with segments of `[A-Za-z0-9._~-]`, so it can be
/// used verbatim in the Hosting glob `<path>{,/**}` and in the nginx rewrite.
fn route_path_problem(path: &str) -> Option<&'static str> {
    if !path.starts_with('/') {
        return Some("must start with '/'");
    }
    if path == "/" {
        return None;
    }
    if path.ends_with('/') {
        return Some("must not end with '/'");
    }
    for segment in path[1..].split('/') {
        if segment.is_empty()
            || !segment
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._~-".contains(c))
        {
            return Some(
                "must consist of segments of [A-Za-z0-9._~-] separated by single '/' characters",
            );
        }
        if segment == "." || segment == ".." {
            return Some("must not contain '.' or '..' segments");
        }
    }
    None
}

/// Lowercase DNS host name with at least two labels.
pub(crate) fn is_valid_domain(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    domain.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Example manifest, one key per line.
    const STATIC_EXAMPLE: &str = include_str!("../tests/fixtures/manifest/static-example.toml");
    /// An `api-neon` manifest with a `[db]` table.
    const NEON_EXAMPLE: &str = include_str!("../tests/fixtures/manifest/api-neon.toml");

    /// Replaces exactly one occurrence of `from` in the static example.
    fn static_with(from: &str, to: &str) -> String {
        assert_eq!(
            STATIC_EXAMPLE.matches(from).count(),
            1,
            "fixture must contain `{from}` exactly once"
        );
        STATIC_EXAMPLE.replacen(from, to, 1)
    }

    /// Asserts that `text` fails validation with exactly `expected` (in order).
    fn assert_issues(text: &str, expected: &[&str]) {
        match Manifest::from_toml_str(text) {
            Err(ManifestError::Invalid(issues)) => {
                let messages: Vec<String> = issues.iter().map(ToString::to_string).collect();
                assert_eq!(messages, expected);
            }
            other => panic!("expected validation issues, got {other:?}"),
        }
    }

    /// Asserts that `text` fails in the TOML/serde step with a message containing every fragment.
    fn assert_parse_error(text: &str, fragments: &[&str]) {
        match Manifest::from_toml_str(text) {
            Err(ManifestError::Parse(message)) => {
                for fragment in fragments {
                    assert!(
                        message.contains(fragment),
                        "`{fragment}` missing in: {message}"
                    );
                }
            }
            other => panic!("expected a parse error, got {other:?}"),
        }
    }

    #[test]
    fn parses_the_static_example() {
        let manifest = Manifest::from_toml_str(STATIC_EXAMPLE).expect("example manifest is valid");
        assert_eq!(manifest.schema, 1);
        assert_eq!(manifest.name, "my-blog");
        assert_eq!(manifest.recipe, Recipe::Static);
        assert_eq!(manifest.project.as_deref(), Some("zcd-home-4f2a1c"));
        assert_eq!(manifest.region.as_deref(), Some("us-central1"));
        assert!(!manifest.isolated);
        assert_eq!(manifest.build, Build::default());
        assert_eq!(
            manifest.run,
            Run {
                port: Some(80),
                memory: "256Mi".into(),
                cpu: 1,
                min_instances: 0,
                max_instances: 2,
                command: None
            }
        );
        assert_eq!(manifest.deploy.branch.as_deref(), Some("production"));
        assert_eq!(manifest.deploy.schedule, ["17 2 * * 3"]);
        assert_eq!(manifest.deploy.scheduler, Scheduler::Cloud);
        assert_eq!(manifest.deploy.cloud_schedule(), ["17 2 * * 3"]);
        assert!(manifest.deploy.github_schedule().is_empty());
        assert_eq!(
            manifest.route,
            Some(Route {
                domain: "example.com".into(),
                path: "/my-blog".into()
            })
        );
        let preview = manifest.preview.expect("preview table");
        assert_eq!(preview.branch, "main");
        assert_eq!(preview.args.get("PREVIEW").map(String::as_str), Some("1"));
        assert_eq!(preview.domain.as_deref(), Some("preview.example.com"));
        assert_eq!(preview.auth, PreviewAuth::Basic);
        assert_eq!(manifest.db, None);
    }

    #[test]
    fn parses_an_api_recipe_with_db() {
        let manifest = Manifest::from_toml_str(NEON_EXAMPLE).expect("api-neon example is valid");
        assert_eq!(manifest.recipe, Recipe::ApiNeon);
        assert_eq!(
            manifest.db,
            Some(Db {
                kind: DbKind::Neon,
                env: "DATABASE_URL".into()
            })
        );
    }

    #[test]
    fn minimal_manifest_gets_documented_defaults() {
        let manifest = Manifest::from_toml_str("schema = 1\nname = \"app\"\nrecipe = \"static\"\n")
            .expect("minimal manifest is valid");
        assert_eq!(manifest.project, None);
        assert_eq!(manifest.region, None);
        assert_eq!(manifest.build, Build::default());
        assert_eq!(manifest.run, Run::default());
        assert_eq!(manifest.run.port, None);
        assert_eq!(manifest.deploy, Deploy::default());
        assert_eq!(manifest.route, None);
    }

    #[test]
    fn the_port_defaults_per_recipe() {
        // The static recipe is nginx on 80 (the generated image, the preview overlay); every
        // other recipe defaults to Cloud Run's 8080. An explicit port always wins.
        for (recipe, extra, port) in [
            ("static", "", 80),
            ("static", "[run]\nport = 8080\n", 8080),
            ("api-firestore", "", 8080),
            ("api-firestore", "[run]\nport = 3000\n", 3000),
        ] {
            let manifest = Manifest::from_toml_str(&format!(
                "schema = 1\nname = \"app\"\nrecipe = \"{recipe}\"\n{extra}"
            ))
            .expect("valid manifest");
            assert_eq!(manifest.port(), port, "{recipe} {extra:?}");
        }
        // The default is not written back: a plan file keeps what zcd.toml says.
        let manifest = Manifest::from_toml_str("schema = 1\nname = \"app\"\nrecipe = \"static\"\n")
            .expect("valid manifest");
        let json = serde_json::to_value(&manifest).expect("json");
        assert!(json["run"].get("port").is_none(), "{json}");
    }

    #[test]
    fn rejects_bad_name() {
        for bad in ["Assume", "1app", "-app", "app_name", "", &"a".repeat(40)] {
            let text = static_with(r#"name = "my-blog""#, &format!("name = \"{bad}\""));
            assert_issues(
                &text,
                &[&format!(
                    "name: `{bad}` does not match ^[a-z][a-z0-9-]{{0,38}}$ (a lowercase letter, then at most 38 lowercase letters, digits or '-')"
                )],
            );
        }
        // 39 characters is the maximum.
        let text = static_with(
            r#"name = "my-blog""#,
            &format!("name = \"{}\"", "a".repeat(39)),
        );
        Manifest::from_toml_str(&text).expect("39-character name is valid");
    }

    #[test]
    fn rejects_unknown_recipe() {
        let text = static_with(r#"recipe = "static""#, r#"recipe = "nodejs""#);
        assert_parse_error(
            &text,
            &[
                "line 4",
                "unknown variant `nodejs`, expected one of `static`, `api-firestore`, `api-neon`, `api-postgres-micro`",
            ],
        );
    }

    #[test]
    fn scheduler_is_cloud_or_github() {
        let github = static_with(r#"scheduler = "cloud""#, r#"scheduler = "github""#);
        let manifest = Manifest::from_toml_str(&github).expect("github scheduler");
        assert_eq!(manifest.deploy.scheduler, Scheduler::Github);
        assert!(manifest.deploy.cloud_schedule().is_empty());
        assert_eq!(manifest.deploy.github_schedule(), ["17 2 * * 3"]);
        let cloud = github.replace("\"github\"", "\"cloud\"");
        let manifest = Manifest::from_toml_str(&cloud).expect("cloud scheduler");
        assert_eq!(manifest.deploy.scheduler, Scheduler::Cloud);
        assert_parse_error(
            &github.replace("\"github\"", "\"cron\""),
            &["unknown variant `cron`, expected `cloud` or `github`"],
        );
        // Left out, it is `cloud`, and the default is not written back.
        let implicit = static_with("scheduler = \"cloud\"\n", "");
        let manifest = Manifest::from_toml_str(&implicit).expect("default scheduler");
        assert_eq!(manifest.deploy.scheduler, Scheduler::Cloud);
        let toml = toml::to_string(&manifest).expect("serialize");
        assert!(!toml.contains("scheduler"), "{toml}");
    }

    #[test]
    fn rejects_db_on_static() {
        let text = format!("{STATIC_EXAMPLE}\n[db]\nkind = \"neon\"\n");
        assert_issues(
            &text,
            &["db: the [db] table is only allowed with api-* recipes, recipe is `static`"],
        );
    }

    #[test]
    fn rejects_db_kind_that_does_not_match_recipe() {
        let text = NEON_EXAMPLE.replacen(r#"kind = "neon""#, r#"kind = "firestore""#, 1);
        assert_issues(
            &text,
            &["db.kind: `firestore` does not match recipe `api-neon` (expected `neon`)"],
        );
    }

    #[test]
    fn rejects_route_path_without_leading_slash() {
        let text = static_with(r#"path = "/my-blog""#, r#"path = "my-blog""#);
        assert_issues(&text, &["route.path: `my-blog` must start with '/'"]);
    }

    #[test]
    fn rejects_malformed_route_paths() {
        let cases = [
            ("/my-blog/", "must not end with '/'"),
            (
                "/a//b",
                "must consist of segments of [A-Za-z0-9._~-] separated by single '/' characters",
            ),
            (
                "/blog/*",
                "must consist of segments of [A-Za-z0-9._~-] separated by single '/' characters",
            ),
            ("/a/../b", "must not contain '.' or '..' segments"),
        ];
        for (path, reason) in cases {
            let text = static_with(r#"path = "/my-blog""#, &format!("path = \"{path}\""));
            assert_issues(&text, &[&format!("route.path: `{path}` {reason}")]);
        }
        let root = static_with(r#"path = "/my-blog""#, r#"path = "/""#);
        Manifest::from_toml_str(&root).expect("`/` is a valid route path");
    }

    #[test]
    fn rejects_min_instances_above_max_instances() {
        let text = static_with("min_instances = 0", "min_instances = 3");
        assert_issues(
            &text,
            &["run.min_instances (3) must not exceed run.max_instances (2)"],
        );
    }

    #[test]
    fn rejects_zero_max_instances() {
        let text = static_with("max_instances = 2", "max_instances = 0");
        assert_issues(
            &text,
            &[
                "run.max_instances: must be at least 1 (0 would let Cloud Run apply its default limit)",
            ],
        );
    }

    #[test]
    fn rejects_unsupported_schema_version() {
        let text = static_with("schema = 1", "schema = 2");
        assert_issues(
            &text,
            &["schema: unsupported version 2, this zcd reads only schema = 1"],
        );
    }

    #[test]
    fn rejects_bad_project_id() {
        for bad in ["short", "Zcd-home", "zcd-home-", "1zcd-home"] {
            let text = static_with(
                r#"project = "zcd-home-4f2a1c""#,
                &format!("project = \"{bad}\""),
            );
            assert_issues(
                &text,
                &[&format!(
                    "project: `{bad}` is not a GCP project ID (6-30 lowercase letters, digits or '-', starting with a letter and not ending with '-')"
                )],
            );
        }
    }

    #[test]
    fn rejects_bad_region_and_recipe_forced_region() {
        let text = static_with(r#"region = "us-central1""#, r#"region = "US Central""#);
        assert_issues(
            &text,
            &["region: `US Central` is not a GCP region name such as `us-central1`"],
        );

        let text = "schema = 1\nname = \"pg\"\nrecipe = \"api-postgres-micro\"\nregion = \"europe-west1\"\n";
        assert_issues(
            text,
            &["region: recipe `api-postgres-micro` requires `us-central1`, found `europe-west1`"],
        );
    }

    #[test]
    fn rejects_bad_build_settings() {
        let text = static_with(
            r#"dockerfile = "Dockerfile""#,
            r#"dockerfile = "../Dockerfile""#,
        );
        assert_issues(
            &text,
            &[
                "build.dockerfile: `../Dockerfile` must be a relative path inside the repository ('..' leaves the repository)",
            ],
        );

        let text = static_with(r#"context = ".""#, r#"context = "/srv/app""#);
        assert_issues(
            &text,
            &[
                "build.context: `/srv/app` must be a relative path inside the repository (it is absolute)",
            ],
        );

        let text = static_with(r#"platform = "linux/amd64""#, r#"platform = "linux/arm64""#);
        assert_issues(
            &text,
            &["build.platform: `linux/arm64` is not supported, Cloud Run runs only `linux/amd64`"],
        );

        let text = static_with("args = {}", r#"args = { "BAD-NAME" = "1" }"#);
        assert_issues(
            &text,
            &["build.args: argument name `BAD-NAME` does not match ^[A-Za-z_][A-Za-z0-9_]*$"],
        );

        for (package, reason) in [
            ("", "must not be empty"),
            ("/src/cmd", "must be relative to the build context"),
            (
                "./cmd/my server",
                "may contain only letters, digits, '.', '_', '-' and '/'",
            ),
            (
                "../cmd/server",
                "must stay inside the build context (no '..')",
            ),
            (
                "./cmd/...",
                "names several packages ('...'); name one main package",
            ),
        ] {
            let text = static_with(
                "args = {}",
                &format!("args = {{}}\nmain_package = \"{package}\""),
            );
            assert_issues(
                &text,
                &[&format!("build.main_package: `{package}` {reason}")],
            );
        }
        for package in ["./cmd/server", "cmd/server", ".", "./internal/app-v2"] {
            let text = static_with(
                "args = {}",
                &format!("args = {{}}\nmain_package = \"{package}\""),
            );
            let manifest = Manifest::from_toml_str(&text).expect("valid main package");
            assert_eq!(manifest.build.main_package.as_deref(), Some(package));
        }
    }

    #[test]
    fn rejects_bad_run_settings() {
        let text = static_with("port = 80", "port = 0");
        assert_issues(&text, &["run.port: must be between 1 and 65535, found 0"]);

        let text = static_with(r#"memory = "256Mi""#, r#"memory = "256MB""#);
        assert_issues(
            &text,
            &["run.memory: `256MB` is not a memory size such as `256Mi` or `1Gi`"],
        );

        let text = static_with("cpu = 1", "cpu = 3");
        assert_issues(
            &text,
            &["run.cpu: 3 is not a Cloud Run CPU count, use 1, 2, 4, 6 or 8"],
        );

        let text = static_with("port = 80", "port = 70000");
        assert_parse_error(
            &text,
            &["line 16", "invalid value: integer `70000`, expected u16"],
        );

        for (command, reason) in [
            ("  ", "must not be empty"),
            (
                "gunicorn app:app\\nrm -rf /",
                "must be one line without control characters",
            ),
        ] {
            let text = static_with("port = 80", &format!("port = 80\ncommand = \"{command}\""));
            assert_issues(&text, &[&format!("run.command: {reason}")]);
        }
        let text = static_with(
            "port = 80",
            "port = 80\ncommand = 'gunicorn --bind \":$PORT\" app:app'",
        );
        let manifest = Manifest::from_toml_str(&text).expect("valid command");
        assert_eq!(
            manifest.run.command.as_deref(),
            Some("gunicorn --bind \":$PORT\" app:app")
        );
        // Optional keys are not written back when absent.
        let json = serde_json::to_value(Manifest::from_toml_str(STATIC_EXAMPLE).expect("example"))
            .expect("json");
        assert!(json["run"].get("command").is_none(), "{json}");
        assert!(json["build"].get("main_package").is_none(), "{json}");
    }

    #[test]
    fn rejects_bad_deploy_and_preview_settings() {
        let text = static_with(r#"branch = "production""#, r#"branch = "feature..x""#);
        assert_issues(
            &text,
            &["deploy.branch: `feature..x` is not a valid git branch name"],
        );

        let text = static_with(r#"schedule = ["17 2 * * 3"]"#, r#"schedule = ["17 2 * *"]"#);
        assert_issues(
            &text,
            &[
                "deploy.schedule[0]: `17 2 * *` is not a 5-field cron expression (minute hour day-of-month month day-of-week, UTC)",
            ],
        );

        let text = static_with(r#"branch = "main""#, r#"branch = "production""#);
        assert_issues(
            &text,
            &[
                "preview.branch: `production` is also deploy.branch; preview and production must deploy from different branches",
            ],
        );

        let text = static_with(
            r#"domain = "preview.example.com""#,
            r#"domain = "Preview.example.com""#,
        );
        assert_issues(
            &text,
            &[
                "preview.domain: `Preview.example.com` is not a lowercase DNS host name such as `example.com`",
            ],
        );

        let text = static_with(
            r#"domain = "preview.example.com""#,
            r#"domain = "example.com""#,
        );
        assert_issues(
            &text,
            &[
                "preview.domain: `example.com` is also route.domain; the preview needs a domain (and Hosting site) of its own",
            ],
        );

        let text = static_with(r#"auth = "basic""#, r#"auth = "oauth""#);
        assert_parse_error(&text, &["unknown variant `oauth`", "`basic`"]);
    }

    #[test]
    fn rejects_bad_route_domain_and_db_env() {
        let text = static_with(r#"domain = "example.com""#, r#"domain = "localhost""#);
        assert_issues(
            &text,
            &["route.domain: `localhost` is not a lowercase DNS host name such as `example.com`"],
        );

        let text = NEON_EXAMPLE.replacen(r#"env = "DATABASE_URL""#, r#"env = "database-url""#, 1);
        assert_issues(
            &text,
            &["db.env: `database-url` is not an environment variable name (^[A-Z_][A-Z0-9_]*$)"],
        );
    }

    #[test]
    fn rejects_unknown_keys() {
        let text = static_with("[run]\n", "[run]\nmax_instance = 3\n");
        assert_parse_error(&text, &["unknown field `max_instance`", "max_instances"]);
    }

    #[test]
    fn reports_all_issues_at_once() {
        let text = static_with("min_instances = 0", "min_instances = 5").replacen(
            r#"path = "/my-blog""#,
            r#"path = "x""#,
            1,
        );
        let err = Manifest::from_toml_str(&text).expect_err("two violations");
        assert_eq!(
            err.to_string(),
            "invalid zcd.toml:\n  - run.min_instances (5) must not exceed run.max_instances (2)\n  - route.path: `x` must start with '/'"
        );
    }

    #[test]
    fn json_schema_reflects_the_rules() {
        let schema = json_schema();
        let value = schema.as_value();
        assert_eq!(value["title"], "zcd.toml");
        assert_eq!(value["properties"]["name"]["pattern"], NAME_PATTERN);
        assert_eq!(value["properties"]["schema"]["const"], 1);
        assert_eq!(
            value["required"],
            serde_json::json!(["schema", "name", "recipe"])
        );
        let text = json_schema_pretty();
        for recipe in ["static", "api-firestore", "api-neon", "api-postgres-micro"] {
            assert!(text.contains(&format!("\"{recipe}\"")), "{recipe} missing");
        }
    }

    /// `static` with a minimal `[graduate]` table.
    const GRADUATE_STATIC: &str = include_str!("../tests/fixtures/manifest/graduate_static.toml");
    /// `api-neon` graduating to Cloud SQL, every `[graduate]` key set.
    const GRADUATE_CLOUD_SQL: &str =
        include_str!("../tests/fixtures/manifest/graduate_cloud_sql.toml");
    /// `api-firestore` graduating with its collections.
    const GRADUATE_FIRESTORE: &str =
        include_str!("../tests/fixtures/manifest/graduate_firestore.toml");

    /// Replaces exactly one occurrence of `from` in `text`.
    fn with(text: &str, from: &str, to: &str) -> String {
        assert_eq!(
            text.matches(from).count(),
            1,
            "fixture must contain `{from}` exactly once"
        );
        text.replacen(from, to, 1)
    }

    /// The `[graduate]` table of a valid manifest.
    fn graduate_of(text: &str) -> Graduate {
        Manifest::from_toml_str(text)
            .expect("valid manifest")
            .graduate
            .expect("graduate table")
    }

    fn amount(text: &str) -> Amount {
        text.parse().expect("amount")
    }

    #[test]
    fn graduate_table_gets_documented_defaults() {
        let manifest = Manifest::from_toml_str(GRADUATE_STATIC).expect("valid");
        let graduate = manifest.graduate.clone().expect("graduate table");
        assert_eq!(
            graduate,
            Graduate {
                ceiling: Amount::from_units(20),
                on_ceiling: OnCeiling::Stop,
                cloud_run_cap: None,
                min_instances: 1,
                max_instances: 10,
                cpu: 1,
                memory: "512Mi".into(),
                database: None,
                firestore_collections: Vec::new(),
                domain: None,
                maintenance_allow: Vec::new(),
                maintenance_page: None,
                cloud_sql: None,
            }
        );
        assert_eq!(graduate.memory_mib(), Some(512));
        assert_eq!(
            manifest.graduate_database(),
            Some(GraduateDatabase::NoDatabase)
        );
        assert!(manifest.warnings().is_empty());
        // Without the table nothing changes.
        let plain = Manifest::from_toml_str(STATIC_EXAMPLE).expect("valid");
        assert_eq!(plain.graduate, None);
        assert_eq!(plain.graduate_database(), None);
        assert!(plain.warnings().is_empty());
        let json = serde_json::to_value(&plain).expect("json");
        assert!(json.get("graduate").is_none(), "{json}");
    }

    #[test]
    fn parses_every_graduate_key() {
        let manifest = Manifest::from_toml_str(GRADUATE_CLOUD_SQL).expect("valid");
        let graduate = manifest.graduate.clone().expect("graduate table");
        assert_eq!(graduate.ceiling, amount("35.5"));
        assert_eq!(graduate.cloud_run_cap, Some(Amount::from_units(20)));
        assert_eq!(graduate.cpu, 2);
        assert_eq!(graduate.memory_mib(), Some(1_024));
        assert_eq!(graduate.database, Some(GraduateDatabase::CloudSql));
        assert_eq!(graduate.domain.as_deref(), Some("todo.example.com"));
        assert_eq!(
            graduate.maintenance_allow,
            ["POST /api/search", "POST /api/query/*"]
        );
        assert_eq!(
            graduate.maintenance_page.as_deref(),
            Some("maintenance.html")
        );
        let cloud_sql = graduate.cloud_sql.expect("cloud_sql table");
        assert_eq!(
            cloud_sql,
            GraduateCloudSql {
                tier: CloudSqlTier::DbG1Small,
                disk: CloudSqlDisk::Ssd,
                disk_gb: 20,
                backups: false,
                deletion_protection: true,
            }
        );
        assert_eq!(cloud_sql.tier.as_str(), "db-g1-small");
        assert_eq!(cloud_sql.disk.kind(), SqlDiskKind::Ssd);
        assert_eq!(
            manifest.graduate_database(),
            Some(GraduateDatabase::CloudSql)
        );

        let firestore = Manifest::from_toml_str(GRADUATE_FIRESTORE).expect("valid");
        let graduate = firestore.graduate.clone().expect("graduate table");
        assert_eq!(graduate.on_ceiling, OnCeiling::Alert);
        assert_eq!(graduate.firestore_collections, ["notes", "users"]);
        assert_eq!(
            firestore.graduate_database(),
            Some(GraduateDatabase::Firestore)
        );

        // An empty [graduate.cloud_sql] table is the documented defaults.
        let defaults = with(
            GRADUATE_CLOUD_SQL,
            "tier = \"db-g1-small\"\ndisk = \"ssd\"\ndisk_gb = 20\nbackups = false\ndeletion_protection = true\n",
            "",
        );
        assert_eq!(
            graduate_of(&defaults).cloud_sql,
            Some(GraduateCloudSql::default())
        );
        assert_eq!(
            GraduateCloudSql::default(),
            GraduateCloudSql {
                tier: CloudSqlTier::DbF1Micro,
                disk: CloudSqlDisk::Hdd,
                disk_gb: 10,
                backups: true,
                deletion_protection: true,
            }
        );
    }

    #[test]
    fn graduate_amounts_round_trip_through_toml_and_json() {
        for text in [GRADUATE_STATIC, GRADUATE_CLOUD_SQL, GRADUATE_FIRESTORE] {
            let manifest = Manifest::from_toml_str(text).expect("valid");
            let json = serde_json::to_string(&manifest).expect("json");
            let back: Manifest = serde_json::from_str(&json).expect("json back");
            assert_eq!(back, manifest);
            let toml = toml::to_string(&manifest).expect("toml");
            assert_eq!(Manifest::from_toml_str(&toml).expect("toml back"), manifest);
        }
        let json = serde_json::to_value(Manifest::from_toml_str(GRADUATE_CLOUD_SQL).expect("ok"))
            .expect("json");
        assert_eq!(json["graduate"]["ceiling"], serde_json::json!(35.5));
        assert_eq!(json["graduate"]["cloud_run_cap"], serde_json::json!(20));
        // `auto` is the default and is not written back.
        let auto = with(
            GRADUATE_CLOUD_SQL,
            "cloud_run_cap = 20",
            "cloud_run_cap = \"auto\"",
        );
        assert_eq!(graduate_of(&auto).cloud_run_cap, None);
        let json = serde_json::to_value(Manifest::from_toml_str(&auto).expect("ok")).expect("json");
        assert!(json["graduate"].get("cloud_run_cap").is_none(), "{json}");
        // A float keeps the digits the file has, not the binary approximation.
        for (literal, exact) in [("0.1", "0.1"), ("12.34", "12.34"), ("0.0001", "0.0001")] {
            let text = with(
                GRADUATE_STATIC,
                "ceiling = 20",
                &format!("ceiling = {literal}"),
            );
            assert_eq!(graduate_of(&text).ceiling, amount(exact), "{literal}");
        }
    }

    #[test]
    fn graduate_amounts_are_numbers() {
        for (value, fragment) in [
            ("\"20\"", "expected a number"),
            ("true", "expected a number"),
            ("nan", "expected a number"),
            ("inf", "expected a number"),
            ("1e30", "more digits than zcd keeps"),
        ] {
            let text = with(
                GRADUATE_STATIC,
                "ceiling = 20",
                &format!("ceiling = {value}"),
            );
            assert_parse_error(&text, &[fragment]);
        }
        let text = with(
            GRADUATE_CLOUD_SQL,
            "cloud_run_cap = 20",
            "cloud_run_cap = \"none\"",
        );
        assert_parse_error(&text, &["expected a number or \"auto\""]);
        let text = with(GRADUATE_STATIC, "ceiling = 20\n", "");
        assert_parse_error(&text, &["missing field `ceiling`"]);
    }

    #[test]
    fn graduate_amounts_must_be_positive_with_at_most_four_places() {
        for value in ["0", "-5", "0.0"] {
            let text = with(
                GRADUATE_STATIC,
                "ceiling = 20",
                &format!("ceiling = {value}"),
            );
            let shown = if value == "-5" { "-5" } else { "0" };
            assert_issues(
                &text,
                &[&format!(
                    "graduate.ceiling: must be greater than 0, found {shown}"
                )],
            );
        }
        let text = with(GRADUATE_STATIC, "ceiling = 20", "ceiling = 1.23456");
        assert_issues(
            &text,
            &[
                "graduate.ceiling: 1.23456 has more than 4 decimal places, more than any currency has",
            ],
        );
        let text = with(
            GRADUATE_CLOUD_SQL,
            "cloud_run_cap = 20",
            "cloud_run_cap = 0",
        );
        assert_issues(
            &text,
            &["graduate.cloud_run_cap: must be greater than 0, found 0"],
        );
        // Four places fit a currency such as CLF.
        let text = with(GRADUATE_STATIC, "ceiling = 20", "ceiling = 1.2345");
        Manifest::from_toml_str(&text).expect("four places are valid");
    }

    #[test]
    fn graduate_amounts_fit_the_billing_account_currency() {
        let whole = graduate_of(GRADUATE_STATIC);
        for currency in ["EUR", "USD", "JPY", "KWD"] {
            assert!(whole.currency_issues(currency).is_empty(), "{currency}");
        }
        // EUR has 2 decimal places, JPY none, KWD 3.
        let cents = graduate_of(&with(GRADUATE_STATIC, "ceiling = 20", "ceiling = 19.99"));
        assert!(cents.currency_issues("EUR").is_empty());
        assert_eq!(
            cents
                .currency_issues("JPY")
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "graduate.ceiling: 19.99 has more decimal places than the billing account currency JPY has (0)"
            ]
        );
        let mils = graduate_of(&with(GRADUATE_STATIC, "ceiling = 20", "ceiling = 19.995"));
        assert!(mils.currency_issues("KWD").is_empty());
        assert_eq!(mils.currency_issues("EUR").len(), 1);
        // The cap is checked too.
        let cap = graduate_of(&with(
            GRADUATE_CLOUD_SQL,
            "cloud_run_cap = 20",
            "cloud_run_cap = 20.5",
        ));
        assert_eq!(
            cap.currency_issues("JPY")
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "graduate.ceiling: 35.5 has more decimal places than the billing account currency JPY has (0)",
                "graduate.cloud_run_cap: 20.5 has more decimal places than the billing account currency JPY has (0)",
            ]
        );
        assert_eq!(
            whole
                .currency_issues("XAU")
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "graduate.ceiling: the billing account currency `XAU` is not an ISO 4217 code with a minor unit"
            ]
        );
        // The load-time limit is the largest minor unit of any currency.
        assert_eq!(minor_units("CLF"), Some(MAX_MINOR_UNITS as u32));
    }

    #[test]
    fn unlink_is_refused_with_a_database_in_the_project() {
        let text = with(
            GRADUATE_CLOUD_SQL,
            "on_ceiling = \"stop\"",
            "on_ceiling = \"unlink\"",
        );
        assert_issues(
            &text,
            &[
                "graduate.on_ceiling: `unlink` is not allowed with a database in the project (`cloud-sql`): unlinking billing puts its data at risk; use `stop` or `alert`",
            ],
        );
        let text = with(
            GRADUATE_FIRESTORE,
            "on_ceiling = \"alert\"",
            "on_ceiling = \"unlink\"",
        );
        assert_issues(
            &text,
            &[
                "graduate.on_ceiling: `unlink` is not allowed with a database in the project (`firestore`): unlinking billing puts its data at risk; use `stop` or `alert`",
            ],
        );
        // Without a database, or with Neon outside the project, unlink is allowed.
        let static_unlink = with(
            GRADUATE_STATIC,
            "ceiling = 20",
            "ceiling = 20\non_ceiling = \"unlink\"",
        );
        assert_eq!(graduate_of(&static_unlink).on_ceiling, OnCeiling::Unlink);
        let neon_unlink = with(
            &text_neon(),
            "on_ceiling = \"stop\"",
            "on_ceiling = \"unlink\"",
        );
        assert_eq!(graduate_of(&neon_unlink).on_ceiling, OnCeiling::Unlink);
        let text = with(
            GRADUATE_STATIC,
            "ceiling = 20",
            "ceiling = 20\non_ceiling = \"halt\"",
        );
        assert_parse_error(
            &text,
            &["unknown variant `halt`", "`alert`, `stop`, `unlink`"],
        );
    }

    /// The Cloud SQL fixture staying on Neon, without the Cloud SQL table.
    fn text_neon() -> String {
        let text = with(
            GRADUATE_CLOUD_SQL,
            "database = \"cloud-sql\"",
            "database = \"neon\"",
        );
        let start = text.find("\n[graduate.cloud_sql]").expect("table");
        text[..start + 1].to_owned()
    }

    #[test]
    fn graduate_instances_cpu_and_memory_are_checked() {
        let base = GRADUATE_CLOUD_SQL;
        let cases: [(&str, &str, &str); 10] = [
            (
                "min_instances = 1",
                "min_instances = 11",
                "graduate.min_instances: must be at most 10, found 11",
            ),
            (
                "max_instances = 10",
                "max_instances = 0",
                "graduate.max_instances: must be between 1 and 100, found 0",
            ),
            (
                "max_instances = 10",
                "max_instances = 101",
                "graduate.max_instances: must be between 1 and 100, found 101",
            ),
            (
                "cpu = 2",
                "cpu = 6",
                "graduate.cpu: 6 is not one of 1, 2, 4 or 8",
            ),
            (
                "memory = \"1Gi\"",
                "memory = \"1GB\"",
                "graduate.memory: `1GB` is not a memory size such as `512Mi` or `2Gi`",
            ),
            (
                "memory = \"1Gi\"",
                "memory = \"256Mi\"",
                "graduate.memory: `256Mi` is below 512Mi, the least with 2 vCPU",
            ),
            (
                "memory = \"1Gi\"",
                "memory = \"9Gi\"",
                "graduate.memory: `9Gi` is above 8Gi, the most with 2 vCPU",
            ),
            (
                "cpu = 2\nmemory = \"1Gi\"",
                "cpu = 4\nmemory = \"1Gi\"",
                "graduate.memory: `1Gi` is below 2Gi, the least with 4 vCPU",
            ),
            (
                "cpu = 2\nmemory = \"1Gi\"",
                "cpu = 8\nmemory = \"2Gi\"",
                "graduate.memory: `2Gi` is below 4Gi, the least with 8 vCPU",
            ),
            (
                "memory = \"1Gi\"",
                "memory = \"99999999Gi\"",
                "graduate.memory: `99999999Gi` is not a memory size such as `512Mi` or `2Gi`",
            ),
        ];
        for (from, to, message) in cases {
            assert_issues(&with(base, from, to), &[message]);
        }
        let text = with(base, "min_instances = 1", "min_instances = 4").replacen(
            "max_instances = 10",
            "max_instances = 3",
            1,
        );
        assert_issues(
            &text,
            &["graduate.min_instances (4) must not exceed graduate.max_instances (3)"],
        );
        for (cpu, memory) in [
            (1, "512Mi"),
            (1, "4Gi"),
            (4, "2Gi"),
            (4, "16Gi"),
            (8, "4Gi"),
            (8, "32Gi"),
        ] {
            let text = with(
                base,
                "cpu = 2\nmemory = \"1Gi\"",
                &format!("cpu = {cpu}\nmemory = \"{memory}\""),
            );
            Manifest::from_toml_str(&text).unwrap_or_else(|err| panic!("{cpu} {memory}: {err}"));
        }
        let zero = with(base, "min_instances = 1", "min_instances = 0");
        assert_eq!(graduate_of(&zero).min_instances, 0);
    }

    #[test]
    fn graduate_database_follows_the_recipe() {
        for (recipe, database, allowed) in [
            ("static", "none", true),
            ("static", "neon", false),
            ("api-neon", "neon", true),
            ("api-neon", "cloud-sql", true),
            ("api-neon", "firestore", false),
            ("api-firestore", "firestore", true),
            ("api-firestore", "cloud-sql", false),
            ("api-postgres-micro", "cloud-sql", true),
            ("api-postgres-micro", "neon", false),
            ("api-postgres-micro", "none", false),
        ] {
            let region = if recipe == "api-postgres-micro" {
                "region = \"us-central1\"\n"
            } else {
                ""
            };
            let text = format!(
                "schema = 1\nname = \"app\"\nrecipe = \"{recipe}\"\n{region}\n[graduate]\nceiling = 10\ndatabase = \"{database}\"\n"
            );
            let result = Manifest::from_toml_str(&text);
            if allowed {
                assert_eq!(
                    result
                        .expect("allowed")
                        .graduate_database()
                        .map(GraduateDatabase::as_str),
                    Some(database)
                );
            } else {
                let supported = GraduateDatabase::supported(
                    serde_json::from_value(serde_json::json!(recipe)).expect("recipe"),
                )
                .iter()
                .map(|database| format!("`{database}`"))
                .collect::<Vec<_>>()
                .join(" or ");
                assert_issues(
                    &text,
                    &[&format!(
                        "graduate.database: `{database}` is not available for recipe `{recipe}` (use {supported})"
                    )],
                );
            }
        }
        // The default per recipe is the first supported database.
        for (recipe, default) in [
            (Recipe::Static, GraduateDatabase::NoDatabase),
            (Recipe::ApiNeon, GraduateDatabase::Neon),
            (Recipe::ApiFirestore, GraduateDatabase::Firestore),
            (Recipe::ApiPostgresMicro, GraduateDatabase::CloudSql),
        ] {
            assert_eq!(GraduateDatabase::supported(recipe)[0], default);
        }
        let text = with(
            GRADUATE_CLOUD_SQL,
            "database = \"cloud-sql\"",
            "database = \"mysql\"",
        );
        assert_parse_error(
            &text,
            &[
                "unknown variant `mysql`",
                "`none`, `neon`, `firestore`, `cloud-sql`",
            ],
        );
    }

    #[test]
    fn firestore_collections_are_top_level_ids() {
        let base = GRADUATE_FIRESTORE;
        let field = "firestore_collections = [\"notes\", \"users\"]";
        for (ids, message) in [
            (
                "[\"\"]",
                "graduate.firestore_collections: `` must not be empty",
            ),
            (
                "[\"notes/n1/comments\"]",
                "graduate.firestore_collections: `notes/n1/comments` must be a top-level collection ID without '/'",
            ),
            (
                "[\"..\"]",
                "graduate.firestore_collections: `..` must not be '.' or '..'",
            ),
            (
                "[\"__meta__\"]",
                "graduate.firestore_collections: `__meta__` is reserved by Firestore (`__…__`)",
            ),
            (
                "[\"notes\", \"notes\"]",
                "graduate.firestore_collections: `notes` is listed more than once",
            ),
        ] {
            assert_issues(
                &with(base, field, &format!("firestore_collections = {ids}")),
                &[message],
            );
        }
        let long = "c".repeat(MAX_COLLECTION_ID_BYTES + 1);
        assert_issues(
            &with(
                base,
                field,
                &format!("firestore_collections = [\"{long}\"]"),
            ),
            &[&format!(
                "graduate.firestore_collections: `{long}` is longer than 1500 bytes"
            )],
        );
        // Format only: whether the list is required depends on the source project, which the
        // plan reads.
        let without = with(base, &format!("{field}\n"), "");
        assert!(graduate_of(&without).firestore_collections.is_empty());
        let text = with(
            GRADUATE_STATIC,
            "ceiling = 20",
            "ceiling = 20\nfirestore_collections = [\"notes\"]",
        );
        assert_issues(
            &text,
            &[
                "graduate.firestore_collections: only used with database = \"firestore\", the database is `none`",
            ],
        );
    }

    #[test]
    fn maintenance_allow_entries_are_a_method_and_a_safe_path() {
        for entry in [
            "POST /api/search",
            "POST /api/query/*",
            "PUT /",
            "PATCH /*",
            "DELETE /a/b/",
            "POST /v1/search.json",
            "POST /~user/a_b-c",
        ] {
            assert_eq!(maintenance_allow_problem(entry), None, "{entry}");
        }
        for (entry, reason) in [
            (
                "POST",
                "must be a method and a path, such as `POST /api/search`",
            ),
            (
                "post /api",
                "must start with POST, PUT, PATCH or DELETE (upper case) and one space",
            ),
            (
                "TRACE /api",
                "must start with POST, PUT, PATCH or DELETE (upper case) and one space",
            ),
            (
                "GET /api",
                "names a method that always reaches the app in maintenance mode",
            ),
            (
                "OPTIONS /api",
                "names a method that always reaches the app in maintenance mode",
            ),
            ("POST api/search", "needs a path starting with '/'"),
            ("POST  /api", "needs a path starting with '/'"),
            ("POST /api*", "may use '*' only as a final `/*`"),
            (
                "POST /a*/b",
                "may contain only letters, digits, '.', '_', '~', '-', '/' and a final `/*`",
            ),
            (
                "POST /api/%2e%2e",
                "may contain only letters, digits, '.', '_', '~', '-', '/' and a final `/*`",
            ),
            (
                "POST /api/$uri",
                "may contain only letters, digits, '.', '_', '~', '-', '/' and a final `/*`",
            ),
            (
                "POST /api;",
                "may contain only letters, digits, '.', '_', '~', '-', '/' and a final `/*`",
            ),
            (
                "POST /api search",
                "may contain only letters, digits, '.', '_', '~', '-', '/' and a final `/*`",
            ),
            (
                "POST /a?b=1",
                "may contain only letters, digits, '.', '_', '~', '-', '/' and a final `/*`",
            ),
            ("POST //", "must not contain '//'"),
            ("POST //*", "must not contain '//'"),
            ("POST /a//b", "must not contain '//'"),
            ("POST /a/../b", "must not contain '.' or '..' segments"),
            ("POST /./*", "must not contain '.' or '..' segments"),
        ] {
            assert_eq!(maintenance_allow_problem(entry), Some(reason), "{entry}");
        }
        let text = with(
            GRADUATE_CLOUD_SQL,
            "maintenance_allow = [\"POST /api/search\", \"POST /api/query/*\"]",
            "maintenance_allow = [\"POST /api/search\", \"POST /api/$host\"]",
        );
        assert_issues(
            &text,
            &[
                "graduate.maintenance_allow[1]: `POST /api/$host` may contain only letters, digits, '.', '_', '~', '-', '/' and a final `/*`",
            ],
        );
    }

    #[test]
    fn json_schema_carries_the_maintenance_allow_pattern() {
        // The schema pattern is looser than the check only about '.' and '..' segments.
        let pattern = MAINTENANCE_ALLOW_PATTERN;
        assert!(
            pattern.starts_with("^(POST|PUT|PATCH|DELETE) "),
            "{pattern}"
        );
        let schema = json_schema();
        assert_eq!(
            schema.as_value()["$defs"]["Graduate"]["properties"]["maintenance_allow"]["items"]["pattern"],
            pattern
        );
    }

    #[test]
    fn maintenance_page_is_a_repository_path_of_at_most_64_kib() {
        let field = "maintenance_page = \"maintenance.html\"";
        for (path, reason) in [
            ("/srv/page.html", "it is absolute"),
            ("../page.html", "'..' leaves the repository"),
            ("", "it is empty"),
        ] {
            assert_issues(
                &with(
                    GRADUATE_CLOUD_SQL,
                    field,
                    &format!("maintenance_page = \"{path}\""),
                ),
                &[&format!(
                    "graduate.maintenance_page: `{path}` must be a relative path inside the repository ({reason})"
                )],
            );
        }
        assert_eq!(maintenance_page_problem(b"<h1>Back soon</h1>"), None);
        assert_eq!(
            maintenance_page_problem(&vec![b'a'; MAINTENANCE_PAGE_MAX_BYTES]),
            None
        );
        assert_eq!(
            maintenance_page_problem(&vec![b'a'; MAINTENANCE_PAGE_MAX_BYTES + 1]).as_deref(),
            Some("is 65537 bytes, more than the 65536 bytes (64 KiB) Secret Manager stores")
        );
        assert_eq!(
            maintenance_page_problem(&[0xff, 0xfe]).as_deref(),
            Some("is not UTF-8 text")
        );
    }

    #[test]
    fn graduate_domain_and_cloud_sql_table_are_checked() {
        let text = with(
            GRADUATE_CLOUD_SQL,
            "domain = \"todo.example.com\"",
            "domain = \"Todo.example.com\"",
        );
        assert_issues(
            &text,
            &[
                "graduate.domain: `Todo.example.com` is not a lowercase DNS host name such as `example.com`",
            ],
        );
        let text = with(GRADUATE_CLOUD_SQL, "disk_gb = 20", "disk_gb = 9");
        assert_issues(
            &text,
            &["graduate.cloud_sql.disk_gb: must be at least 10, found 9"],
        );
        let text = with(
            GRADUATE_CLOUD_SQL,
            "database = \"cloud-sql\"",
            "database = \"neon\"",
        );
        assert_issues(
            &text,
            &[
                "graduate.cloud_sql: the [graduate.cloud_sql] table is only used with database = \"cloud-sql\", the database is `neon`",
            ],
        );
        let text = with(
            GRADUATE_CLOUD_SQL,
            "tier = \"db-g1-small\"",
            "tier = \"db-custom-1-3840\"",
        );
        assert_parse_error(
            &text,
            &[
                "unknown variant `db-custom-1-3840`",
                "expected `db-f1-micro` or `db-g1-small`",
            ],
        );
        let text = with(GRADUATE_CLOUD_SQL, "disk = \"ssd\"", "disk = \"nvme\"");
        assert_parse_error(
            &text,
            &["unknown variant `nvme`", "expected `hdd` or `ssd`"],
        );
        let text = with(
            GRADUATE_CLOUD_SQL,
            "backups = false",
            "backups = false\nstorage_auto_resize = true",
        );
        assert_parse_error(&text, &["unknown field `storage_auto_resize`"]);
        let text = with(
            GRADUATE_STATIC,
            "ceiling = 20",
            "ceiling = 20\nmin_instance = 1",
        );
        assert_parse_error(&text, &["unknown field `min_instance`", "min_instances"]);
    }

    #[test]
    fn run_settings_with_graduate() {
        // [run].min_instances must stay 0: the graduated minimum is set on the service.
        let text = with(
            GRADUATE_CLOUD_SQL,
            "port = 8080",
            "port = 8080\nmin_instances = 1",
        );
        assert_issues(
            &text,
            &[
                "run.min_instances: must be 0 with [graduate], found 1; graduate.min_instances sets the minimum instances of a graduated app",
            ],
        );
        // [run].cpu, memory and max_instances are ignored, with a warning when set.
        let text = with(
            GRADUATE_CLOUD_SQL,
            "port = 8080",
            "port = 8080\ncpu = 2\nmemory = \"1Gi\"\nmax_instances = 5",
        );
        let manifest = Manifest::from_toml_str(&text).expect("valid");
        assert_eq!(
            manifest
                .warnings()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "run.cpu: ignored with [graduate]; graduate.cpu sets it",
                "run.memory: ignored with [graduate]; graduate.memory sets it",
                "run.max_instances: ignored with [graduate]; graduate.max_instances sets it",
            ]
        );
        assert!(
            Manifest::from_toml_str(GRADUATE_CLOUD_SQL)
                .expect("valid")
                .warnings()
                .is_empty()
        );
        // Without [graduate] the same [run] settings are plain settings.
        let plain = with(STATIC_EXAMPLE, "cpu = 1", "cpu = 2");
        assert!(
            Manifest::from_toml_str(&plain)
                .expect("valid")
                .warnings()
                .is_empty()
        );
        // A cap with `alert` is not used.
        let text = with(
            GRADUATE_CLOUD_SQL,
            "on_ceiling = \"stop\"",
            "on_ceiling = \"alert\"",
        );
        assert_eq!(
            Manifest::from_toml_str(&text)
                .expect("valid")
                .warnings()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "graduate.cloud_run_cap: not used with on_ceiling = \"alert\", which sets no spend cap"
            ]
        );
    }

    #[test]
    fn graduate_issues_are_reported_together() {
        let text = with(GRADUATE_CLOUD_SQL, "cpu = 2", "cpu = 3")
            .replacen("ceiling = 35.5", "ceiling = 0", 1)
            .replacen("disk_gb = 20", "disk_gb = 1", 1);
        assert_issues(
            &text,
            &[
                "graduate.ceiling: must be greater than 0, found 0",
                "graduate.cpu: 3 is not one of 1, 2, 4 or 8",
                "graduate.cloud_sql.disk_gb: must be at least 10, found 1",
            ],
        );
    }

    #[test]
    fn json_schema_describes_the_graduate_table() {
        let schema = json_schema();
        let value = schema.as_value();
        let graduate = &value["$defs"]["Graduate"];
        assert_eq!(graduate["additionalProperties"], false);
        assert_eq!(graduate["required"], serde_json::json!(["ceiling"]));
        let properties = &graduate["properties"];
        assert_eq!(properties["ceiling"]["exclusiveMinimum"], 0);
        assert_eq!(properties["on_ceiling"]["default"], "stop");
        assert_eq!(properties["cloud_run_cap"]["default"], "auto");
        assert_eq!(properties["min_instances"]["default"], 1);
        assert_eq!(properties["min_instances"]["maximum"], 10);
        assert_eq!(properties["max_instances"]["default"], 10);
        assert_eq!(properties["max_instances"]["maximum"], 100);
        assert_eq!(properties["cpu"]["enum"], serde_json::json!([1, 2, 4, 8]));
        assert_eq!(properties["memory"]["default"], "512Mi");
        let cloud_sql = &value["$defs"]["GraduateCloudSql"]["properties"];
        assert_eq!(cloud_sql["disk_gb"]["minimum"], 10);
        assert_eq!(cloud_sql["deletion_protection"]["default"], true);
    }
}
