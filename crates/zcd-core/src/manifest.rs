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

use crate::ports::ProjectId;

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
}
