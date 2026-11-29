//! Dockerfile generation for `zcd deploy`.
//!
//! [`plan_dockerize`] decides, reading only, how an app image is built:
//! * the manifest's `build.dockerfile` exists → [`Dockerize::Existing`]: it is built as is and
//!   never rewritten;
//! * it is missing → the stack is detected ([`crate::detect`]) and the files to create are
//!   rendered from the templates embedded in this binary ([`Dockerize::Generate`]). Companion
//!   files that already exist (`.dockerignore`, the nginx config) are kept, never overwritten.
//!
//! The caller turns [`Generated::proposals`] into a change plan
//! ([`crate::changes::plan_repo_changes`], then `zcd apply`), where every file is a
//! [`Proposed::Create`]: applying it re-checks that the file is still missing.
//!
//! Templates (repository `templates/`, embedded with `include_str!`):
//! * `dockerfiles/static.Dockerfile`: nginx image, site directory, `ARG ZCD_BUILD_DATE`;
//! * `nginx/static.conf`: route prefix rewrite, cache headers;
//! * `dockerfiles/{node,python,go}.Dockerfile`: app images that listen on `$PORT` (8080 unless
//!   Cloud Run sets it) as an unprivileged user, with `ARG ZCD_BUILD_DATE`;
//! * `dockerignore/default.dockerignore`: keeps `.git`, `.env*`, keys and credentials out.
//!
//! The server stacks never guess how an app starts. zcd generates a Dockerfile only when the
//! start command is explicit, and refuses with [`DockerizeError::Unsupported`] otherwise:
//! * node: the lockfile picks npm (`package-lock.json`, `npm-shrinkwrap.json`, or none: `npm
//!   install`), pnpm (`pnpm-lock.yaml`) or Yarn 1 (`yarn.lock`); the `build` script runs if
//!   there is one; the app starts with `[run].command`, else `npm start` when `scripts.start`
//!   exists. Workspaces, Yarn 2+, bun and a `packageManager` that contradicts the lockfile are
//!   refused;
//! * python: pip installs `requirements.txt`, else the project (`pyproject.toml` with `[project]`
//!   or `[build-system]`, or `setup.py`); the start command is `[run].command`, else the
//!   `web:` line of a `Procfile`;
//! * go: `go build` of `[build].main_package`, else of the module root when its `main.go` is
//!   `package main`; the binary runs as `app`, or `[run].command` starts it.

use crate::changes::{ChangeError, Proposed, RepoError, RepoFiles, RepoPath, protected_paths};
use crate::detect::{self, DetectError, Detection, Stack, in_context, is_file};
use crate::manifest::{DEFAULT_PORT, Manifest, Recipe};

/// `templates/dockerfiles/static.Dockerfile`.
pub const STATIC_DOCKERFILE_TEMPLATE: &str =
    include_str!("../../../templates/dockerfiles/static.Dockerfile");
/// `templates/nginx/static.conf`.
pub const STATIC_NGINX_TEMPLATE: &str = include_str!("../../../templates/nginx/static.conf");
/// `templates/dockerfiles/node.Dockerfile`.
pub const NODE_DOCKERFILE_TEMPLATE: &str =
    include_str!("../../../templates/dockerfiles/node.Dockerfile");
/// `templates/dockerfiles/python.Dockerfile`.
pub const PYTHON_DOCKERFILE_TEMPLATE: &str =
    include_str!("../../../templates/dockerfiles/python.Dockerfile");
/// `templates/dockerfiles/go.Dockerfile`.
pub const GO_DOCKERFILE_TEMPLATE: &str =
    include_str!("../../../templates/dockerfiles/go.Dockerfile");
/// `templates/dockerignore/default.dockerignore`.
pub const DOCKERIGNORE_TEMPLATE: &str =
    include_str!("../../../templates/dockerignore/default.dockerignore");

/// Rules put first in the `.dockerignore` of a static site served from the build context root
/// (`site_dir` `.`): nginx serves that directory as it is, so every hidden file and directory
/// stays out of the image, except `.well-known`. The default rules come after them, and the last
/// matching rule wins, so secrets inside `.well-known` are still excluded.
const STATIC_ROOT_DOCKERIGNORE: &str = "\
# The site is the build context root: nothing hidden goes into the image except .well-known
# (the rules after these still exclude secrets inside it: the last matching rule wins).
**/.*
!.well-known

";

/// Name of the generated nginx config at the build context root.
pub const STATIC_NGINX_FILE: &str = "zcd-nginx.conf";
/// Port nginx listens on in the static image; the preview overlay proxies to it. It is
/// the `[run].port` default of the `static` recipe.
pub const STATIC_PORT: u16 = crate::manifest::STATIC_DEFAULT_PORT;
/// `$PORT` default of the node, python and go images (Cloud Run sets `PORT` to the service's
/// port; the local check before a deploy does not).
pub const SERVER_PORT: u16 = DEFAULT_PORT;

/// Dockerfile spellings looked for at the context root when `build.dockerfile` is missing.
const OTHER_DOCKERFILES: [&str; 5] = [
    "Dockerfile",
    "dockerfile",
    "DockerFile",
    "Containerfile",
    "containerfile",
];

/// How the app image is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dockerize {
    /// `build.dockerfile` exists: build it unchanged.
    Existing { dockerfile: RepoPath },
    /// No Dockerfile: create these files first.
    Generate(Generated),
}

/// Files zcd would create for a repository without a Dockerfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generated {
    pub detection: Detection,
    /// The Dockerfile to create (`build.dockerfile`), also listed in `files`.
    pub dockerfile: RepoPath,
    /// Files to create, sorted by path; none of them exists.
    pub files: Vec<GeneratedFile>,
    /// Companion files that exist and are used as they are.
    pub kept: Vec<RepoPath>,
    /// Port the generated image listens on (`[run].port` must match).
    pub port: u16,
    /// Warnings to show next to the plan.
    pub notes: Vec<String>,
}

/// One file to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedFile {
    pub path: RepoPath,
    pub content: String,
}

impl Generated {
    /// Change-plan proposals, one [`Proposed::Create`] per file.
    pub fn proposals(&self) -> Vec<Proposed> {
        self.files
            .iter()
            .map(|file| Proposed::Create {
                path: file.path.clone(),
                content: file.content.clone(),
            })
            .collect()
    }
}

/// Why zcd cannot build the app image.
#[derive(Debug, thiserror::Error)]
pub enum DockerizeError {
    #[error(transparent)]
    Detect(#[from] DetectError),
    /// The stack is known, but how to install or start this app is not explicit.
    #[error("cannot generate a Dockerfile for the {stack} app in `{context}`: {reason}")]
    Unsupported {
        stack: Stack,
        context: String,
        reason: String,
    },
    #[error(
        "`{found}` exists but zcd.toml [build].dockerfile is `{expected}`; set [build].dockerfile \
         = \"{found}\" (zcd never adds a second Dockerfile)"
    )]
    OtherDockerfile { expected: RepoPath, found: RepoPath },
    #[error("zcd.toml [build].dockerfile: {0}")]
    InvalidDockerfile(#[source] ChangeError),
    #[error(transparent)]
    Repo(#[from] RepoError),
}

/// Decides between the existing Dockerfile and generated files. Reads only.
pub fn plan_dockerize(
    repo: &dyn RepoFiles,
    manifest: &Manifest,
) -> Result<Dockerize, DockerizeError> {
    let dockerfile = protected_paths(manifest)
        .map_err(DockerizeError::InvalidDockerfile)?
        .swap_remove(0);
    if is_file(repo, &dockerfile)? {
        return Ok(Dockerize::Existing { dockerfile });
    }
    let context = manifest.build.context.as_str();
    for name in OTHER_DOCKERFILES {
        let found = in_context(context, name)?;
        if found != dockerfile && is_file(repo, &found)? {
            return Err(DockerizeError::OtherDockerfile {
                expected: dockerfile,
                found,
            });
        }
    }

    let detection = detect::detect(repo, context)?;
    let stack = detection.stack;
    let mut notes = Vec::new();
    if stack != Stack::Static && manifest.recipe == Recipe::Static {
        notes.push(format!(
            "zcd.toml has recipe = \"static\", which serves files with nginx, but the repository \
             is a {stack} app; set one of the api-* recipes"
        ));
    }
    let mut companions = Vec::new();
    // A static site at the context root: its hidden files would be served.
    let static_root = stack == Stack::Static && detection.site_dir.as_deref().unwrap_or(".") == ".";
    let (content, port) = match stack {
        Stack::Static => {
            if manifest.recipe != Recipe::Static {
                notes.push(format!(
                    "zcd.toml has recipe = \"{}\", but the repository looks like a static site; \
                     the generated image serves files with nginx",
                    manifest.recipe
                ));
            }
            if manifest.run.command.is_some() {
                notes.push(
                    "zcd.toml [run].command is not used: nginx serves the static site".into(),
                );
            }
            let route_path = manifest.route.as_ref().map(|route| route.path.as_str());
            companions.push((
                in_context(context, STATIC_NGINX_FILE)?,
                render_static_nginx(route_path),
            ));
            // detect() always names the site directory of a static site.
            let site_dir = detection.site_dir.as_deref().unwrap_or(".");
            (render_static_dockerfile(site_dir), STATIC_PORT)
        }
        Stack::Node => (
            node_dockerfile(repo, manifest, context, &mut notes)?,
            SERVER_PORT,
        ),
        Stack::Python => (
            python_dockerfile(repo, manifest, context, &mut notes)?,
            SERVER_PORT,
        ),
        Stack::Go => (go_dockerfile(repo, manifest, context)?, SERVER_PORT),
    };
    if stack != Stack::Go && manifest.build.main_package.is_some() {
        notes.push(format!(
            "zcd.toml [build].main_package is not used: it applies to Go apps, this is a {stack} \
             {}",
            if stack == Stack::Static {
                "site"
            } else {
                "app"
            }
        ));
    }
    if manifest.port() != port {
        notes.push(format!(
            "the generated image listens on port {port}; set [run] port = {port} in zcd.toml \
             (now {})",
            manifest.port()
        ));
    }
    let mut wanted = vec![(dockerfile.clone(), content)];
    wanted.extend(companions);
    wanted.push((
        in_context(context, ".dockerignore")?,
        render_dockerignore(static_root),
    ));
    let mut files = Vec::new();
    let mut kept = Vec::new();
    for (path, content) in wanted {
        if is_file(repo, &path)? {
            notes.push(format!(
                "`{path}` exists and is used as it is (zcd never overwrites it)"
            ));
            kept.push(path);
        } else {
            files.push(GeneratedFile { path, content });
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Dockerize::Generate(Generated {
        detection,
        dockerfile,
        files,
        kept,
        port,
        notes,
    }))
}

/// The `.dockerignore` zcd generates. `static_root`: a static site served from the build
/// context root, which also leaves out every hidden file except `.well-known`, before the
/// default rules.
pub fn render_dockerignore(static_root: bool) -> String {
    if !static_root {
        return DOCKERIGNORE_TEMPLATE.to_owned();
    }
    // After the header comment, before the first rule section.
    let at = DOCKERIGNORE_TEMPLATE
        .find("\n\n# ")
        .map_or(0, |blank| blank + 2);
    let mut out =
        String::with_capacity(DOCKERIGNORE_TEMPLATE.len() + STATIC_ROOT_DOCKERIGNORE.len());
    out.push_str(&DOCKERIGNORE_TEMPLATE[..at]);
    out.push_str(STATIC_ROOT_DOCKERIGNORE);
    out.push_str(&DOCKERIGNORE_TEMPLATE[at..]);
    out
}

/// The static Dockerfile for `site_dir` (relative to the build context, `.` = its root).
pub fn render_static_dockerfile(site_dir: &str) -> String {
    STATIC_DOCKERFILE_TEMPLATE
        .replace("{{site_dir}}", site_dir)
        .replace("{{nginx_conf}}", STATIC_NGINX_FILE)
}

/// The static nginx config for a route prefix such as `/blog`. Without a route (or with `/`)
/// the prefix lines are dropped and the site is served at the root.
pub fn render_static_nginx(route_path: Option<&str>) -> String {
    let prefix = route_path.filter(|path| *path != "/").unwrap_or("");
    let pattern = regex_escape(prefix);
    let mut out = String::with_capacity(STATIC_NGINX_TEMPLATE.len());
    let mut previous_blank = false;
    for line in STATIC_NGINX_TEMPLATE.lines() {
        if prefix.is_empty() && line.contains("{{prefix_re}}") {
            continue;
        }
        let blank = line.trim().is_empty();
        if blank && previous_blank {
            continue;
        }
        previous_blank = blank;
        out.push_str(
            &line
                .replace("{{prefix_re}}", &pattern)
                .replace("{{prefix}}", prefix),
        );
        out.push('\n');
    }
    out
}

/// Escapes PCRE metacharacters (a route path may contain `.`).
fn regex_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if "\\.^$|?*+()[]{}".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Lockfiles that name a node package manager zcd supports, in the order checked.
const NODE_LOCKFILES: [(&str, &str); 4] = [
    ("npm", "package-lock.json"),
    ("npm", "npm-shrinkwrap.json"),
    ("pnpm", "pnpm-lock.yaml"),
    ("yarn", "yarn.lock"),
];
/// Lockfiles of package managers the node template does not support.
const OTHER_NODE_LOCKFILES: [&str; 2] = ["bun.lock", "bun.lockb"];
/// Lockfiles of Python tools that pip ignores (it installs from `pyproject.toml`).
const PYTHON_TOOL_LOCKFILES: [&str; 3] = ["uv.lock", "poetry.lock", "pdm.lock"];

fn unsupported(stack: Stack, context: &str, reason: impl Into<String>) -> DockerizeError {
    DockerizeError::Unsupported {
        stack,
        context: context.to_owned(),
        reason: reason.into(),
    }
}

/// Text of `context/name`, `None` when it is missing or not a regular file.
fn read_text(
    repo: &dyn RepoFiles,
    context: &str,
    name: &str,
) -> Result<Option<String>, DockerizeError> {
    match repo.read(&in_context(context, name)?) {
        Ok(bytes) => Ok(bytes.map(|bytes| String::from_utf8_lossy(&bytes).into_owned())),
        Err(RepoError::NotAFile { .. }) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// Fills the `{{key}}` placeholders of `template`. A line holding a placeholder whose value is
/// `None` is left out.
fn render(template: &str, values: &[(&str, Option<&str>)]) -> String {
    let mut out = String::with_capacity(template.len());
    'lines: for line in template.lines() {
        let mut line = line.to_owned();
        for (key, value) in values {
            let placeholder = format!("{{{{{key}}}}}");
            if line.contains(&placeholder) {
                let Some(value) = value else {
                    continue 'lines;
                };
                line = line.replace(&placeholder, value);
            }
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// `CMD` arguments in exec form, e.g. `["npm", "start"]`.
fn exec_form(args: &[&str]) -> String {
    let quoted: Vec<String> = args
        .iter()
        .map(|arg| serde_json::Value::from(*arg).to_string())
        .collect();
    format!("[{}]", quoted.join(", "))
}

/// The Dockerfile of a node app (see the module docs for the rules).
fn node_dockerfile(
    repo: &dyn RepoFiles,
    manifest: &Manifest,
    context: &str,
    notes: &mut Vec<String>,
) -> Result<String, DockerizeError> {
    let refuse = |reason: String| unsupported(Stack::Node, context, reason);
    let text = read_text(repo, context, "package.json")?.unwrap_or_default();
    let package: serde_json::Value = serde_json::from_str(&text)
        .map_err(|err| refuse(format!("package.json is not valid JSON ({err})")))?;
    if package.get("workspaces").is_some() {
        return Err(refuse(
            "package.json declares workspaces (a monorepo); add a Dockerfile that builds the app"
                .into(),
        ));
    }
    for name in OTHER_NODE_LOCKFILES {
        if is_file(repo, &in_context(context, name)?)? {
            return Err(refuse(format!(
                "found {name}: zcd generates Dockerfiles for npm, pnpm and Yarn 1 only; add a \
                 Dockerfile"
            )));
        }
    }
    let mut lockfiles: Vec<&str> = Vec::new();
    let mut manager: Option<&str> = None;
    for (name, file) in NODE_LOCKFILES {
        if !is_file(repo, &in_context(context, file)?)? {
            continue;
        }
        if manager.is_some_and(|found| found != name) {
            return Err(refuse(format!(
                "lockfiles of more than one package manager ({}, {file}); keep the one you use \
                 or add a Dockerfile",
                lockfiles.join(", ")
            )));
        }
        manager = Some(name);
        lockfiles.push(file);
    }
    // `packageManager` is "<name>@<version>", e.g. "pnpm@9.12.0".
    let declared = package
        .get("packageManager")
        .and_then(serde_json::Value::as_str)
        .map(|value| value.split_once('@').unwrap_or((value, "")));
    if let Some((name, version)) = declared {
        if !["npm", "pnpm", "yarn"].contains(&name) {
            return Err(refuse(format!(
                "package.json names packageManager `{name}`; zcd generates Dockerfiles for npm, \
                 pnpm and Yarn 1 only; add a Dockerfile"
            )));
        }
        match manager {
            Some(found) if found != name => {
                return Err(refuse(format!(
                    "package.json names packageManager `{name}`, but the lockfile is {}; make \
                     them agree or add a Dockerfile",
                    lockfiles.join(", ")
                )));
            }
            None if name != "npm" => {
                return Err(refuse(format!(
                    "package.json names packageManager `{name}`, but there is no lockfile of it; \
                     commit the lockfile or add a Dockerfile"
                )));
            }
            _ => {}
        }
        let major = version
            .split('.')
            .next()
            .and_then(|n| n.parse::<u32>().ok());
        if name == "yarn" && major.is_some_and(|major| major >= 2) {
            return Err(refuse(format!(
                "package.json names Yarn {version}; zcd generates Dockerfiles for Yarn 1 only \
                 (Yarn 2+ may use Plug'n'Play); add a Dockerfile"
            )));
        }
    }
    if manager == Some("yarn") && is_file(repo, &in_context(context, ".yarnrc.yml")?)? {
        return Err(refuse(
            ".yarnrc.yml means Yarn 2+; zcd generates Dockerfiles for Yarn 1 only (Yarn 2+ may \
             use Plug'n'Play); add a Dockerfile"
                .into(),
        ));
    }
    let mut copied = vec!["package.json"];
    copied.extend(&lockfiles);
    let (setup, install, run, prune) = match manager {
        Some("pnpm") => {
            if let Some(workspace) = read_text(repo, context, "pnpm-workspace.yaml")? {
                if workspace.lines().any(|line| line.starts_with("packages:")) {
                    return Err(refuse(
                        "pnpm-workspace.yaml lists packages (a monorepo); add a Dockerfile that \
                         builds the app"
                            .into(),
                    ));
                }
                // pnpm reads its settings (allowed build scripts and so on) from it.
                copied.push("pnpm-workspace.yaml");
            }
            (
                Some("ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0\nRUN corepack enable pnpm"),
                "pnpm install --frozen-lockfile",
                "pnpm run",
                "pnpm prune --prod",
            )
        }
        Some("yarn") => (
            Some("ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0\nRUN corepack enable yarn"),
            "yarn install --frozen-lockfile",
            "yarn run",
            "yarn install --frozen-lockfile --production --ignore-scripts --prefer-offline",
        ),
        Some(_) => (None, "npm ci", "npm run", "npm prune --omit=dev"),
        None => {
            notes.push(
                "package.json has no lockfile: `npm install` resolves the newest matching \
                 versions on every build; commit package-lock.json to pin them"
                    .into(),
            );
            (None, "npm install", "npm run", "npm prune --omit=dev")
        }
    };
    let script = |name: &str| {
        package
            .get("scripts")
            .and_then(|scripts| scripts.get(name))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|script| !script.trim().is_empty())
    };
    let build = script("build").then(|| format!("{run} build"));
    let command = match &manifest.run.command {
        Some(command) => exec_form(&["/bin/sh", "-c", command]),
        None if script("start") => exec_form(&["npm", "start"]),
        None => {
            return Err(refuse(
                "package.json has no `start` script; add one (for example \"start\": \"node \
                 server.js\"), set [run].command in zcd.toml, or add a Dockerfile"
                    .into(),
            ));
        }
    };
    Ok(render(
        NODE_DOCKERFILE_TEMPLATE,
        &[
            ("setup", setup),
            ("manifests", Some(&copied.join(" "))),
            ("install", Some(install)),
            ("build", build.as_deref()),
            ("prune", Some(prune)),
            ("command", Some(&command)),
        ],
    ))
}

/// The Dockerfile of a python app (see the module docs for the rules).
fn python_dockerfile(
    repo: &dyn RepoFiles,
    manifest: &Manifest,
    context: &str,
    notes: &mut Vec<String>,
) -> Result<String, DockerizeError> {
    let refuse = |reason: String| unsupported(Stack::Python, context, reason);
    let install = if is_file(repo, &in_context(context, "requirements.txt")?)? {
        "COPY requirements.txt ./\nRUN pip install -r requirements.txt\nCOPY . ."
    } else if let Some(text) = read_text(repo, context, "pyproject.toml")? {
        let table: toml::Table = toml::from_str(&text)
            .map_err(|err| refuse(format!("pyproject.toml is not valid TOML ({err})")))?;
        if !table.contains_key("project") && !table.contains_key("build-system") {
            return Err(refuse(
                "pyproject.toml has neither [project] nor [build-system], so pip cannot install \
                 the app's dependencies from it; add requirements.txt or a Dockerfile"
                    .into(),
            ));
        }
        for lockfile in PYTHON_TOOL_LOCKFILES {
            if is_file(repo, &in_context(context, lockfile)?)? {
                notes.push(format!(
                    "{lockfile} is not used: pip installs the dependencies declared in \
                     pyproject.toml, so versions may differ; export a requirements.txt to pin \
                     them"
                ));
            }
        }
        "COPY . .\nRUN pip install ."
    } else if is_file(repo, &in_context(context, "setup.py")?)? {
        "COPY . .\nRUN pip install ."
    } else {
        return Err(refuse(
            "only a Pipfile declares the dependencies; export them with `pipenv requirements > \
             requirements.txt`, or add a Dockerfile"
                .into(),
        ));
    };
    let procfile = match read_text(repo, context, "Procfile")? {
        Some(text) => procfile_web(&text).map_err(|reason| refuse(reason.into()))?,
        None => None,
    };
    let command = match (&manifest.run.command, procfile) {
        (Some(command), procfile) => {
            if procfile.is_some() {
                notes
                    .push("the Procfile `web:` line is not used: zcd.toml [run].command is".into());
            }
            command.clone()
        }
        (None, Some(web)) => web,
        (None, None) => {
            return Err(refuse(
                "zcd does not guess how a Python app starts; set [run].command in zcd.toml (for \
                 example \"gunicorn --bind :$PORT app:app\") or add a Procfile with a `web:` \
                 line, or add a Dockerfile"
                    .into(),
            ));
        }
    };
    // bash, not the image's sh (dash): bash replaces itself with the last command, so the app
    // is PID 1 and gets the SIGTERM Cloud Run sends before it stops an instance.
    Ok(render(
        PYTHON_DOCKERFILE_TEMPLATE,
        &[
            ("install", Some(install)),
            ("command", Some(&exec_form(&["/bin/bash", "-c", &command]))),
        ],
    ))
}

/// The command of the `web:` process of a Procfile, `None` without one. The error is a refusal
/// reason.
fn procfile_web(text: &str) -> Result<Option<String>, &'static str> {
    let mut web = None;
    for line in text.lines() {
        let Some((process, command)) = line.split_once(':') else {
            continue;
        };
        if process.trim() != "web" {
            continue;
        }
        let command = command.trim();
        if command.is_empty() {
            return Err("the Procfile `web:` line has no command");
        }
        if web.replace(command.to_owned()).is_some() {
            return Err("the Procfile has more than one `web:` line");
        }
    }
    Ok(web)
}

/// The Dockerfile of a go app (see the module docs for the rules).
fn go_dockerfile(
    repo: &dyn RepoFiles,
    manifest: &Manifest,
    context: &str,
) -> Result<String, DockerizeError> {
    let package = match &manifest.build.main_package {
        Some(package) => {
            let trimmed = package.trim_start_matches("./").trim_end_matches('/');
            if trimmed.is_empty() || trimmed == "." {
                ".".to_owned()
            } else {
                format!("./{trimmed}")
            }
        }
        None => {
            let main = read_text(repo, context, "main.go")?;
            if !main.as_deref().is_some_and(declares_package_main) {
                return Err(unsupported(
                    Stack::Go,
                    context,
                    "the module root has no main.go with `package main`; set \
                     [build].main_package in zcd.toml (for example \"./cmd/server\"), or add a \
                     Dockerfile",
                ));
            }
            ".".to_owned()
        }
    };
    let command = match &manifest.run.command {
        Some(command) => exec_form(&["/bin/sh", "-c", command]),
        None => exec_form(&["app"]),
    };
    Ok(render(
        GO_DOCKERFILE_TEMPLATE,
        &[("package", Some(&package)), ("command", Some(&command))],
    ))
}

/// `true` if the Go source's package clause is `package main` (comments before it are skipped).
fn declares_package_main(source: &str) -> bool {
    let mut in_block = false;
    for line in source.lines() {
        let mut rest = line.trim();
        loop {
            if in_block {
                match rest.find("*/") {
                    Some(end) => {
                        in_block = false;
                        rest = rest[end + 2..].trim_start();
                    }
                    None => break,
                }
            } else if let Some(after) = rest.strip_prefix("/*") {
                in_block = true;
                rest = after;
            } else {
                break;
            }
        }
        if in_block || rest.is_empty() || rest.starts_with("//") {
            continue;
        }
        let mut words = rest.split_whitespace();
        return words.next() == Some("package")
            && words
                .next()
                .is_some_and(|name| name == "main" || name.starts_with("main//"));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::changes::ChangeSet;
    use crate::detect::tests::MemoryRepo;

    fn manifest(extra: &str) -> Manifest {
        Manifest::from_toml_str(&format!(
            "schema = 1\nname = \"site\"\nrecipe = \"static\"\n{extra}"
        ))
        .expect("valid manifest")
    }

    fn routed() -> Manifest {
        manifest("\n[run]\nport = 80\n\n[route]\ndomain = \"example.web.app\"\npath = \"/blog\"\n")
    }

    fn generated(repo: &MemoryRepo, manifest: &Manifest) -> Generated {
        match plan_dockerize(repo, manifest).expect("dockerize") {
            Dockerize::Generate(generated) => generated,
            other => panic!("expected generated files, got {other:?}"),
        }
    }

    fn content<'a>(generated: &'a Generated, path: &str) -> &'a str {
        generated
            .files
            .iter()
            .find(|file| file.path.as_str() == path)
            .map(|file| file.content.as_str())
            .unwrap_or_else(|| panic!("{path} is not generated"))
    }

    #[test]
    fn an_existing_dockerfile_is_used_and_nothing_is_generated() {
        for (files, extra, expected) in [
            (&["Dockerfile", "public/index.html"][..], "", "Dockerfile"),
            (&["package.json", "Dockerfile"][..], "", "Dockerfile"),
            (
                &["docker/app.build", "index.html"][..],
                "\n[build]\ndockerfile = \"./docker/app.build\"\n",
                "docker/app.build",
            ),
        ] {
            let repo = MemoryRepo::with(files);
            let decision = plan_dockerize(&repo, &manifest(extra)).expect("dockerize");
            assert_eq!(
                decision,
                Dockerize::Existing {
                    dockerfile: RepoPath::parse(expected).expect("path")
                }
            );
            assert_eq!(repo.writes(), 0);
        }
    }

    #[test]
    fn a_static_site_gets_dockerfile_nginx_config_and_dockerignore() {
        let repo = MemoryRepo::with(&["public/index.html", "zcd.toml"]);
        let generated = generated(&repo, &routed());
        let paths: Vec<&str> = generated.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, [".dockerignore", "Dockerfile", "zcd-nginx.conf"]);
        assert_eq!(generated.dockerfile.as_str(), "Dockerfile");
        assert_eq!(generated.port, 80);
        assert!(generated.kept.is_empty());
        assert!(generated.notes.is_empty(), "{:?}", generated.notes);
        assert_eq!(generated.detection.site_dir.as_deref(), Some("public"));
        assert_eq!(repo.writes(), 0, "planning reads only");

        let dockerfile = content(&generated, "Dockerfile");
        assert!(
            dockerfile.contains("FROM nginx:1.29-alpine\n"),
            "{dockerfile}"
        );
        assert!(dockerfile.contains("COPY public/ /usr/share/nginx/html/\n"));
        assert!(dockerfile.contains("COPY zcd-nginx.conf /etc/nginx/conf.d/default.conf\n"));
        assert!(dockerfile.contains("RUN rm -f /usr/share/nginx/html/zcd-nginx.conf\n"));
        assert!(dockerfile.contains("ARG ZCD_BUILD_DATE"));
        assert!(
            !dockerfile.contains("{{"),
            "unrendered placeholder:\n{dockerfile}"
        );

        let nginx = content(&generated, "zcd-nginx.conf");
        // One line strips the prefix; the exact form zcd audit parses.
        assert!(
            nginx.contains("    rewrite ^/blog(?:/(.*))?$ /$1 last;\n"),
            "{nginx}"
        );
        assert!(nginx.contains("    rewrite ^/blog$ /blog/ permanent;\n"));
        assert!(nginx.contains("rewrite ^(.*[^/])$ /blog$1/ permanent;"));
        assert!(nginx.contains("listen 80;"));
        assert!(nginx.contains("absolute_redirect off;"));
        // Pages, files and redirects: 300 s; errors: no-store, or the Hosting CDN keeps a 404 of
        // a page published later for 600 s.
        assert!(nginx.contains("    ~^[23] \"public, max-age=300\";\n    default \"no-store\";\n"));
        assert!(nginx.contains("add_header Cache-Control $zcd_cache_control always;"));
        assert!(nginx.contains("\"public, max-age=31536000, immutable\""));
        // `public, max-age` is cached by the Hosting CDN; no s-maxage.
        assert!(!nginx.contains("s-maxage"));
        assert!(!nginx.contains("{{"), "unrendered placeholder:\n{nginx}");

        let ignore = content(&generated, ".dockerignore");
        for pattern in [
            ".git\n",
            "**/.env\n",
            "**/.env.*\n",
            "**/*.pem\n",
            "**/*.key\n",
            "**/gha-creds-*.json\n",
        ] {
            assert!(ignore.contains(pattern), "{pattern:?} missing");
        }
        // The site lives in public/: the context root is not served, so no blanket rule.
        assert_eq!(ignore, DOCKERIGNORE_TEMPLATE);
        assert!(!ignore.contains("**/.*\n"));
        // Hidden files never leave nginx, at any depth, except .well-known.
        assert!(
            nginx.contains("    location ~ /\\.(?!well-known/) {\n"),
            "{nginx}"
        );
        let hidden = nginx
            .find("location ~ /\\.(?!well-known/)")
            .expect("hidden");
        let hashed = nginx.find("location ~ ^/(?:_astro").expect("hashed");
        assert!(hidden < hashed, "the hidden-file location must come first");
    }

    #[test]
    fn proposals_only_create_files() {
        let repo = MemoryRepo::with(&["index.html"]);
        let generated = generated(&repo, &routed());
        let proposals = generated.proposals();
        assert_eq!(proposals.len(), 3);
        assert!(
            proposals
                .iter()
                .all(|p| matches!(p, Proposed::Create { .. }))
        );
        // The general rule refuses Dockerfiles; Create is the one way in, and only for new files.
        let set = ChangeSet::plan(&repo, proposals, &[]).expect("plan");
        assert!(set.changes.iter().all(|c| c.before_sha256.is_none()));
        assert!(
            set.changes[1]
                .diff
                .starts_with("--- /dev/null\n+++ b/Dockerfile\n")
        );
    }

    #[test]
    fn a_root_site_copies_the_context_and_drops_the_nginx_file() {
        let repo = MemoryRepo::with(&["index.html"]);
        let generated = generated(&repo, &routed());
        let dockerfile = content(&generated, "Dockerfile");
        assert!(
            dockerfile.contains("COPY ./ /usr/share/nginx/html/\n"),
            "{dockerfile}"
        );
        assert!(dockerfile.contains("RUN rm -f /usr/share/nginx/html/zcd-nginx.conf\n"));
        // The context root is the site: every hidden file stays out, except .well-known, and
        // the default rules come after (the last matching rule wins).
        let ignore = content(&generated, ".dockerignore");
        assert_eq!(ignore, render_dockerignore(true));
        let hidden = ignore
            .find("\n**/.*\n!.well-known\n")
            .expect("hidden rules");
        let git = ignore.find("\n.git\n").expect(".git rule");
        let env = ignore.find("\n**/.env\n").expect(".env rule");
        assert!(hidden < git && hidden < env, "{ignore}");
        assert!(ignore.starts_with("# zcd wrote this file once"));
    }

    #[test]
    fn existing_companions_are_kept_never_overwritten() {
        let repo = MemoryRepo::with(&["public/index.html", ".dockerignore", "zcd-nginx.conf"]);
        let generated = generated(&repo, &routed());
        let paths: Vec<&str> = generated.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["Dockerfile"]);
        let kept: Vec<&str> = generated.kept.iter().map(RepoPath::as_str).collect();
        assert_eq!(kept, ["zcd-nginx.conf", ".dockerignore"]);
        assert_eq!(generated.notes.len(), 2, "{:?}", generated.notes);
        assert!(generated.notes[1].contains("`.dockerignore` exists"));
    }

    #[test]
    fn files_follow_build_context_and_dockerfile_path() {
        let repo = MemoryRepo::with(&["web/site/index.html", "README.md"]);
        let manifest = manifest(
            "\n[build]\ndockerfile = \"docker/web.Dockerfile\"\ncontext = \"web\"\n\n[run]\nport = 80\n",
        );
        let generated = generated(&repo, &manifest);
        let paths: Vec<&str> = generated.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "docker/web.Dockerfile",
                "web/.dockerignore",
                "web/zcd-nginx.conf"
            ]
        );
        // COPY paths are relative to the build context.
        assert!(content(&generated, "docker/web.Dockerfile").contains("COPY site/ "));
    }

    #[test]
    fn another_dockerfile_spelling_is_never_shadowed() {
        let repo = MemoryRepo::with(&["dockerfile", "index.html"]);
        let err = plan_dockerize(&repo, &routed()).expect_err("lowercase dockerfile");
        assert_eq!(
            err.to_string(),
            "`dockerfile` exists but zcd.toml [build].dockerfile is `Dockerfile`; set \
             [build].dockerfile = \"dockerfile\" (zcd never adds a second Dockerfile)"
        );
    }

    /// Repository with these files and contents.
    fn files(entries: &[(&str, &str)]) -> MemoryRepo {
        let repo = MemoryRepo::default();
        for (path, content) in entries {
            repo.files
                .lock()
                .expect("files lock")
                .insert((*path).to_owned(), content.as_bytes().to_vec());
        }
        repo
    }

    /// An `api-firestore` manifest (port 8080) plus `extra`.
    fn app(extra: &str) -> Manifest {
        Manifest::from_toml_str(&format!(
            "schema = 1\nname = \"app\"\nrecipe = \"api-firestore\"\n{extra}"
        ))
        .expect("valid manifest")
    }

    fn dockerfile_of(repo: &MemoryRepo, manifest: &Manifest) -> (String, Vec<String>) {
        let generated = generated(repo, manifest);
        let content = content(&generated, "Dockerfile").to_owned();
        assert!(
            !content.contains("{{"),
            "unrendered placeholder:\n{content}"
        );
        assert!(
            content.contains("ARG ZCD_BUILD_DATE=unknown\n"),
            "{content}"
        );
        assert!(content.contains("ENV PORT=8080") || content.contains("    PORT=8080\n"));
        assert_eq!(generated.port, SERVER_PORT);
        let paths: Vec<&str> = generated.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, [".dockerignore", "Dockerfile"], "no nginx config");
        assert_eq!(repo.writes(), 0, "planning reads only");
        (content, generated.notes)
    }

    fn refusal(repo: &MemoryRepo, manifest: &Manifest) -> String {
        let err = plan_dockerize(repo, manifest).expect_err("refused");
        assert!(matches!(err, DockerizeError::Unsupported { .. }), "{err:?}");
        assert_eq!(repo.writes(), 0);
        err.to_string()
    }

    const PACKAGE: &str =
        r#"{"name": "app", "scripts": {"build": "tsc", "start": "node dist/server.js"}}"#;

    #[test]
    fn a_node_app_with_npm_installs_builds_prunes_and_starts_with_npm_start() {
        let repo = files(&[("package.json", PACKAGE), ("package-lock.json", "{}")]);
        let (dockerfile, notes) = dockerfile_of(&repo, &app(""));
        assert!(notes.is_empty(), "{notes:?}");
        for line in [
            "FROM node:24-alpine AS build\n",
            "COPY package.json package-lock.json ./\nRUN npm ci\nCOPY . .\nRUN npm run build\n\
             RUN npm prune --omit=dev\n",
            "COPY --from=build --chown=node:node /app ./\nUSER node\n",
            "CMD [\"npm\", \"start\"]\n",
        ] {
            assert!(dockerfile.contains(line), "{line:?} missing:\n{dockerfile}");
        }
        assert!(!dockerfile.contains("corepack"), "npm needs no corepack");

        // Without a build script there is no build step; without a lockfile `npm install`.
        let repo = files(&[("package.json", r#"{"scripts": {"start": "node index.js"}}"#)]);
        let (dockerfile, notes) = dockerfile_of(&repo, &app(""));
        assert!(!dockerfile.contains("run build"), "{dockerfile}");
        assert!(dockerfile.contains("COPY package.json ./\nRUN npm install\n"));
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("no lockfile"), "{notes:?}");
    }

    #[test]
    fn pnpm_and_yarn_1_are_picked_by_their_lockfiles() {
        let repo = files(&[
            ("package.json", PACKAGE),
            ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n"),
            (
                "pnpm-workspace.yaml",
                "onlyBuiltDependencies:\n  - esbuild\n",
            ),
        ]);
        let (dockerfile, _) = dockerfile_of(&repo, &app(""));
        assert!(
            dockerfile.contains(
                "ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0\nRUN corepack enable pnpm\n\
                 COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./\n\
                 RUN pnpm install --frozen-lockfile\nCOPY . .\nRUN pnpm run build\n\
                 RUN pnpm prune --prod\n"
            ),
            "{dockerfile}"
        );
        // The runtime image has npm only: `npm start` runs the start script.
        assert!(dockerfile.contains("CMD [\"npm\", \"start\"]\n"));

        let repo = files(&[
            (
                "package.json",
                r#"{"scripts": {"start": "node index.js"}, "packageManager": "yarn@1.22.22"}"#,
            ),
            ("yarn.lock", "# yarn lockfile v1\n"),
        ]);
        let (dockerfile, _) = dockerfile_of(&repo, &app(""));
        assert!(
            dockerfile.contains(
                "RUN corepack enable yarn\nCOPY package.json yarn.lock ./\n\
                 RUN yarn install --frozen-lockfile\nCOPY . .\n\
                 RUN yarn install --frozen-lockfile --production --ignore-scripts --prefer-offline\n"
            ),
            "{dockerfile}"
        );
    }

    #[test]
    fn node_apps_zcd_cannot_build_safely_are_refused() {
        let cases: [(&[(&str, &str)], &str); 9] = [
            (
                &[("package.json", r#"{"scripts": {"build": "tsc"}}"#)],
                "package.json has no `start` script; add one (for example \"start\": \"node \
                 server.js\"), set [run].command in zcd.toml, or add a Dockerfile",
            ),
            (
                &[("package.json", "{not json")],
                "package.json is not valid JSON",
            ),
            (
                &[(
                    "package.json",
                    r#"{"workspaces": ["web"], "scripts": {"start": "x"}}"#,
                )],
                "package.json declares workspaces (a monorepo)",
            ),
            (
                &[
                    ("package.json", PACKAGE),
                    ("package-lock.json", "{}"),
                    ("yarn.lock", ""),
                ],
                "lockfiles of more than one package manager (package-lock.json, yarn.lock)",
            ),
            (
                &[("package.json", PACKAGE), ("bun.lock", "")],
                "found bun.lock: zcd generates Dockerfiles for npm, pnpm and Yarn 1 only",
            ),
            (
                &[
                    (
                        "package.json",
                        r#"{"packageManager": "pnpm@9.1.0", "scripts": {"start": "x"}}"#,
                    ),
                    ("package-lock.json", "{}"),
                ],
                "package.json names packageManager `pnpm`, but the lockfile is package-lock.json",
            ),
            (
                &[(
                    "package.json",
                    r#"{"packageManager": "pnpm@9.1.0", "scripts": {"start": "x"}}"#,
                )],
                "names packageManager `pnpm`, but there is no lockfile of it",
            ),
            (
                &[
                    (
                        "package.json",
                        r#"{"packageManager": "yarn@4.5.0", "scripts": {"start": "x"}}"#,
                    ),
                    ("yarn.lock", ""),
                ],
                "package.json names Yarn 4.5.0; zcd generates Dockerfiles for Yarn 1 only",
            ),
            (
                &[
                    ("package.json", PACKAGE),
                    ("yarn.lock", ""),
                    (".yarnrc.yml", "nodeLinker: pnp\n"),
                ],
                ".yarnrc.yml means Yarn 2+",
            ),
        ];
        for (entries, expected) in cases {
            let message = refusal(&files(entries), &app(""));
            assert!(
                message.starts_with("cannot generate a Dockerfile for the node app in `.`: "),
                "{message}"
            );
            assert!(
                message.contains(expected),
                "{expected:?} not in {message:?}"
            );
        }
        let repo = files(&[
            ("package.json", PACKAGE),
            ("pnpm-lock.yaml", ""),
            ("pnpm-workspace.yaml", "packages:\n  - 'apps/*'\n"),
        ]);
        assert!(refusal(&repo, &app("")).contains("pnpm-workspace.yaml lists packages"));
    }

    #[test]
    fn run_command_starts_node_and_go_apps_through_sh() {
        let manifest = app("[run]\ncommand = 'node --enable-source-maps \"dist/server.js\"'\n");
        let repo = files(&[
            ("package.json", r#"{"scripts": {}}"#),
            ("package-lock.json", "{}"),
        ]);
        let (dockerfile, _) = dockerfile_of(&repo, &manifest);
        assert!(
            dockerfile.contains(
                "CMD [\"/bin/sh\", \"-c\", \"node --enable-source-maps \\\"dist/server.js\\\"\"]\n"
            ),
            "{dockerfile}"
        );

        let repo = files(&[
            ("go.mod", "module example.com/app\n"),
            ("main.go", "package main\n"),
        ]);
        let (dockerfile, _) =
            dockerfile_of(&repo, &app("[run]\ncommand = \"app -listen :$PORT\"\n"));
        assert!(
            dockerfile.contains("CMD [\"/bin/sh\", \"-c\", \"app -listen :$PORT\"]\n"),
            "{dockerfile}"
        );
    }

    #[test]
    fn a_python_app_starts_from_run_command_or_the_procfile() {
        let repo = files(&[("requirements.txt", "flask==3.1.0\n")]);
        let manifest = app("[run]\ncommand = \"gunicorn --bind :$PORT app:app\"\n");
        let (dockerfile, notes) = dockerfile_of(&repo, &manifest);
        assert!(notes.is_empty(), "{notes:?}");
        for line in [
            "FROM python:3.12-slim\n",
            "COPY requirements.txt ./\nRUN pip install -r requirements.txt\nCOPY . .\nUSER app\n",
            "CMD [\"/bin/bash\", \"-c\", \"gunicorn --bind :$PORT app:app\"]\n",
        ] {
            assert!(dockerfile.contains(line), "{line:?} missing:\n{dockerfile}");
        }

        let repo = files(&[
            ("requirements.txt", ""),
            (
                "Procfile",
                "# processes\nworker: python worker.py\nweb:   python app.py  \n",
            ),
        ]);
        let (dockerfile, notes) = dockerfile_of(&repo, &app(""));
        assert!(dockerfile.contains("CMD [\"/bin/bash\", \"-c\", \"python app.py\"]\n"));
        assert!(notes.is_empty(), "{notes:?}");
        // zcd.toml wins over the Procfile, and says so.
        let (dockerfile, notes) = dockerfile_of(&repo, &manifest);
        assert!(dockerfile.contains("\"gunicorn --bind :$PORT app:app\""));
        assert_eq!(
            notes,
            ["the Procfile `web:` line is not used: zcd.toml [run].command is"]
        );
    }

    #[test]
    fn a_python_project_without_requirements_is_installed_with_pip() {
        for marker in [
            (
                "pyproject.toml",
                "[project]\nname = \"app\"\ndependencies = [\"flask\"]\n",
            ),
            (
                "pyproject.toml",
                "[build-system]\nrequires = [\"poetry-core\"]\n",
            ),
            ("setup.py", "from setuptools import setup\nsetup()\n"),
        ] {
            let repo = files(&[marker, ("Procfile", "web: python -m app\n")]);
            let (dockerfile, notes) = dockerfile_of(&repo, &app(""));
            assert!(
                dockerfile.contains("WORKDIR /app\nCOPY . .\nRUN pip install .\nUSER app\n"),
                "{dockerfile}"
            );
            assert!(notes.is_empty(), "{notes:?}");
        }
        let repo = files(&[
            ("pyproject.toml", "[project]\nname = \"app\"\n"),
            ("uv.lock", "version = 1\n"),
            ("Procfile", "web: python -m app\n"),
        ]);
        let (_, notes) = dockerfile_of(&repo, &app(""));
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].starts_with("uv.lock is not used"), "{notes:?}");
    }

    #[test]
    fn python_apps_without_an_explicit_start_or_dependencies_are_refused() {
        let cases: [(&[(&str, &str)], &str); 6] = [
            (
                &[("requirements.txt", "flask\n"), ("app.py", "")],
                "zcd does not guess how a Python app starts; set [run].command in zcd.toml (for \
                 example \"gunicorn --bind :$PORT app:app\") or add a Procfile with a `web:` \
                 line, or add a Dockerfile",
            ),
            (
                &[
                    ("requirements.txt", ""),
                    ("Procfile", "worker: python w.py\n"),
                ],
                "zcd does not guess how a Python app starts",
            ),
            (
                &[("requirements.txt", ""), ("Procfile", "web: a\nweb: b\n")],
                "the Procfile has more than one `web:` line",
            ),
            (
                &[("requirements.txt", ""), ("Procfile", "web:\n")],
                "the Procfile `web:` line has no command",
            ),
            (
                &[
                    ("Pipfile", "[packages]\n"),
                    ("Procfile", "web: python app.py\n"),
                ],
                "only a Pipfile declares the dependencies",
            ),
            (
                &[
                    ("pyproject.toml", "[tool.ruff]\nline-length = 100\n"),
                    ("Procfile", "web: x\n"),
                ],
                "pyproject.toml has neither [project] nor [build-system]",
            ),
        ];
        for (entries, expected) in cases {
            let message = refusal(&files(entries), &app(""));
            assert!(
                message.starts_with("cannot generate a Dockerfile for the python app in `.`: "),
                "{message}"
            );
            assert!(
                message.contains(expected),
                "{expected:?} not in {message:?}"
            );
        }
    }

    #[test]
    fn a_go_app_builds_the_root_main_package_or_the_named_one() {
        let main = "// Command app serves HTTP.\n/* multi\n   line */\npackage main // the app\n";
        let repo = files(&[("go.mod", "module example.com/app\n"), ("main.go", main)]);
        let (dockerfile, notes) = dockerfile_of(&repo, &app(""));
        assert!(notes.is_empty(), "{notes:?}");
        for line in [
            "FROM golang:1.27-alpine AS build\n",
            "COPY go.mod go.sum* ./\nRUN go mod download\nCOPY . .\n",
            "RUN CGO_ENABLED=0 go build -trimpath -ldflags=\"-s -w\" -o /out/app .\n",
            "FROM alpine:3.24\n",
            "USER app\n",
            "CMD [\"app\"]\n",
        ] {
            assert!(dockerfile.contains(line), "{line:?} missing:\n{dockerfile}");
        }

        let repo = files(&[("go.mod", "module example.com/app\n")]);
        for (package, built) in [
            ("./cmd/server", "./cmd/server"),
            ("cmd/server/", "./cmd/server"),
            (".", "."),
            ("./", "."),
        ] {
            let manifest = app(&format!("[build]\nmain_package = \"{package}\"\n"));
            let (dockerfile, _) = dockerfile_of(&repo, &manifest);
            assert!(
                dockerfile.contains(&format!("-o /out/app {built}\n")),
                "{package}: {dockerfile}"
            );
        }
    }

    #[test]
    fn a_go_module_without_a_root_main_package_is_refused() {
        for main in [None, Some("package server\n"), Some("// package main\n")] {
            let mut entries = vec![("go.mod", "module example.com/app\n")];
            if let Some(main) = main {
                entries.push(("main.go", main));
            }
            assert_eq!(
                refusal(&files(&entries), &app("")),
                "cannot generate a Dockerfile for the go app in `.`: the module root has no \
                 main.go with `package main`; set [build].main_package in zcd.toml (for example \
                 \"./cmd/server\"), or add a Dockerfile",
                "{main:?}"
            );
        }
    }

    #[test]
    fn server_stacks_note_a_static_recipe_a_port_and_unused_keys() {
        let repo = files(&[("package.json", PACKAGE), ("package-lock.json", "{}")]);
        // recipe = "static" defaults to port 80, where the node image does not listen.
        let static_recipe = manifest("\n[build]\nmain_package = \"./cmd/x\"\n");
        let (_, notes) = dockerfile_of(&repo, &static_recipe);
        assert_eq!(
            notes,
            [
                "zcd.toml has recipe = \"static\", which serves files with nginx, but the \
                 repository is a node app; set one of the api-* recipes",
                "zcd.toml [build].main_package is not used: it applies to Go apps, this is a \
                 node app",
                "the generated image listens on port 8080; set [run] port = 8080 in zcd.toml \
                 (now 80)",
            ]
        );
        // The static site ignores [run].command, and says so.
        let static_manifest = manifest("\n[run]\nport = 80\ncommand = \"node x.js\"\n");
        let notes = generated_notes(&MemoryRepo::with(&["index.html"]), &static_manifest);
        assert_eq!(
            notes,
            ["zcd.toml [run].command is not used: nginx serves the static site"]
        );
    }

    #[test]
    fn existing_dockerignore_is_kept_for_server_stacks() {
        let repo = files(&[
            ("go.mod", "module m\n"),
            ("main.go", "package main\n"),
            (".dockerignore", "secret\n"),
        ]);
        let generated = generated(&repo, &app(""));
        let paths: Vec<&str> = generated.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["Dockerfile"]);
        assert_eq!(generated.kept.len(), 1);
        assert_eq!(generated.kept[0].as_str(), ".dockerignore");
    }

    #[test]
    fn package_main_is_read_from_the_package_clause() {
        for (source, main) in [
            ("package main\n", true),
            ("\n\n// doc\npackage   main\n\nfunc main() {}\n", true),
            ("/* a */ package main\n", true),
            ("//go:build linux\n\npackage main\n", true),
            ("package mainly\n", false),
            ("package app\n", false),
            ("/* package main */\npackage lib\n", false),
            ("", false),
        ] {
            assert_eq!(declares_package_main(source), main, "{source:?}");
        }
    }

    #[test]
    fn without_a_route_the_site_is_served_at_the_root() {
        for route in [None, Some("/")] {
            let nginx = render_static_nginx(route);
            assert!(!nginx.contains("(?:/(.*))?$ /$1 last;"), "{nginx}");
            assert!(!nginx.contains("\n    rewrite "), "{nginx}");
            assert!(nginx.contains("rewrite ^(.*[^/])$ $1/ permanent;"));
            assert!(!nginx.contains("\n\n\n"), "no double blank lines");
            assert!(!nginx.contains("{{"));
        }
    }

    #[test]
    fn route_paths_are_regex_escaped() {
        let nginx = render_static_nginx(Some("/v1.2/docs~x"));
        assert!(
            nginx.contains("rewrite ^/v1\\.2/docs~x(?:/(.*))?$ /$1 last;"),
            "{nginx}"
        );
        assert!(nginx.contains("rewrite ^/v1\\.2/docs~x$ /v1.2/docs~x/ permanent;"));
    }

    #[test]
    fn port_and_recipe_mismatches_are_noted() {
        let repo = MemoryRepo::with(&["index.html"]);
        let manifest =
            Manifest::from_toml_str("schema = 1\nname = \"api\"\nrecipe = \"api-firestore\"\n")
                .expect("manifest");
        let generated = generated(&repo, &manifest);
        assert_eq!(generated.notes.len(), 2, "{:?}", generated.notes);
        assert!(generated.notes[0].contains("recipe = \"api-firestore\""));
        assert!(generated.notes[1].contains("set [run] port = 80"));
        // A static app without `[run].port` already defaults to the generated image's port.
        let manifest =
            Manifest::from_toml_str("schema = 1\nname = \"site\"\nrecipe = \"static\"\n")
                .expect("manifest");
        assert_eq!(manifest.port(), STATIC_PORT);
        assert!(generated_notes(&repo, &manifest).is_empty());
    }

    fn generated_notes(repo: &MemoryRepo, manifest: &Manifest) -> Vec<String> {
        generated(repo, manifest).notes
    }
}
