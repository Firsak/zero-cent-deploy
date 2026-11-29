//! The GitHub Actions workflow of an app.
//!
//! [`render`] fills `templates/workflows/zcd-deploy.yml.tmpl` into
//! `.github/workflows/zcd-deploy.yml` ([`WORKFLOW_PATH`]):
//! * triggers: `push` to `[deploy].branch` (and `[preview].branch`) and `workflow_dispatch` with
//!   the input `trigger` (`manual` or `schedule`). Cloud Scheduler's rebuilds (`scheduler =
//!   "cloud"`) arrive as a dispatch on `[deploy].branch` with `trigger=schedule`, which deploys
//!   exactly like GitHub's own `schedule` event: production, `--trigger schedule`, `--no-cache`;
//!   a dispatch with `trigger=schedule` on any other branch is refused. Only with `scheduler =
//!   "github"` the file gets a `schedule` with every entry plus a fallback slot two hours later
//!   ([`schedule_slots`]). Cron is UTC; a scheduled run checks out `[deploy].branch`,
//!   because `schedule` runs only on the default branch;
//! * `permissions: id-token: write` (and `contents: read` only), `ubuntu-latest` only, one
//!   `concurrency` group per target (production, preview) that queues rather than cancels;
//! * keyless access: `google-github-actions/auth` with the app's WIF provider, no service
//!   account and no key; the credentials file it writes refreshes itself, so jobs longer than
//!   the 10-minute token lifetime keep working;
//! * zcd itself is downloaded **after** auth from `gs://zcd-dist-<projnum>` and checked against the
//!   sha256 pinned in the file; scheduled runs deploy with `--no-cache`;
//! * every action pinned by full commit SHA (a moved tag cannot change what runs with the
//!   WIF login), with its release in a trailing comment.
//!
//! **Markers** (one per line, compared after trimming):
//! * line 1 `# zcd:managed v1`: the file is zcd's ([`is_managed`]). zcd never overwrites a file at
//!   [`WORKFLOW_PATH`] without it, and never touches any other workflow file;
//! * `# zcd:schedule:begin` … `# zcd:schedule:end`: the whole `schedule:` trigger, present only
//!   with GitHub schedule entries; `zcd down` removes it with [`remove_schedule`], and `zcd ci`
//!   leaves it out of the file it writes for Cloud Scheduler;
//! * `# zcd:pin:begin` … `# zcd:pin:end`: `ZCD_VERSION` and `ZCD_SHA256` of the zcd binary;
//!   `zcd upgrade` rewrites them with [`update_pin`], `audit` reads them with [`read_pin`].
//!
//! Every change to the file goes through a change plan of the user's repository (diff +
//! `zcd apply`): [`workflow_proposal`], [`pin_update_proposal`] and
//! [`schedule_removal_proposal`] only build proposals. Values written into the file are checked
//! against strict character sets, so nothing from `zcd.toml` can break out of a YAML string, a
//! GitHub expression or a shell command.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::changes::{Proposed, RepoError, RepoFiles, RepoPath};
use crate::ports::{
    ProjectId, WorkloadIdentityPoolName, WorkloadIdentityProviderName, check_wif_id,
};

/// Where the workflow lives in the user's repository.
pub const WORKFLOW_PATH: &str = ".github/workflows/zcd-deploy.yml";
/// First line of every workflow zcd writes.
pub const MANAGED_MARKER: &str = "# zcd:managed v1";
/// Start of the `schedule:` block.
pub const SCHEDULE_BEGIN: &str = "# zcd:schedule:begin";
/// End of the `schedule:` block.
pub const SCHEDULE_END: &str = "# zcd:schedule:end";
/// Start of the pinned zcd binary.
pub const PIN_BEGIN: &str = "# zcd:pin:begin";
/// End of the pinned zcd binary.
pub const PIN_END: &str = "# zcd:pin:end";
/// Hours between a cron slot and its fallback slot.
pub const FALLBACK_DELAY_HOURS: u8 = 2;

const TEMPLATE: &str = include_str!("../../../templates/workflows/zcd-deploy.yml.tmpl");

/// Why a workflow cannot be rendered or edited.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WorkflowError {
    #[error(
        "{field}: branch `{branch}` has characters zcd does not write into a workflow or a WIF \
         condition; use letters, digits, '.', '_', '-' and '/'"
    )]
    UnsafeBranch { field: &'static str, branch: String },
    #[error("[deploy].schedule[{index}] `{entry}`: {reason}")]
    Fallback {
        index: usize,
        entry: String,
        reason: &'static str,
    },
    #[error("zcd version `{version}` cannot be pinned (letters, digits, '.', '-', '_', '+')")]
    InvalidVersion { version: String },
    #[error("`{sha256}` is not a sha256 (64 lowercase hex characters)")]
    InvalidSha256 { sha256: String },
    #[error("{0}")]
    Invalid(String),
    #[error(
        "{WORKFLOW_PATH} exists and was not written by zcd (no `{MANAGED_MARKER}` first line); \
         zcd never overwrites it: rename or remove it, then run the command again"
    )]
    Foreign,
    #[error("{WORKFLOW_PATH}: {0}")]
    Markers(String),
    #[error("{WORKFLOW_PATH} is not UTF-8")]
    NotUtf8,
    /// Reading the repository failed (the message of the [`RepoError`]).
    #[error("{0}")]
    Repo(String),
}

impl From<RepoError> for WorkflowError {
    fn from(err: RepoError) -> Self {
        Self::Repo(err.to_string())
    }
}

/// The zcd binary CI downloads: `zcd/<version>/zcd-x86_64-unknown-linux-musl` in the dist bucket
/// and its sha256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistPin {
    pub version: String,
    pub sha256: String,
}

impl DistPin {
    /// Checks both values against the characters the workflow accepts.
    pub fn check(&self) -> Result<(), WorkflowError> {
        let version_ok = !self.version.is_empty()
            && !self.version.starts_with('.')
            && self
                .version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'));
        if !version_ok {
            return Err(WorkflowError::InvalidVersion {
                version: self.version.clone(),
            });
        }
        if !is_sha256(&self.sha256) {
            return Err(WorkflowError::InvalidSha256 {
                sha256: self.sha256.clone(),
            });
        }
        Ok(())
    }
}

impl fmt::Display for DistPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "zcd {} (sha256 {})", self.version, self.sha256)
    }
}

/// 64 lowercase hex characters.
pub(crate) fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Everything the workflow depends on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowSpec {
    /// `name` from `zcd.toml`.
    pub app: String,
    pub project: ProjectId,
    pub project_number: u64,
    /// Region of the app's services and its Artifact Registry repository.
    pub region: String,
    /// The app's GitHub OIDC provider.
    pub pool_id: String,
    pub provider_id: String,
    /// `[deploy].branch`, or the repository's default branch.
    pub deploy_branch: String,
    /// `[preview].branch`, if the app has a preview.
    pub preview_branch: Option<String>,
    /// Entries of GitHub's own `schedule` trigger: `[deploy].schedule` as written in `zcd.toml`
    /// (UTC) with `scheduler = "github"`, empty with Cloud Scheduler.
    pub schedule: Vec<String>,
    pub pin: DistPin,
}

impl WorkflowSpec {
    /// `projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`, the
    /// form `google-github-actions/auth` expects (project **number**).
    pub fn provider_resource(&self) -> String {
        format!(
            "projects/{}/locations/global/workloadIdentityPools/{}/providers/{}",
            self.project_number, self.pool_id, self.provider_id
        )
    }

    /// The provider as a resource name of the WIF port.
    pub fn provider_name(&self) -> WorkloadIdentityProviderName {
        WorkloadIdentityProviderName {
            pool: WorkloadIdentityPoolName {
                project: self.project.clone(),
                pool_id: self.pool_id.clone(),
            },
            provider_id: self.provider_id.clone(),
        }
    }

    fn check(&self) -> Result<(), WorkflowError> {
        let invalid = |what: String| Err(WorkflowError::Invalid(what));
        if !is_app_name(&self.app) {
            return invalid(format!("`{}` is not a zcd app name", self.app));
        }
        if !is_region(&self.region) {
            return invalid(format!("`{}` is not a region name", self.region));
        }
        if self.project_number == 0 {
            return invalid("the project number is missing".to_owned());
        }
        for (kind, id) in [("pool", &self.pool_id), ("provider", &self.provider_id)] {
            check_wif_id(kind, id).or_else(|err| invalid(err.to_string()))?;
        }
        check_branch("[deploy].branch", &self.deploy_branch)?;
        if let Some(preview) = &self.preview_branch {
            check_branch("[preview].branch", preview)?;
            if preview == &self.deploy_branch {
                return invalid(format!(
                    "[preview].branch `{preview}` is also the deploy branch"
                ));
            }
        }
        self.pin.check()
    }
}

/// Branch names zcd writes into YAML, GitHub expressions, shell and CEL: `[A-Za-z0-9._/-]`, not
/// starting with `-`, `/` or `.`, no `..` or `//`, not ending with `/` or `.lock`.
pub fn check_branch(field: &'static str, branch: &str) -> Result<(), WorkflowError> {
    let safe = !branch.is_empty()
        && branch.len() <= 200
        && branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
        && !branch.starts_with(['-', '/', '.'])
        && !branch.ends_with(['/', '.'])
        && !branch.ends_with(".lock")
        && !branch.contains("..")
        && !branch.contains("//");
    if safe {
        Ok(())
    } else {
        Err(WorkflowError::UnsafeBranch {
            field,
            branch: branch.to_owned(),
        })
    }
}

fn is_app_name(app: &str) -> bool {
    let mut chars = app.chars();
    matches!(chars.next(), Some('a'..='z'))
        && app.len() <= 39
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn is_region(region: &str) -> bool {
    !region.is_empty()
        && region.contains('-')
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

// ---------------------------------------------------------------------------------------------
// Cron slots
// ---------------------------------------------------------------------------------------------

/// One `schedule` entry of the workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSlot {
    pub cron: String,
    /// `true` for the slot zcd added [`FALLBACK_DELAY_HOURS`] after an entry of `zcd.toml`.
    pub fallback: bool,
}

/// Every `[deploy].schedule` entry followed by its fallback slot two hours later, without
/// duplicates. The fallback needs a single hour (`17 2 * * 3`, not `17 */6 * * *`); when it
/// crosses midnight the day of week moves on with it, which needs `*` for day of month and month.
pub fn schedule_slots(entries: &[String]) -> Result<Vec<CronSlot>, WorkflowError> {
    let mut slots: Vec<CronSlot> = Vec::new();
    let mut push = |cron: String, fallback: bool| {
        if !slots.iter().any(|slot| slot.cron == cron) {
            slots.push(CronSlot { cron, fallback });
        }
    };
    for (index, entry) in entries.iter().enumerate() {
        let normalized = entry.split_whitespace().collect::<Vec<_>>().join(" ");
        let fallback = fallback_slot(&normalized).map_err(|reason| WorkflowError::Fallback {
            index,
            entry: entry.clone(),
            reason,
        })?;
        push(normalized, false);
        push(fallback, true);
    }
    Ok(slots)
}

fn fallback_slot(entry: &str) -> Result<String, &'static str> {
    let fields: Vec<&str> = entry.split(' ').collect();
    let [minute, hour, day, month, weekday] = fields[..] else {
        return Err("expected 5 cron fields");
    };
    if minute.is_empty()
        || !minute
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'*' | b',' | b'-' | b'/'))
    {
        return Err("the minute field is not a cron field");
    }
    let hour: u8 = hour
        .parse()
        .ok()
        .filter(|h| *h < 24)
        .ok_or("the fallback slot needs a single hour 0-23; write explicit entries instead")?;
    let later = hour + FALLBACK_DELAY_HOURS;
    if later < 24 {
        return Ok(format!("{minute} {later} {day} {month} {weekday}"));
    }
    if day != "*" || month != "*" {
        return Err(
            "the fallback slot crosses midnight, which needs `*` for day of month and month",
        );
    }
    let next_weekday = shift_weekday(weekday).ok_or(
        "the fallback slot crosses midnight; the day of week must be `*`, numbers or ranges",
    )?;
    Ok(format!("{minute} {} * * {next_weekday}", later - 24))
}

/// Moves a day-of-week field to the next day: `3` → `4`, `6` → `0`, `1-5` → `2-6`, `5-6` →
/// `6,0`. `None` for steps and names.
fn shift_weekday(field: &str) -> Option<String> {
    if field == "*" {
        return Some("*".to_owned());
    }
    let next = |text: &str| -> Option<u8> {
        let day: u8 = text.parse().ok().filter(|d| *d <= 7)?;
        Some((day % 7 + 1) % 7)
    };
    let mut parts = Vec::new();
    for item in field.split(',') {
        match item.split_once('-') {
            None => parts.push(next(item)?.to_string()),
            Some((start, end)) => {
                let (start, end) = (next(start)?, next(end)?);
                if start <= end {
                    parts.push(format!("{start}-{end}"));
                } else {
                    // Wrapped past Saturday: split at the end of the week.
                    parts.push(if start == 6 {
                        "6".to_owned()
                    } else {
                        format!("{start}-6")
                    });
                    parts.push(if end == 0 {
                        "0".to_owned()
                    } else {
                        format!("0-{end}")
                    });
                }
            }
        }
    }
    Some(parts.join(","))
}

// ---------------------------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------------------------

/// The workflow text for `spec`.
pub fn render(spec: &WorkflowSpec) -> Result<String, WorkflowError> {
    spec.check()?;
    let slots = schedule_slots(&spec.schedule)?;

    let mut push_branches = vec![format!("      - '{}'", spec.deploy_branch)];
    let mut preview_target = Vec::new();
    let mut target_branches = spec.deploy_branch.clone();
    if let Some(preview) = &spec.preview_branch {
        push_branches.push(format!("      - '{preview}'"));
        preview_target.push(format!(
            "          elif [ \"$REF\" = 'refs/heads/{preview}' ]; then"
        ));
        preview_target.push("            target=preview".to_owned());
        target_branches = format!("{target_branches} and {preview}");
    }
    let mut schedule = Vec::new();
    if !slots.is_empty() {
        schedule.push(format!("  {SCHEDULE_BEGIN}"));
        schedule.push(
            "  # UTC. Each entry of zcd.toml has a fallback slot 2 h later: GitHub delays or drops"
                .to_owned(),
        );
        schedule.push(
            "  # scheduled runs at busy times. In public repositories GitHub disables schedules"
                .to_owned(),
        );
        schedule.push("  # after 60 days without activity.".to_owned());
        schedule.push("  schedule:".to_owned());
        for slot in &slots {
            let comment = if slot.fallback { "  # fallback" } else { "" };
            schedule.push(format!("    - cron: '{}'{comment}", slot.cron));
        }
        schedule.push(format!("  {SCHEDULE_END}"));
    }

    let project_number = spec.project_number.to_string();
    let provider = spec.provider_resource();
    let vars: [(&str, &str); 9] = [
        ("APP", &spec.app),
        ("PROJECT", spec.project.as_str()),
        ("PROJECT_NUMBER", &project_number),
        ("REGION", &spec.region),
        ("WIF_PROVIDER", &provider),
        ("DEPLOY_BRANCH", &spec.deploy_branch),
        ("TARGET_BRANCHES", &target_branches),
        ("ZCD_VERSION", &spec.pin.version),
        ("ZCD_SHA256", &spec.pin.sha256),
    ];
    let blocks: [(&str, &[String]); 3] = [
        ("PUSH_BRANCHES", &push_branches),
        ("PREVIEW_TARGET", &preview_target),
        ("SCHEDULE_BLOCK", &schedule),
    ];

    let mut out = String::with_capacity(TEMPLATE.len() + 512);
    for line in TEMPLATE.lines() {
        let trimmed = line.trim();
        if let Some((_, block)) = blocks
            .iter()
            .find(|(name, _)| trimmed == format!("{{{{{name}}}}}"))
        {
            for block_line in *block {
                out.push_str(block_line);
                out.push('\n');
            }
            continue;
        }
        let mut line = line.to_owned();
        for (name, value) in vars {
            line = line.replace(&format!("{{{{{name}}}}}"), value);
        }
        out.push_str(&line);
        out.push('\n');
    }
    if let Some(at) = leftover_placeholder(&out) {
        return Err(WorkflowError::Invalid(format!(
            "template placeholder left at byte {at}"
        )));
    }
    Ok(out)
}

/// Position of a `{{NAME}}` placeholder (upper case, no spaces). GitHub expressions `${{ x }}`
/// start with a space and are not placeholders.
fn leftover_placeholder(text: &str) -> Option<usize> {
    text.match_indices("{{").map(|(at, _)| at).find(|at| {
        text[at + 2..]
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_uppercase())
    })
}

// ---------------------------------------------------------------------------------------------
// Editing a managed workflow
// ---------------------------------------------------------------------------------------------

/// `true` if the first line is [`MANAGED_MARKER`].
pub fn is_managed(text: &str) -> bool {
    text.lines().next().map(str::trim_end) == Some(MANAGED_MARKER)
}

/// Line range `begin..=end` of a marker pair, `None` if neither marker is there.
fn block(lines: &[&str], begin: &str, end: &str) -> Result<Option<(usize, usize)>, WorkflowError> {
    let find = |marker: &str| -> Vec<usize> {
        lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.trim() == marker)
            .map(|(index, _)| index)
            .collect()
    };
    match (find(begin).as_slice(), find(end).as_slice()) {
        ([], []) => Ok(None),
        ([start], [stop]) if start < stop => Ok(Some((*start, *stop))),
        _ => Err(WorkflowError::Markers(format!(
            "expected one `{begin}` followed by one `{end}`"
        ))),
    }
}

fn managed_lines(text: &str) -> Result<Vec<&str>, WorkflowError> {
    if is_managed(text) {
        Ok(text.lines().collect())
    } else {
        Err(WorkflowError::Foreign)
    }
}

fn join_lines(lines: &[&str]) -> String {
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// The workflow without its `schedule` block; `None` if it has none (`zcd down`).
pub fn remove_schedule(text: &str) -> Result<Option<String>, WorkflowError> {
    let lines = managed_lines(text)?;
    let Some((start, stop)) = block(&lines, SCHEDULE_BEGIN, SCHEDULE_END)? else {
        return Ok(None);
    };
    let kept: Vec<&str> = lines[..start]
        .iter()
        .chain(&lines[stop + 1..])
        .copied()
        .collect();
    Ok(Some(join_lines(&kept)))
}

/// The pinned zcd binary, `None` if the file has no pin block (`audit`: `dist-mismatch`).
pub fn read_pin(text: &str) -> Result<Option<DistPin>, WorkflowError> {
    let lines = managed_lines(text)?;
    let Some((start, stop)) = block(&lines, PIN_BEGIN, PIN_END)? else {
        return Ok(None);
    };
    let value = |key: &str| -> Result<String, WorkflowError> {
        let prefix = format!("{key}: '");
        lines[start + 1..stop]
            .iter()
            .find_map(|line| line.trim().strip_prefix(prefix.as_str()))
            .and_then(|rest| rest.strip_suffix('\''))
            .map(str::to_owned)
            .ok_or_else(|| WorkflowError::Markers(format!("the pin block has no {key}")))
    };
    let pin = DistPin {
        version: value("ZCD_VERSION")?,
        sha256: value("ZCD_SHA256")?,
    };
    pin.check()?;
    Ok(Some(pin))
}

/// The workflow with `pin` in its pin block; every other line is kept (`zcd upgrade`).
pub fn update_pin(text: &str, pin: &DistPin) -> Result<String, WorkflowError> {
    pin.check()?;
    let lines = managed_lines(text)?;
    let (start, stop) = block(&lines, PIN_BEGIN, PIN_END)?
        .ok_or_else(|| WorkflowError::Markers("there is no pin block".to_owned()))?;
    let indent: String = lines[start]
        .chars()
        .take_while(|c| c.is_whitespace())
        .collect();
    let version = format!("{indent}ZCD_VERSION: '{}'", pin.version);
    let sha256 = format!("{indent}ZCD_SHA256: '{}'", pin.sha256);
    let mut out: Vec<&str> = lines[..=start].to_vec();
    out.push(&version);
    out.push(&sha256);
    out.extend_from_slice(&lines[stop..]);
    Ok(join_lines(&out))
}

pub(crate) fn workflow_path() -> RepoPath {
    // A constant, valid repository path.
    RepoPath::parse(WORKFLOW_PATH).unwrap_or_else(|_| unreachable!("WORKFLOW_PATH is valid"))
}

fn write_proposal(content: String) -> Proposed {
    Proposed::Write {
        path: workflow_path(),
        content,
    }
}

fn read_workflow(repo: &dyn RepoFiles) -> Result<Option<String>, WorkflowError> {
    match repo.read(&workflow_path())? {
        None => Ok(None),
        Some(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| WorkflowError::NotUtf8),
    }
}

/// The proposal that writes the workflow for `spec`. Refuses an existing file that zcd did not
/// write ([`WorkflowError::Foreign`]). An identical file yields a proposal the change plan drops.
pub fn workflow_proposal(
    repo: &dyn RepoFiles,
    spec: &WorkflowSpec,
) -> Result<Proposed, WorkflowError> {
    if let Some(existing) = read_workflow(repo)?
        && !is_managed(&existing)
    {
        return Err(WorkflowError::Foreign);
    }
    Ok(write_proposal(render(spec)?))
}

/// The proposal that pins another zcd binary (`zcd upgrade`); `None` without a workflow or when
/// the pin is already `pin`.
pub fn pin_update_proposal(
    repo: &dyn RepoFiles,
    pin: &DistPin,
) -> Result<Option<Proposed>, WorkflowError> {
    let Some(existing) = read_workflow(repo)? else {
        return Ok(None);
    };
    let updated = update_pin(&existing, pin)?;
    Ok((updated != existing).then(|| write_proposal(updated)))
}

/// The proposal that drops the `schedule` block (`zcd down`); `None` without a workflow or a
/// schedule block.
pub fn schedule_removal_proposal(repo: &dyn RepoFiles) -> Result<Option<Proposed>, WorkflowError> {
    let Some(existing) = read_workflow(repo)? else {
        return Ok(None);
    };
    Ok(remove_schedule(&existing)?.map(write_proposal))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> WorkflowSpec {
        WorkflowSpec {
            app: "blog".into(),
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            project_number: 100000000042,
            region: "europe-west1".into(),
            pool_id: "zcd-github".into(),
            provider_id: "gh-blog".into(),
            deploy_branch: "production".into(),
            preview_branch: Some("main".into()),
            schedule: vec!["17 2 * * 3".into()],
            pin: DistPin {
                version: "0.1.0-alpha.1".into(),
                sha256: "ab".repeat(32),
            },
        }
    }

    #[test]
    fn rendered_workflow_has_the_required_settings() {
        let text = render(&spec()).expect("render");
        assert!(is_managed(&text));
        for needle in [
            "  id-token: write\n",
            "  contents: read\n",
            "    runs-on: ubuntu-latest\n",
            "concurrency:\n  group: zcd-deploy-blog-",
            "  cancel-in-progress: false\n",
            "      - uses: google-github-actions/auth@7c6bc770dae815cd3e89ee6cdf493a5fab2cc093 # v3.0.0\n",
            "          workload_identity_provider: projects/100000000042/locations/global/\
             workloadIdentityPools/zcd-github/providers/gh-blog\n",
            "          project_id: zcd-home-4f2a1c\n",
            "      - 'production'\n      - 'main'\n",
            "    - cron: '17 2 * * 3'\n    - cron: '17 4 * * 3'  # fallback\n",
            "if [ \"$TRIGGER\" = schedule ]; then args+=(--no-cache); fi",
            "    inputs:\n      # Scheduled rebuilds come from Cloud Scheduler through zcd-dispatch",
            "        type: choice\n        options:\n          - manual\n          - schedule\n        default: manual\n",
            "          INPUT_TRIGGER: ${{ inputs.trigger }}\n",
            "if [ \"$INPUT_TRIGGER\" = schedule ]; then trigger=schedule; else trigger=manual; fi ;;",
            "if [ \"$trigger\" = schedule ] && [ \"$target\" != prod ]; then",
            "gs://zcd-dist-100000000042/zcd/$ZCD_VERSION/zcd-x86_64-unknown-linux-musl",
            "sha256sum --check --strict",
            "ref: ${{ github.event_name == 'schedule' && 'refs/heads/production' || '' }}",
            "persist-credentials: false",
            // The checkout lives in app/, away from the auth action's credentials file in the
            // workspace root, and zcd deploys from there.
            "          path: app\n          persist-credentials: false\n",
            "      - name: Deploy\n        working-directory: app\n",
        ] {
            assert!(text.contains(needle), "missing {needle:?} in\n{text}");
        }
        assert_eq!(text.matches("working-directory:").count(), 1);
        // No other runner, no keys, no long-lived credentials.
        assert_eq!(text.matches("runs-on:").count(), 1);
        for forbidden in [
            "credentials_json",
            "service_account",
            "macos",
            "windows",
            "self-hosted",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}");
        }
        // Every action is pinned by full commit SHA, with its release in a comment.
        let uses: Vec<&str> = text
            .lines()
            .filter(|line| line.trim_start().starts_with("- uses:"))
            .collect();
        assert_eq!(uses.len(), 3, "{uses:?}");
        for line in uses {
            let (_, pin) = line.split_once('@').expect("pinned action");
            let (sha, release) = pin.split_once(" # v").expect("release comment");
            assert!(
                sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "{line}"
            );
            assert!(!release.is_empty(), "{line}");
        }
        // zcd is downloaded only after the WIF login.
        let auth = text.find("google-github-actions/auth@").expect("auth");
        let download = text.find("gcloud storage cp").expect("download");
        let deploy = text.find("zcd deploy \"${args[@]}\"").expect("deploy");
        assert!(auth < download && download < deploy);
        assert_eq!(leftover_placeholder(&text), None);
    }

    #[test]
    fn workflow_without_schedule_or_preview() {
        let mut spec = spec();
        spec.schedule.clear();
        spec.preview_branch = None;
        let text = render(&spec).expect("render");
        assert!(!text.contains("schedule:"));
        assert!(!text.contains(SCHEDULE_BEGIN));
        assert!(!text.contains("target=preview"));
        assert!(
            text.contains(
                "    branches:\n      - 'production'\n  workflow_dispatch:\n    inputs:\n"
            )
        );
        assert!(text.contains("        default: manual\n\npermissions:"));
        assert_eq!(remove_schedule(&text), Ok(None));
    }

    #[test]
    fn fallback_slots_follow_delta_1() {
        let slots = |entries: &[&str]| {
            schedule_slots(&entries.iter().map(|e| (*e).to_owned()).collect::<Vec<_>>())
                .map(|slots| slots.into_iter().map(|s| s.cron).collect::<Vec<_>>())
        };
        assert_eq!(
            slots(&["17 2 * * 3"]),
            Ok(vec!["17 2 * * 3".to_owned(), "17 4 * * 3".to_owned()])
        );
        // Crossing midnight moves the day of week.
        assert_eq!(
            slots(&["17  23 * * 6"]),
            Ok(vec!["17 23 * * 6".to_owned(), "17 1 * * 0".to_owned()])
        );
        assert_eq!(
            slots(&["5 22 * * 1-5,7"]),
            Ok(vec![
                "5 22 * * 1-5,7".to_owned(),
                "5 0 * * 2-6,1".to_owned()
            ])
        );
        assert_eq!(
            slots(&["5 23 * * 5-6"]),
            Ok(vec!["5 23 * * 5-6".to_owned(), "5 1 * * 6,0".to_owned()])
        );
        assert_eq!(
            slots(&["0 22 * * *"]),
            Ok(vec!["0 22 * * *".to_owned(), "0 0 * * *".to_owned()])
        );
        // Duplicates collapse: 2 → 4 and the explicit 4 → 6.
        assert_eq!(
            slots(&["17 2 * * 3", "17 4 * * 3"]),
            Ok(vec![
                "17 2 * * 3".to_owned(),
                "17 4 * * 3".to_owned(),
                "17 6 * * 3".to_owned()
            ])
        );
        for bad in [
            "17 */6 * * *",
            "17 1,5 * * *",
            "17 23 1 * *",
            "17 23 * * MON",
        ] {
            assert!(
                matches!(slots(&[bad]), Err(WorkflowError::Fallback { .. })),
                "{bad}"
            );
        }
    }

    #[test]
    fn unsafe_values_never_reach_the_file() {
        for branch in [
            "main'", "ma\"in", "main;rm", "$(id)", "a b", "-main", "x..y", "feat/*", "a\nb", "}}",
        ] {
            let mut bad = spec();
            bad.deploy_branch = branch.into();
            assert!(
                matches!(render(&bad), Err(WorkflowError::UnsafeBranch { .. })),
                "{branch:?}"
            );
        }
        let mut same = spec();
        same.preview_branch = Some("production".into());
        assert!(matches!(render(&same), Err(WorkflowError::Invalid(_))));
        let mut pin = spec();
        pin.pin.sha256 = "AB".repeat(32);
        assert!(matches!(
            render(&pin),
            Err(WorkflowError::InvalidSha256 { .. })
        ));
        pin.pin = DistPin {
            version: "1.0' && curl x".into(),
            sha256: "ab".repeat(32),
        };
        assert!(matches!(
            render(&pin),
            Err(WorkflowError::InvalidVersion { .. })
        ));
        assert!(check_branch("b", "release/v1.2_x-y").is_ok());
    }

    #[test]
    fn schedule_block_is_removed_and_nothing_else() {
        let text = render(&spec()).expect("render");
        let without = remove_schedule(&text)
            .expect("managed")
            .expect("had a block");
        assert!(!without.contains("schedule:") && !without.contains("cron:"));
        assert!(!without.contains("zcd:schedule"));
        // Every other line is untouched.
        let kept: Vec<&str> = text
            .lines()
            .filter(|line| {
                let line = line.trim();
                !(line.starts_with("# zcd:schedule")
                    || line.starts_with("schedule:")
                    || line.starts_with("- cron:")
                    || line.starts_with("# UTC.")
                    || line.starts_with("# scheduled runs")
                    || line.starts_with("# after 60 days"))
            })
            .collect();
        assert_eq!(without, join_lines(&kept));
        // The deploy branch still deploys on push.
        assert!(without.contains("  push:\n    branches:\n      - 'production'\n"));
        assert_eq!(remove_schedule(&without), Ok(None));
    }

    #[test]
    fn pin_is_read_and_replaced_in_place() {
        let text = render(&spec()).expect("render");
        assert_eq!(read_pin(&text), Ok(Some(spec().pin)));
        let next = DistPin {
            version: "0.1.0-alpha.2".into(),
            sha256: "cd".repeat(32),
        };
        // A user edit outside the block survives the update.
        let edited = text.replace("timeout-minutes: 30", "timeout-minutes: 45");
        let updated = update_pin(&edited, &next).expect("update");
        assert_eq!(read_pin(&updated), Ok(Some(next.clone())));
        let changed: Vec<(&str, &str)> = edited
            .lines()
            .zip(updated.lines())
            .filter(|(a, b)| a != b)
            .collect();
        assert_eq!(changed.len(), 2, "{changed:?}");
        assert!(updated.contains("timeout-minutes: 45"));
        assert_eq!(edited.lines().count(), updated.lines().count());
    }

    #[test]
    fn foreign_or_broken_files_are_refused() {
        let foreign = "name: deploy\non: push\n";
        assert_eq!(remove_schedule(foreign), Err(WorkflowError::Foreign));
        assert_eq!(read_pin(foreign), Err(WorkflowError::Foreign));
        assert!(update_pin(foreign, &spec().pin).is_err());
        let text = render(&spec()).expect("render");
        let doubled = format!("{text}  {SCHEDULE_BEGIN}\n");
        assert!(matches!(
            remove_schedule(&doubled),
            Err(WorkflowError::Markers(_))
        ));
        let no_end = text.replace(PIN_END, "");
        assert!(matches!(read_pin(&no_end), Err(WorkflowError::Markers(_))));
    }
}
