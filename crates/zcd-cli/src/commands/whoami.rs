//! `zcd debug whoami`: the identity and quota project zcd would use.
//!
//! Purely local: it reads the ADC file and gcloud's config, fetches no token and calls no API.
//! In particular, when `GOOGLE_APPLICATION_CREDENTIALS` is set it only reports the variable and
//! never opens or uses the file it names.

use std::fmt::Write as _;

use zcd_core::ports::ProjectId;
use zcd_core::redact;
use zcd_gcp::NetworkPolicy;
use zcd_gcp::http::QUOTA_PROJECT_HEADER;

use crate::local_auth::{
    self, AdcFile, GcloudAccount, LocalAuth, credentials_env_message, without_credentials_env,
};
use crate::probe::Probe;

/// Column width of the row labels.
const LABEL_WIDTH: usize = 19;

/// Builds the `whoami` text.
pub async fn run(probe: &dyn Probe, network: NetworkPolicy, project: Option<&ProjectId>) -> String {
    let local = local_auth::gather(probe, network).await;
    // The account's e-mail is masked, like everywhere zcd prints it.
    redact::text(&render(&local, project))
}

fn render(local: &LocalAuth, project: Option<&ProjectId>) -> String {
    let mut rows: Vec<(&str, String)> = vec![
        ("account", local.predicted_account()),
        ("token source", local.predicted_source()),
    ];
    if !local.credentials_env_blocks()
        && (local.credentials_env.is_some() || local.adc.info().is_some())
    {
        rows.push(("", "if ADC fails: gcloud auth print-access-token".into()));
    }
    rows.push(("gcloud account", gcloud_account(&local.gcloud_account)));
    rows.push((
        "credentials env",
        match &local.credentials_env {
            Some(path) if local.credentials_env_blocks() => format!(
                "GOOGLE_APPLICATION_CREDENTIALS is set: {} (not opened, refused)",
                local.show(path)
            ),
            Some(path) => format!(
                "GOOGLE_APPLICATION_CREDENTIALS is set: {} (not opened; allowed by \
                 GITHUB_ACTIONS=true or ZCD_ALLOW_CREDENTIALS_ENV=1)",
                local.show(path)
            ),
            None => "GOOGLE_APPLICATION_CREDENTIALS is not set".into(),
        },
    ));
    rows.push((
        "quota project",
        match project {
            // What the HTTP layer decides from the same environment.
            _ if local.github_actions_wif => format!(
                "none: GitHub Actions Workload Identity credentials, so no request carries \
                 {QUOTA_PROJECT_HEADER}"
            ),
            Some(project) => {
                format!("{project} (sent as {QUOTA_PROJECT_HEADER} on every request)")
            }
            None => format!(
                "none: pass --project <id>; zcd sends its own project as {QUOTA_PROJECT_HEADER}"
            ),
        },
    ));
    rows.push(("ADC quota project", adc_quota_project(local)));

    let mut warnings: Vec<(String, String)> = Vec::new();
    if let Some(path) = &local.credentials_env
        && local.credentials_env_blocks()
    {
        warnings.push((
            credentials_env_message(local, path),
            without_credentials_env("debug whoami", project),
        ));
    }
    if let (Some(project), Some(quota)) = (
        project,
        local
            .adc
            .info()
            .and_then(|info| info.quota_project.as_deref()),
    ) && quota != project.as_str()
        && !local.github_actions_wif
    {
        warnings.push((
            format!(
                "your ADC file names quota project {quota}, not the zcd project {project}. \
                 zcd ignores it and sends {QUOTA_PROJECT_HEADER}: {project}; other tools that \
                 use ADC keep billing quota to {quota}. Nothing to do for zcd; optional, to align \
                 those tools:"
            ),
            format!("gcloud auth application-default set-quota-project {project}"),
        ));
    }
    if !local.has_any_credentials() && local.gcloud_account != GcloudAccount::Offline {
        warnings.push((
            "no credential source: no usable ADC file and no active gcloud account".into(),
            "gcloud auth application-default login".into(),
        ));
    }

    let mut out = String::from(
        "zcd debug whoami: from local files and gcloud config only (no token fetched, no API \
         call)\n\n",
    );
    for (label, value) in rows {
        // Writing to a String cannot fail.
        let _ = writeln!(out, "{label:<LABEL_WIDTH$}{value}");
    }
    for (message, fix) in warnings {
        let _ = write!(out, "\nWARN  {message}\n      fix: {fix}\n");
    }
    out
}

fn gcloud_account(account: &GcloudAccount) -> String {
    match account {
        GcloudAccount::Active(account) => account.clone(),
        GcloudAccount::None => "none (gcloud auth login)".into(),
        GcloudAccount::NotInstalled => "gcloud is not installed".into(),
        GcloudAccount::Offline => "not checked: ZCD_OFFLINE is set".into(),
        GcloudAccount::Failed(message) => format!("unknown: {message}"),
    }
}

/// `quota_project_id` of the user's own ADC file (not of a `GOOGLE_APPLICATION_CREDENTIALS` file,
/// which is never opened).
fn adc_quota_project(local: &LocalAuth) -> String {
    match &local.adc {
        AdcFile::Present { info, path } => match &info.quota_project {
            Some(quota) => format!("{quota} (in {}; zcd does not send it)", local.show(path)),
            None => format!("none in {}", local.show(path)),
        },
        AdcFile::Invalid { error, .. } => format!("unknown: the ADC file is unusable ({error})"),
        AdcFile::Unreadable { error, .. } => format!("unknown: {error}"),
        AdcFile::MetadataServer | AdcFile::Missing { .. } => "n/a (no ADC file)".into(),
    }
}

#[cfg(test)]
mod tests {
    use zcd_testkit::block_on;

    use super::*;
    use crate::probe::fake::{ADC_PATH, FakeProbe, adc_json};

    fn project() -> ProjectId {
        ProjectId::parse("zcd-spike-1a2b3c").expect("valid project id")
    }

    fn host() -> FakeProbe {
        FakeProbe::linux()
            .env("HOME", "/home/dev")
            .program("gcloud")
            .command_ok(
                "gcloud",
                &["config", "get-value", "account"],
                "dev@example.com\n",
            )
    }

    #[test]
    fn user_adc_with_a_foreign_quota_project() {
        let probe = host().file(ADC_PATH, &adc_json("authors-other-project"));
        let out = block_on(run(&probe, NetworkPolicy::Online, Some(&project())));
        insta::assert_snapshot!("whoami_foreign_adc_quota", out);
        assert_eq!(probe.runs(), ["gcloud config get-value account"]);
    }

    #[test]
    fn on_windows_the_adc_file_is_read_from_appdata() {
        use crate::local_auth::{AdcFile, gather};
        use std::path::PathBuf;

        let windows_adc = "/Users/dev/AppData/Roaming/gcloud/application_default_credentials.json";
        let windows = || {
            host()
                .os("windows")
                .env("USERPROFILE", "/Users/dev")
                .file(windows_adc, &adc_json("zcd-spike-1a2b3c"))
                // The Linux place under HOME is not where gcloud writes on Windows.
                .file(ADC_PATH, &adc_json("authors-other-project"))
        };
        let probe = windows().env("APPDATA", "/Users/dev/AppData/Roaming");
        let local = block_on(gather(&probe, NetworkPolicy::Offline));
        match &local.adc {
            AdcFile::Present { path, info } => {
                assert_eq!(*path, PathBuf::from(windows_adc));
                assert_eq!(info.quota_project.as_deref(), Some("zcd-spike-1a2b3c"));
            }
            other => panic!("expected the APPDATA file, got {other:?}"),
        }
        assert!(
            !probe.touched().contains(&PathBuf::from(ADC_PATH)),
            "{:?}",
            probe.touched()
        );
        // Without APPDATA there is no well-known file to look for.
        let probe = windows();
        let local = block_on(gather(&probe, NetworkPolicy::Offline));
        assert_eq!(local.adc, AdcFile::Missing { path: None });
    }

    #[test]
    fn credentials_variable_is_reported_but_never_opened() {
        let probe = host()
            .env("GOOGLE_APPLICATION_CREDENTIALS", "/keys/foreign-sa.json")
            .file("/keys/foreign-sa.json", "{}")
            .file(ADC_PATH, &adc_json("zcd-spike-1a2b3c"));
        let out = block_on(run(&probe, NetworkPolicy::Online, Some(&project())));
        insta::assert_snapshot!("whoami_credentials_env", out);
        // The variable's file is neither checked nor read.
        assert!(
            !probe
                .touched()
                .contains(&std::path::PathBuf::from("/keys/foreign-sa.json")),
            "{:?}",
            probe.touched()
        );
        assert!(out.contains(
            "fix: env -u GOOGLE_APPLICATION_CREDENTIALS zcd debug whoami --project zcd-spike-1a2b3c"
        ));
        assert!(
            !out.contains("your ADC file names quota project"),
            "same quota project: no warning"
        );
    }

    #[test]
    fn an_allowed_credentials_variable_is_the_predicted_identity() {
        let probe = host()
            .env("GOOGLE_APPLICATION_CREDENTIALS", "/keys/ci.json")
            .env("ZCD_ALLOW_CREDENTIALS_ENV", "1")
            .file(ADC_PATH, &adc_json("zcd-spike-1a2b3c"));
        let out = block_on(run(&probe, NetworkPolicy::Online, Some(&project())));
        assert!(
            out.contains("ADC from GOOGLE_APPLICATION_CREDENTIALS (/keys/ci.json), allowed"),
            "{out}"
        );
        assert!(!out.contains("WARN"), "{out}");
        assert!(
            !probe
                .touched()
                .contains(&std::path::PathBuf::from("/keys/ci.json"))
        );
    }

    #[test]
    fn github_actions_wif_sends_no_quota_project() {
        let runner = || {
            host()
                .env("GITHUB_ACTIONS", "true")
                .env(
                    "GOOGLE_APPLICATION_CREDENTIALS",
                    "/runner/_temp/gha-creds-1.json",
                )
                .file(ADC_PATH, &adc_json("authors-other-project"))
        };
        for trace in ["ACTIONS_ID_TOKEN_REQUEST_URL", "GOOGLE_GHA_CREDS_PATH"] {
            let probe = runner().env(trace, "set by the runner");
            let out = block_on(run(&probe, NetworkPolicy::Online, Some(&project())));
            assert!(
                out.contains(
                    "quota project      none: GitHub Actions Workload Identity credentials, so \
                     no request carries x-goog-user-project\n"
                ),
                "{out}"
            );
            assert!(!out.contains("sent as x-goog-user-project"), "{out}");
            assert!(!out.contains("WARN"), "{out}");
        }
        // The same variables in a local shell, without the runner's OIDC setup: the project is
        // sent, as the HTTP layer does.
        let out = block_on(run(&runner(), NetworkPolicy::Online, Some(&project())));
        assert!(
            out.contains("zcd-spike-1a2b3c (sent as x-goog-user-project on every request)"),
            "{out}"
        );
    }

    #[test]
    fn nothing_configured_and_offline() {
        let probe = FakeProbe::linux()
            .env("HOME", "/home/dev")
            .program("gcloud");
        let out = block_on(run(&probe, NetworkPolicy::Offline, None));
        insta::assert_snapshot!("whoami_nothing_offline", out);
        assert!(probe.runs().is_empty(), "gcloud is not started offline");
    }
}
