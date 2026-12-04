//! Security rules: long-lived keys, public buckets and secrets, WIF
//! providers that would let any repository in or that outlived their app, and a
//! `GOOGLE_APPLICATION_CREDENTIALS` that makes zcd act as a key.

use std::collections::BTreeSet;

use crate::manifest::LABEL_PROJECT;
use crate::ports::SecretVersionState;
use crate::ports::{IamPolicy, ServiceAccountKey, WifState, WorkloadIdentityProvider};
use crate::reconcile::ci::{POOL_ID, PROVIDER_PREFIX, provider_id};
use crate::reconcile::down::check_app;
use crate::reconcile::init::ROLE_SA_USER;
use crate::reconcile::neon::{app_runtime_account, app_runtime_member, killswitch_member};
use crate::reconcile::neon_key::NEON_KEY_SECRET;
use crate::reconcile::schedule::ROLE_SECRET_ACCESSOR;
use crate::redact;

use super::snapshot::Snapshot;
use super::{Checked, Finding, Outcome, Profile, RuleId, Severity, SkipReason};

/// Members that open a resource to anyone (with or without a Google account).
pub const PUBLIC_MEMBERS: [&str; 2] = ["allUsers", "allAuthenticatedUsers"];

/// `(role, member)` pairs of `policy` that grant a role to a public member, conditional
/// bindings included.
fn public_grants(policy: &IamPolicy) -> Vec<(String, String)> {
    policy
        .bindings
        .iter()
        .flat_map(|binding| {
            binding
                .members
                .iter()
                .filter(|member| PUBLIC_MEMBERS.contains(&member.0.as_str()))
                .map(|member| (binding.role.clone(), member.0.clone()))
        })
        .collect()
}

pub(super) fn sa_keys(snapshot: &Snapshot) -> Checked {
    let accounts = snapshot.sa_keys.get()?;
    let project = &snapshot.project;
    Ok(accounts
        .iter()
        .flat_map(|account| {
            account.keys.iter().map(|key: &ServiceAccountKey| {
                let state = if key.disabled { " (disabled)" } else { "" };
                Finding::new(
                    RuleId::SaKeys,
                    format!("key {} of {}", key.key_id, account.email),
                    format!(
                        "a user-managed service-account key{state} exists: a leaked key file \
                         gives its holder this account's rights until deleted. zcd never \
                         creates keys (ADC locally, WIF in CI)"
                    ),
                    format!(
                        "gcloud iam service-accounts keys delete {} --iam-account {} --project \
                         {project}",
                        key.key_id, account.email
                    ),
                )
            })
        })
        .collect())
}

pub(super) fn public_bucket(snapshot: &Snapshot) -> Checked {
    let buckets = snapshot.buckets.get()?;
    Ok(buckets
        .iter()
        .filter_map(|bucket| Some((bucket, bucket.policy.as_ref()?)))
        .flat_map(|(bucket, policy)| {
            public_grants(policy).into_iter().map(|(role, member)| {
                Finding::new(
                    RuleId::PublicBucket,
                    format!("bucket gs://{}", bucket.bucket),
                    format!(
                        "{member} has {role}: anyone can read (or change) what zcd keeps there"
                    ),
                    format!(
                        "gcloud storage buckets remove-iam-policy-binding gs://{} \
                         --member={member} --role={role}, then `gcloud storage buckets update \
                         gs://{} --public-access-prevention`",
                        bucket.bucket, bucket.bucket
                    ),
                )
            })
        })
        .collect())
}

/// Whether `condition` compares one of `claims` (as `assertion.<claim>` or
/// `attribute.<claim>`) with `==` or `in`, on either side.
fn claim_compared(condition: &str, claims: &[&str]) -> bool {
    ["assertion.", "attribute."].iter().any(|prefix| {
        claims.iter().any(|claim| {
            let token = format!("{prefix}{claim}");
            condition.match_indices(&token).any(|(at, _)| {
                let after = &condition[at + token.len()..];
                // `repository` must not match the start of `repository_owner`.
                if after
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return false;
                }
                let after = after.trim_start();
                let before = condition[..at].trim_end();
                after.starts_with("==") || after.starts_with("in ") || before.ends_with("==")
            })
        })
    })
}

/// Whether a provider's attribute condition pins both the repository owner and the
/// repository. The check is textual: a condition with `||` cannot be verified
/// this way and does not pass.
pub fn condition_pins_owner_and_repo(condition: &str) -> bool {
    !condition.contains("||")
        && claim_compared(condition, &["repository_owner", "repository_owner_id"])
        && claim_compared(condition, &["repository", "repository_id"])
}

/// Whether `condition` compares the immutable `repository_owner_id` and `repository_id` claims,
/// not only the names.
fn condition_pins_ids(condition: &str) -> bool {
    claim_compared(condition, &["repository_owner_id"])
        && claim_compared(condition, &["repository_id"])
}

pub(super) fn wif_condition(snapshot: &Snapshot) -> Checked {
    let providers = snapshot.wif.get()?;
    Ok(providers
        .iter()
        .filter(|provider| provider.state == crate::ports::WifState::Active)
        .filter_map(|provider| {
            let name = &provider.name;
            let message = match provider.spec.attribute_condition.as_deref() {
                None => "has no attribute condition: a token of any GitHub repository can \
                         exchange it"
                    .to_owned(),
                Some(condition) if !condition_pins_owner_and_repo(condition) => format!(
                    "attribute condition `{condition}` does not pin both repository_owner and \
                     repository with ==: another repository or a fork may get in"
                ),
                // What older zcd versions wrote: pinned, but by name.
                Some(condition) if !condition_pins_ids(condition) => {
                    return Some(Finding {
                        severity: Severity::Warning,
                        ..Finding::new(
                            RuleId::WifCondition,
                            format!("WIF provider {name}"),
                            format!(
                                "attribute condition `{condition}` compares the owner and \
                                 repository names, not their IDs: a repository or account \
                                 deleted and created again under the same name gets in"
                            ),
                            "run `zcd ci` in that repository: it pins the immutable \
                             repository_owner_id and repository_id",
                        )
                    });
                }
                Some(_) => return None,
            };
            Some(Finding::new(
                RuleId::WifCondition,
                format!("WIF provider {name}"),
                message,
                format!(
                    "run `zcd ci` in the app's repository, or: gcloud iam workload-identity-pools \
                     providers update-oidc {} --location=global --workload-identity-pool={} \
                     --project {} --attribute-condition=\"assertion.repository_owner_id == \
                     '<owner id>' && assertion.repository_id == '<repository id>'\" (the IDs \
                     are `owner.id` and `id` of `gh api repos/<owner>/<repo>`)",
                    name.provider_id, name.pool.pool_id, name.pool.project
                ),
            ))
        })
        .collect())
}

/// The app a provider of zcd's pool is for: the app named at the end of the description `zcd ci`
/// writes (a long app name has a shortened ID), else `<app>` of `gh-<app>`. `None` when neither
/// gives back exactly this provider ID.
fn provider_app(provider: &WorkloadIdentityProvider) -> Option<String> {
    let id = &provider.name.provider_id;
    let from_description = provider
        .spec
        .description
        .rsplit_once(" for the zcd app ")
        .map(|(_, app)| app);
    let from_id = id.strip_prefix(PROVIDER_PREFIX);
    [from_description, from_id]
        .into_iter()
        .flatten()
        .find(|app| check_app(app).is_ok() && provider_id(app) == *id)
        .map(str::to_owned)
}

pub(super) fn orphan_wif_provider(snapshot: &Snapshot) -> Checked {
    let providers = snapshot.wif_pool.get()?;
    let services = snapshot.services.get()?;
    let deployed: BTreeSet<String> = services
        .iter()
        .filter_map(|view| view.service.labels.get(LABEL_PROJECT))
        .filter(|app| check_app(app).is_ok())
        .map(|app| provider_id(app))
        .collect();
    let project = &snapshot.project;
    Ok(providers
        .iter()
        .filter(|provider| {
            // A disabled provider exchanges no token either.
            provider.state == WifState::Active
                && !provider.spec.disabled
                && provider.name.provider_id.starts_with(PROVIDER_PREFIX)
                && !deployed.contains(&provider.name.provider_id)
        })
        .map(|provider| {
            let id = &provider.name.provider_id;
            let delete = format!(
                "gcloud iam workload-identity-pools providers delete {id} --location=global \
                 --workload-identity-pool={POOL_ID} --project {project}"
            );
            let (message, fix) = match provider_app(provider) {
                Some(app) => (
                    format!(
                        "belongs to the zcd app {app}, but no Cloud Run service is labelled \
                         {LABEL_PROJECT}={app}: GitHub runs of its repository can still sign in \
                         through it"
                    ),
                    format!(
                        "`zcd down {app} --project {project}` deletes it with whatever is left \
                         of the app; or {delete}"
                    ),
                ),
                None => (
                    "no Cloud Run service is labelled for the app it was made for: GitHub runs \
                     of its repository can still sign in through it"
                        .to_owned(),
                    delete,
                ),
            };
            Finding::new(
                RuleId::OrphanWifProvider,
                format!("WIF provider {}", provider.name),
                message,
                fix,
            )
        })
        .collect())
}

pub(super) fn public_secret(snapshot: &Snapshot) -> Checked {
    let secrets = snapshot.secrets.get()?;
    Ok(secrets
        .iter()
        .flat_map(|(name, policy)| {
            public_grants(policy)
                .into_iter()
                .map(move |(role, member)| {
                    Finding::new(
                        RuleId::PublicSecret,
                        format!("secret {}", name.secret),
                        format!("{member} has {role} on the secret"),
                        format!(
                            "gcloud secrets remove-iam-policy-binding {} --member={member} \
                         --role={role} --project {}",
                            name.secret, name.project
                        ),
                    )
                })
        })
        .collect())
}

/// `zcd neon login --store secret-manager` keeps the Neon API key in a secret without IAM
/// bindings of its own, which only principals with Secret Manager access to the whole project
/// can read; any binding on the secret widens that. Project-wide Secret Manager roles are not
/// checked: the audit reads the project's IAM policy only for an `api-firestore` app, and a
/// read for every audit is not worth this one rule.
pub(super) fn neon_key_secret(snapshot: &Snapshot) -> Checked {
    let secrets = snapshot.secrets.get()?;
    Ok(secrets
        .iter()
        .filter(|(name, _)| name.secret == NEON_KEY_SECRET)
        .flat_map(|(name, policy)| {
            policy.bindings.iter().flat_map(move |binding| {
                let conditional = if binding.condition.is_some() {
                    " (conditional)"
                } else {
                    ""
                };
                binding.members.iter().map(move |member| {
                    Finding::new(
                        RuleId::NeonKeySecret,
                        format!("secret {}", name.secret),
                        format!(
                            "{} has {}{conditional} on the secret with the Neon API key: zcd \
                             keeps it without IAM bindings of its own, so that only principals \
                             with Secret Manager access to the whole project can read it",
                            member.0, binding.role
                        ),
                        format!(
                            "gcloud secrets remove-iam-policy-binding {} --member={} --role={} \
                             --project {}{}",
                            name.secret,
                            redact::member_for_command(&member.0),
                            binding.role,
                            name.project,
                            redact::member_note(
                                &member.0,
                                &format!(
                                    "gcloud secrets get-iam-policy {} --project {}",
                                    name.secret, name.project
                                )
                            )
                        ),
                    )
                })
            })
        })
        .collect())
}

pub(super) fn database_secret(snapshot: &Snapshot) -> Checked {
    let secrets = snapshot.database_secrets.get()?;
    let mut findings = Vec::new();
    for secret in secrets {
        let name = &secret.name;
        let resource = format!("secret {}", name.secret);
        let app = &secret.app;
        // The app's own runtime account: in a shared project every other app runs as zcd-run.
        let runtime = app_runtime_member(&snapshot.project, app);
        let account = app_runtime_account(&snapshot.project, app).email();
        let relink = format!(
            "run `zcd neon link {}` in the repository of {app}: it stores the connection string \
             as the newest and only version and lets only {account} read it",
            secret
                .neon_project
                .as_deref()
                .unwrap_or("<neon-project-id>")
        );
        // Warnings, except a kill switch that cannot close the service (an error, below).
        let mut push = |message: String| {
            let mut finding =
                Finding::new(RuleId::DatabaseSecret, &resource, message, &relink).about(app);
            finding.severity = Severity::Warning;
            findings.push(finding);
        };
        match &secret.latest {
            _ if secret.enabled == 0 => push(format!(
                "no enabled version: new instances of {app} cannot start (they read the \
                 connection string when they start)"
            )),
            Some((version, state)) if *state != SecretVersionState::Enabled => push(format!(
                "its newest version {version} is {}: Cloud Run resolves `latest` to the newest \
                 version, so new instances of {app} cannot start",
                match state {
                    SecretVersionState::Disabled => "disabled",
                    _ => "destroyed",
                }
            )),
            _ => {}
        }
        if secret.enabled + secret.disabled > 1 {
            push(format!(
                "{} active versions ({} enabled, {} disabled): an older connection string stays \
                 readable, and every active version counts against the 6 free ones of the \
                 billing account",
                secret.enabled + secret.disabled,
                secret.enabled,
                secret.disabled
            ));
        }
        if !secret.policy.has_member(ROLE_SECRET_ACCESSOR, &runtime) {
            push(format!(
                "{account}, the app's runtime account, cannot read it: new instances of {app} \
                 cannot start"
            ));
        }
        for binding in &secret.policy.bindings {
            for member in &binding.members {
                if binding.role == ROLE_SECRET_ACCESSOR
                    && binding.is_unconditional()
                    && *member == runtime
                {
                    continue;
                }
                push(format!(
                    "{} has {}{} on the secret: only {account} should be able to read the \
                     database password",
                    member.0,
                    binding.role,
                    conditional(binding)
                ));
            }
        }
        findings.extend(app_account_findings(snapshot, secret, &resource, &relink));
    }
    Ok(findings)
}

/// App secrets (`zcd secret set`): only the app's own runtime account may read one (an error
/// otherwise: the value is an API key or a token), it keeps one active version (a warning: an
/// older value stays readable and counts against the free versions; `zcd deploy` destroys it once
/// the service uses the newest), and every name in `[secrets]` of the local zcd.toml has its
/// secret (a warning: the next deploy refuses), and no secret of the mode zcd.toml does not use
/// is left over (a warning: it holds a billed version). Project-wide Secret Manager roles are not
/// checked (as for the database secret).
pub(super) fn app_secret(snapshot: &Snapshot) -> Checked {
    let secrets = snapshot.app_secrets.get()?;
    let mut findings = Vec::new();
    for secret in secrets {
        let app = &secret.app;
        let name = &secret.name;
        let resource = format!("secret {}", name.secret);
        let runtime = app_runtime_member(&snapshot.project, app);
        let account = app_runtime_account(&snapshot.project, app).email();
        let reset = format!(
            "run `zcd secret set {app} {}{}` yourself in your terminal: it lets only {account} \
             read the secret",
            if secret.bundle {
                "<NAME>"
            } else {
                secret.env.as_str()
            },
            if secret.bundle { " --mode bundle" } else { "" }
        );
        for binding in &secret.policy.bindings {
            for member in &binding.members {
                if binding.role == ROLE_SECRET_ACCESSOR
                    && binding.is_unconditional()
                    && *member == runtime
                {
                    continue;
                }
                findings.push(
                    Finding::new(
                        RuleId::AppSecret,
                        &resource,
                        format!(
                            "{} has {}{} on the app secret {} of {app}: only {account} should \
                             be able to read it",
                            member.0,
                            binding.role,
                            conditional(binding),
                            secret.env
                        ),
                        &reset,
                    )
                    .about(app),
                );
            }
        }
        if secret.active > 1 {
            let mut finding = Finding::new(
                RuleId::AppSecret,
                &resource,
                format!(
                    "{} active versions: an older value stays readable, and every active version \
                     counts against the 6 free ones of the billing account",
                    secret.active
                ),
                format!(
                    "run `zcd deploy` in the repository of {app}: once the service uses the \
                     newest version, the older ones are destroyed"
                ),
            )
            .about(app);
            finding.severity = Severity::Warning;
            findings.push(finding);
        }
    }
    if let Some(manifest) = &snapshot.local.manifest
        && manifest
            .project
            .as_deref()
            .is_none_or(|project| project == snapshot.project.as_str())
    {
        let app = &manifest.name;
        let bundle_mode = manifest.secrets.mode == crate::manifest::SecretsMode::Bundle;
        // A secret of the mode zcd.toml does not use is left over from a switch of modes: it
        // still holds an active version, which counts against the free ones.
        for leftover in secrets
            .iter()
            .filter(|secret| secret.app == *app && secret.bundle != bundle_mode)
        {
            let (mode, configured, name, each) = if leftover.bundle {
                (
                    "bundle",
                    "separate",
                    "<KEY>",
                    " for each key (the last one deletes the bundle)",
                )
            } else {
                ("separate", "bundle", leftover.env.as_str(), "")
            };
            let mut finding = Finding::new(
                RuleId::AppSecret,
                format!("secret {}", leftover.name.secret),
                if leftover.active == 0 {
                    format!(
                        "zcd.toml keeps the secrets of {app} in {configured} mode, but this \
                         secret of {mode} mode is left over; it holds no active version, so it \
                         costs nothing"
                    )
                } else {
                    format!(
                        "zcd.toml keeps the secrets of {app} in {configured} mode, but this \
                         secret of {mode} mode is left over: it holds {} active version(s), \
                         which count against the 6 free ones of the billing account",
                        leftover.active
                    )
                },
                format!(
                    "once `zcd deploy` has run in {configured} mode, run `zcd secret rm {app} \
                     {name} --mode {mode} --project {}`{each} from a directory without zcd.toml \
                     (or with --dir)",
                    snapshot.project.as_str()
                ),
            )
            .about(app);
            finding.severity = Severity::Warning;
            findings.push(finding);
        }
        if bundle_mode {
            findings.extend(bundle_findings(snapshot, secrets, manifest));
            return Ok(findings);
        }
        for listed in &manifest.secrets.names {
            if secrets
                .iter()
                .any(|secret| secret.app == *app && secret.env == *listed)
            {
                continue;
            }
            let mut finding = Finding::new(
                RuleId::AppSecret,
                format!("secret zcd-{app}-{listed}"),
                format!(
                    "zcd.toml lists {listed} in [secrets], but {} has no such app secret of \
                     {app}: the next `zcd deploy` refuses",
                    snapshot.project
                ),
                format!("run `zcd secret set {app} {listed}` yourself in your terminal"),
            )
            .about(app);
            finding.severity = Severity::Warning;
            findings.push(finding);
        }
    }
    Ok(findings)
}

/// Bundle mode of the local zcd.toml: the app's bundle exists and its recorded key names cover
/// `[secrets]` (only names are ever read or shown).
fn bundle_findings(
    snapshot: &Snapshot,
    secrets: &[crate::audit::AppSecretView],
    manifest: &crate::manifest::Manifest,
) -> Vec<Finding> {
    let app = &manifest.name;
    let names = &manifest.secrets.names;
    if names.is_empty() {
        return Vec::new();
    }
    let resource = format!(
        "secret {}",
        crate::reconcile::app_secrets::bundle_secret_id(app)
    );
    let warn = |message: String, fix: String| {
        let mut finding = Finding::new(RuleId::AppSecret, &resource, message, fix).about(app);
        finding.severity = Severity::Warning;
        finding
    };
    let fix = |name: &str| format!("run `zcd secret set {app} {name}` yourself in your terminal");
    let Some(bundle) = secrets
        .iter()
        .find(|secret| secret.bundle && secret.app == *app)
    else {
        return vec![warn(
            format!(
                "zcd.toml keeps the secrets of {app} in bundle mode, but {} has no bundle secret \
                 of {app}: the next `zcd deploy` refuses",
                snapshot.project
            ),
            fix(&names[0]),
        )];
    };
    let Some(keys) = &bundle.keys else {
        return vec![warn(
            format!(
                "the bundle of {app} does not record which keys its newest version holds (it \
                 was changed outside zcd): the next `zcd deploy` refuses"
            ),
            fix(&names[0]),
        )];
    };
    names
        .iter()
        .filter(|name| !keys.contains(name))
        .map(|name| {
            warn(
                format!(
                    "zcd.toml lists {name} in [secrets], but the bundle of {app} has no such \
                     key: the next `zcd deploy` refuses"
                ),
                fix(name),
            )
        })
        .collect()
}

fn conditional(binding: &crate::ports::IamBinding) -> &'static str {
    if binding.is_unconditional() {
        ""
    } else {
        " (conditional)"
    }
}

/// The app's own runtime account: it exists and is zcd's, and nobody may act as it but the kill
/// switch and the app's CI (acting as it reads the database password).
fn app_account_findings(
    snapshot: &Snapshot,
    secret: &crate::audit::DatabaseSecret,
    resource: &str,
    relink: &str,
) -> Vec<Finding> {
    let app = &secret.app;
    let email = app_runtime_account(&snapshot.project, app).email();
    let finding = |message: String, fix: &str| {
        let mut finding = Finding::new(RuleId::DatabaseSecret, resource, message, fix).about(app);
        finding.severity = Severity::Warning;
        finding
    };
    let Some(account) = &secret.account else {
        return vec![finding(
            format!(
                "{email}, the runtime account {app} runs as, does not exist: new revisions of \
                 {app} cannot be created"
            ),
            relink,
        )];
    };
    if !account.zcd {
        return vec![finding(
            format!(
                "{email} is not the account zcd made for {app} (display name \"{}\")",
                account.display_name
            ),
            "check what runs as it and who made it; zcd neon link refuses to use it",
        )];
    }
    let mut findings = Vec::new();
    // Whether the kill switch may act as it is checked by `runtime-sa` for every service that
    // runs as it, with or without a database secret.
    let killswitch = killswitch_member(&snapshot.project);
    for binding in &account.policy.bindings {
        for member in &binding.members {
            let expected = binding.role == ROLE_SA_USER
                && binding.is_unconditional()
                && (*member == killswitch || account.ci.contains(member));
            if expected {
                continue;
            }
            findings.push(finding(
                format!(
                    "{} has {}{} on {email}: acting as the app's account reads its database \
                     password; only the kill switch and the app's own CI should",
                    member.0,
                    binding.role,
                    conditional(binding)
                ),
                &format!(
                    "gcloud iam service-accounts remove-iam-policy-binding {email} --member={} \
                     --role={} --project {}{}",
                    redact::member_for_command(&member.0),
                    binding.role,
                    snapshot.project,
                    redact::member_note(
                        &member.0,
                        &format!(
                            "gcloud iam service-accounts get-iam-policy {email} --project {}",
                            snapshot.project
                        )
                    )
                ),
            ));
        }
    }
    findings
}

pub(super) fn credentials_env(snapshot: &Snapshot) -> Checked {
    let Some(path) = snapshot.local.credentials_env.as_deref() else {
        return Ok(Vec::new());
    };
    if snapshot.local.github_actions || snapshot.profile == Profile::Ci {
        return Err(Outcome::Skipped {
            reason: SkipReason::NotApplicable,
            message: "in GitHub Actions the variable names the WIF credential file of the auth \
                      action"
                .to_owned(),
        });
    }
    let shown = if path.is_empty() { "<empty>" } else { path };
    Ok(vec![Finding::new(
        RuleId::CredentialsEnv,
        "environment variable GOOGLE_APPLICATION_CREDENTIALS",
        format!(
            "set to {shown}: Application Default Credentials use that file before your own \
             login. If it is a service-account key, it is a long-lived credential (zcd does not \
             open it)"
        ),
        "run zcd as `env -u GOOGLE_APPLICATION_CREDENTIALS zcd ...` (or unset it in your shell \
         profile) and use `gcloud auth application-default login`; delete keys you no longer \
         need",
    )])
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::*;
    use crate::audit::Observed;
    use crate::audit::snapshot::{AccountKeys, BucketPolicy};
    use crate::ports::{IamBinding, IamCondition, Principal, SecretName, WifState};

    fn public_policy(role: &str) -> IamPolicy {
        IamPolicy {
            version: 3,
            etag: Some("e".into()),
            bindings: vec![IamBinding {
                role: role.into(),
                members: vec![Principal("allUsers".into())],
                condition: None,
            }],
        }
    }

    #[test]
    fn sa_keys_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::SaKeys, &snapshot);
        snapshot.sa_keys = Observed::Ok(vec![AccountKeys {
            email: "zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com".into(),
            keys: vec![ServiceAccountKey {
                name: "projects/zcd-home-4f2a1c/serviceAccounts/zcd-run@zcd-home-4f2a1c.iam.\
                       gserviceaccount.com/keys/abc123"
                    .into(),
                key_id: "abc123".into(),
                valid_after: None,
                valid_before: None,
                disabled: false,
            }],
        }]);
        let findings = assert_findings(RuleId::SaKeys, &snapshot, 1);
        assert!(findings[0].fix.contains("keys delete abc123"));
    }

    #[test]
    fn public_bucket_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::PublicBucket, &snapshot);
        snapshot.buckets = Observed::Ok(vec![
            BucketPolicy {
                bucket: "zcd-state-123456789012".into(),
                policy: Some(public_policy("roles/storage.objectViewer")),
            },
            BucketPolicy {
                bucket: "zcd-dist-123456789012".into(),
                policy: None,
            },
        ]);
        let findings = assert_findings(RuleId::PublicBucket, &snapshot, 1);
        assert_eq!(findings[0].resource, "bucket gs://zcd-state-123456789012");
    }

    #[test]
    fn wif_condition_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::WifCondition, &snapshot);
        for bad in [
            None,
            Some("assertion.repository_owner == 'Firsak'"),
            Some("assertion.repository == 'Firsak/blog'"),
            Some("assertion.repository_owner == 'Firsak' || assertion.repository == 'x/y'"),
            Some("assertion.repository_owner != 'x' && assertion.repository != 'y'"),
        ] {
            if let Observed::Ok(providers) = &mut snapshot.wif {
                providers[0].spec.attribute_condition = bad.map(str::to_owned);
            }
            assert_findings(RuleId::WifCondition, &snapshot, 1);
        }
        // Pinned by name, as older zcd versions wrote it: a warning with `zcd ci` as the fix.
        for by_name in [
            "assertion.repository_owner == 'Firsak' && assertion.repository == 'Firsak/blog'",
            "assertion.repository_owner_id == '10000001' && assertion.repository == 'Firsak/blog'",
            "assertion.repository_owner == 'Firsak' && assertion.repository_id == '14'",
        ] {
            if let Observed::Ok(providers) = &mut snapshot.wif {
                providers[0].spec.attribute_condition = Some(by_name.to_owned());
            }
            let findings = assert_findings(RuleId::WifCondition, &snapshot, 1);
            assert_eq!(findings[0].severity, Severity::Warning, "{by_name}");
            assert!(
                findings[0].message.contains("names, not their IDs"),
                "{}",
                findings[0].message
            );
            assert_eq!(
                findings[0].fix,
                "run `zcd ci` in that repository: it pins the immutable repository_owner_id and \
                 repository_id"
            );
        }
        // The other gaps stay errors.
        if let Observed::Ok(providers) = &mut snapshot.wif {
            providers[0].spec.attribute_condition =
                Some("assertion.repository_owner == 'Firsak'".into());
        }
        let findings = assert_findings(RuleId::WifCondition, &snapshot, 1);
        assert_eq!(findings[0].severity, Severity::Error);
        // A deleted provider exchanges no token.
        if let Observed::Ok(providers) = &mut snapshot.wif {
            providers[0].state = WifState::Deleted;
        }
        assert_pass(RuleId::WifCondition, &snapshot);
    }

    #[test]
    fn conditions_that_pin_owner_and_repository() {
        for good in [
            "assertion.repository_owner == 'Firsak' && assertion.repository == 'Firsak/blog'",
            "'Firsak' == assertion.repository_owner && assertion.repository in ['Firsak/a']",
            "attribute.repository_owner_id == '10000001' && attribute.repository_id == '14'",
        ] {
            assert!(condition_pins_owner_and_repo(good), "{good}");
        }
        assert!(!condition_pins_owner_and_repo(
            "assertion.repository_owner == 'Firsak' && assertion.repository_visibility == 'x'"
        ));
    }

    #[test]
    fn orphan_wif_provider_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::OrphanWifProvider, &snapshot);
        let provider = |app: &str, description: &str, state: WifState| WorkloadIdentityProvider {
            name: crate::audit::app_wif_provider(&project_id(), app),
            spec: crate::ports::OidcProviderSpec {
                description: description.into(),
                ..match &snapshot.wif_pool {
                    Observed::Ok(providers) => providers[0].spec.clone(),
                    _ => unreachable!("clean() reads the pool"),
                }
            },
            state,
        };
        let long = "a-very-long-application-name-number-one";
        let extra = [
            // The app is gone, its provider is not.
            provider("notes", "", WifState::Active),
            // A long app name: its ID is shortened, the description names it.
            provider(
                long,
                &format!("GitHub Actions of Firsak/x for the zcd app {long}"),
                WifState::Active,
            ),
            // An ID that names no valid app (an app name starts with a letter).
            provider("1abc", "made by hand", WifState::Active),
            // Already deleted: exchanges no token.
            provider("old", "", WifState::Deleted),
        ];
        // Disabled by hand: exchanges no token either.
        let mut disabled = provider("paused", "", WifState::Active);
        disabled.spec.disabled = true;
        if let Observed::Ok(providers) = &mut snapshot.wif_pool {
            providers.extend(extra);
            providers.push(disabled);
            // Not one of zcd's IDs: someone else's provider in the pool.
            let mut foreign = providers[0].clone();
            foreign.name.provider_id = "github".into();
            providers.push(foreign);
        }
        let findings = assert_findings(RuleId::OrphanWifProvider, &snapshot, 3);
        assert_eq!(findings[0].severity, crate::audit::Severity::Warning);
        assert!(findings[0].resource.ends_with("/providers/gh-notes"));
        assert!(
            findings[0]
                .fix
                .starts_with("`zcd down notes --project zcd-home-4f2a1c` deletes it"),
            "{}",
            findings[0].fix
        );
        assert!(
            findings[1].fix.starts_with(&format!("`zcd down {long} ")),
            "{}",
            findings[1].fix
        );
        assert!(
            findings[2]
                .fix
                .starts_with("gcloud iam workload-identity-pools providers delete gh-1abc "),
            "{}",
            findings[2].fix
        );
        // Without the services the rule cannot tell.
        snapshot.services = Observed::Denied("run.services.list".into());
        assert_skipped_perm(RuleId::OrphanWifProvider, &snapshot);
    }

    #[test]
    fn public_secret_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::PublicSecret, &snapshot);
        snapshot.secrets = Observed::Ok(vec![(
            SecretName {
                project: project_id(),
                secret: "blog-preview-htpasswd".into(),
            },
            public_policy("roles/secretmanager.secretAccessor"),
        )]);
        let findings = assert_findings(RuleId::PublicSecret, &snapshot, 1);
        assert!(findings[0].message.starts_with("allUsers has"));
    }

    #[test]
    fn neon_key_secret_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::NeonKeySecret, &snapshot);
        let name = SecretName {
            project: project_id(),
            secret: "zcd-neon-api-key".into(),
        };
        // No binding on the secret: only project-wide Secret Manager access reads it.
        snapshot.secrets = Observed::Ok(vec![(name.clone(), IamPolicy::default())]);
        assert_pass(RuleId::NeonKeySecret, &snapshot);
        // Any binding is an error, a private one too; other secrets are not this rule's.
        let reader = format!(
            "serviceAccount:zcd-run@{}.iam.gserviceaccount.com",
            project_id()
        );
        snapshot.secrets = Observed::Ok(vec![
            (
                name.clone(),
                private_policy("roles/secretmanager.secretAccessor", &reader),
            ),
            (
                SecretName {
                    project: project_id(),
                    secret: "zcd-todo-database-url".into(),
                },
                private_policy("roles/secretmanager.secretAccessor", &reader),
            ),
        ]);
        let findings = assert_findings(RuleId::NeonKeySecret, &snapshot, 1);
        assert_eq!(findings[0].resource, "secret zcd-neon-api-key");
        assert!(
            findings[0].message.starts_with(&format!(
                "{reader} has roles/secretmanager.secretAccessor on"
            )),
            "{}",
            findings[0].message
        );
        assert!(
            findings[0]
                .fix
                .starts_with("gcloud secrets remove-iam-policy-binding zcd-neon-api-key"),
            "{}",
            findings[0].fix
        );
        // A service account stays whole in the command and needs no note.
        assert!(
            findings[0].fix.contains(&format!("--member={reader} "))
                && !findings[0].fix.contains("EMAIL"),
            "{}",
            findings[0].fix
        );
        // A person is masked everywhere zcd prints, so the command names `user:EMAIL` and says
        // where to read the address in full.
        snapshot.secrets = Observed::Ok(vec![(
            name.clone(),
            private_policy(
                "roles/secretmanager.secretAccessor",
                "user:someone@example.com",
            ),
        )]);
        let fix = &assert_findings(RuleId::NeonKeySecret, &snapshot, 1)[0].fix;
        assert!(
            fix.contains("--member=user:EMAIL --role=roles/secretmanager.secretAccessor")
                && fix.contains(
                    "(EMAIL: the address of user:so…@example.com, in full in `gcloud secrets \
                     get-iam-policy zcd-neon-api-key --project "
                ),
            "{fix}"
        );
        snapshot.secrets = Observed::Denied("secretmanager.secrets.getIamPolicy".into());
        assert_skipped_perm(RuleId::NeonKeySecret, &snapshot);
    }

    #[test]
    fn database_secret_bad_and_good() {
        use crate::audit::DatabaseSecret;
        let mut snapshot = clean();
        assert_pass(RuleId::DatabaseSecret, &snapshot);
        let account = crate::reconcile::neon::app_runtime_account(&project_id(), "todo");
        let runtime = account.member().0;
        let good = DatabaseSecret {
            app: "todo".into(),
            name: SecretName {
                project: project_id(),
                secret: "zcd-todo-database-url".into(),
            },
            neon_project: Some("quiet-river-12345678".into()),
            enabled: 1,
            disabled: 0,
            latest: Some(("3".into(), SecretVersionState::Enabled)),
            policy: private_policy("roles/secretmanager.secretAccessor", &runtime),
            account: Some(crate::audit::AppAccount {
                email: account.email(),
                display_name: "zcd runtime of todo".into(),
                zcd: true,
                policy: private_policy(
                    "roles/iam.serviceAccountUser",
                    &format!(
                        "serviceAccount:zcd-killswitch@{}.iam.gserviceaccount.com",
                        project_id()
                    ),
                ),
                ci: Vec::new(),
            }),
        };
        snapshot.database_secrets = Observed::Ok(vec![good.clone()]);
        assert_pass(RuleId::DatabaseSecret, &snapshot);

        let mut two = good.clone();
        two.enabled = 2;
        two.disabled = 1;
        snapshot.database_secrets = Observed::Ok(vec![two]);
        let findings = assert_findings(RuleId::DatabaseSecret, &snapshot, 1);
        assert!(findings[0].message.starts_with("3 active versions"));
        assert!(
            findings[0]
                .fix
                .starts_with("run `zcd neon link quiet-river-12345678`"),
            "{}",
            findings[0].fix
        );
        assert!(findings[0].fix.contains(&account.email()));
        assert!(findings[0].about_other_service("blog"));
        assert!(!findings[0].about_other_service("todo"));

        // `latest` names the newest version: an enabled older one does not help.
        let mut stale = good.clone();
        stale.latest = Some(("4".into(), SecretVersionState::Destroyed));
        snapshot.database_secrets = Observed::Ok(vec![stale]);
        let findings = assert_findings(RuleId::DatabaseSecret, &snapshot, 1);
        assert!(
            findings[0]
                .message
                .starts_with("its newest version 4 is destroyed"),
            "{}",
            findings[0].message
        );

        let mut none = good.clone();
        none.enabled = 0;
        none.policy.bindings.clear();
        snapshot.database_secrets = Observed::Ok(vec![none]);
        let findings = assert_findings(RuleId::DatabaseSecret, &snapshot, 2);
        assert!(findings[0].message.starts_with("no enabled version"));
        assert!(findings[1].message.contains("cannot read it"));

        // The shared zcd-run reading it is a finding: every app of the project runs as it.
        let mut shared = good;
        shared.policy.bindings.push(IamBinding {
            role: "roles/secretmanager.secretAccessor".into(),
            members: vec![
                Principal("user:someone@example.com".into()),
                Principal(format!(
                    "serviceAccount:zcd-run@{}.iam.gserviceaccount.com",
                    project_id()
                )),
            ],
            condition: Some(IamCondition {
                title: "t".into(),
                description: None,
                expression: "true".into(),
                location: None,
            }),
        });
        snapshot.database_secrets = Observed::Ok(vec![shared]);
        let findings = assert_findings(RuleId::DatabaseSecret, &snapshot, 2);
        assert!(
            findings[0].message.starts_with(
                "user:someone@example.com has roles/secretmanager.secretAccessor (conditional)"
            ),
            "{}",
            findings[0].message
        );
        assert!(findings[1].message.starts_with("serviceAccount:zcd-run@"));
        assert!(findings[1].fix.starts_with("run `zcd neon link "));
        snapshot.database_secrets =
            Observed::Denied("the CI identity has no Secret Manager access".into());
        assert_skipped_perm(RuleId::DatabaseSecret, &snapshot);
    }

    #[test]
    fn the_apps_account_must_let_the_kill_switch_act_and_nobody_else_but_its_ci() {
        use crate::audit::{AppAccount, DatabaseSecret};
        let account = crate::reconcile::neon::app_runtime_account(&project_id(), "todo");
        let ks = Principal(format!(
            "serviceAccount:zcd-killswitch@{}.iam.gserviceaccount.com",
            project_id()
        ));
        let ci = Principal("principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/zcd-github/attribute.repo_target/Firsak/todo:prod".into());
        let with_account = |policy: IamPolicy, display_name: &str| DatabaseSecret {
            app: "todo".into(),
            name: SecretName {
                project: project_id(),
                secret: "zcd-todo-database-url".into(),
            },
            neon_project: Some("quiet-river-12345678".into()),
            enabled: 1,
            disabled: 0,
            latest: Some(("1".into(), SecretVersionState::Enabled)),
            policy: private_policy("roles/secretmanager.secretAccessor", &account.member().0),
            account: Some(AppAccount {
                email: account.email(),
                display_name: display_name.into(),
                zcd: display_name == "zcd runtime of todo",
                policy,
                ci: vec![ci.clone()],
            }),
        };
        let mut snapshot = clean();
        let mut fine = IamPolicy::default();
        fine.add_member("roles/iam.serviceAccountUser", &ks);
        fine.add_member("roles/iam.serviceAccountUser", &ci);
        snapshot.database_secrets =
            Observed::Ok(vec![with_account(fine.clone(), "zcd runtime of todo")]);
        assert_pass(RuleId::DatabaseSecret, &snapshot);

        // Whether the kill switch may act as it is `runtime-sa`'s check (for every service that
        // runs as it); this rule says nothing about it.
        let mut no_ks = fine.clone();
        no_ks.remove_member("roles/iam.serviceAccountUser", &ks);
        snapshot.database_secrets = Observed::Ok(vec![with_account(no_ks, "zcd runtime of todo")]);
        assert_pass(RuleId::DatabaseSecret, &snapshot);

        // Anyone else who may act as it (or mint its tokens) can read the password.
        let mut wide = fine.clone();
        wide.add_member(
            "roles/iam.serviceAccountTokenCreator",
            &Principal("user:someone@example.com".into()),
        );
        snapshot.database_secrets = Observed::Ok(vec![with_account(wide, "zcd runtime of todo")]);
        let findings = assert_findings(RuleId::DatabaseSecret, &snapshot, 1);
        assert!(
            findings[0]
                .message
                .starts_with("user:someone@example.com has roles/iam.serviceAccountTokenCreator"),
            "{}",
            findings[0].message
        );
        assert!(
            findings[0]
                .fix
                .starts_with("gcloud iam service-accounts remove-iam-policy-binding")
        );
        assert!(
            findings[0].fix.contains("--member=user:EMAIL --role")
                && findings[0].fix.contains(
                    "(EMAIL: the address of user:so…@example.com, in full in `gcloud iam \
                     service-accounts get-iam-policy "
                ),
            "{}",
            findings[0].fix
        );

        // Missing, or not zcd's.
        let mut missing = with_account(fine.clone(), "zcd runtime of todo");
        missing.account = None;
        snapshot.database_secrets = Observed::Ok(vec![missing]);
        assert!(
            assert_findings(RuleId::DatabaseSecret, &snapshot, 1)[0]
                .message
                .contains("does not exist")
        );
        snapshot.database_secrets = Observed::Ok(vec![with_account(fine, "hand-made")]);
        assert!(
            assert_findings(RuleId::DatabaseSecret, &snapshot, 1)[0]
                .message
                .contains("is not the account zcd made")
        );
    }

    #[test]
    fn credentials_env_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::CredentialsEnv, &snapshot);
        snapshot.local.credentials_env = Some("/home/me/keys/other-sa.json".into());
        let findings = assert_findings(RuleId::CredentialsEnv, &snapshot, 1);
        assert!(findings[0].message.contains("other-sa.json"));
        snapshot.local.github_actions = true;
        assert_skipped(RuleId::CredentialsEnv, &snapshot);
    }

    #[test]
    fn app_secret_bad_and_good() {
        use crate::audit::AppSecretView;
        let mut snapshot = clean();
        assert_pass(RuleId::AppSecret, &snapshot);
        let runtime = crate::reconcile::neon::app_runtime_account(&project_id(), "todo")
            .member()
            .0;
        let good = AppSecretView {
            app: "todo".into(),
            env: "API_KEY".into(),
            name: SecretName {
                project: project_id(),
                secret: "zcd-todo-API_KEY".into(),
            },
            active: 1,
            policy: private_policy("roles/secretmanager.secretAccessor", &runtime),
            bundle: false,
            keys: None,
        };
        snapshot.app_secrets = Observed::Ok(vec![good.clone()]);
        assert_pass(RuleId::AppSecret, &snapshot);

        // Anyone else on the secret's policy is an error, about the app.
        let mut shared = good.clone();
        shared.policy.bindings[0].members.push(Principal(
            "serviceAccount:zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com".into(),
        ));
        snapshot.app_secrets = Observed::Ok(vec![shared]);
        let findings = assert_findings(RuleId::AppSecret, &snapshot, 1);
        assert_eq!(findings[0].severity, Severity::Error);
        assert!(
            findings[0].message.contains("zcd-run@"),
            "{}",
            findings[0].message
        );
        assert!(findings[0].fix.contains("zcd secret set todo API_KEY"));
        assert!(findings[0].about_other_service("blog"));

        // Two active versions: a warning that names the deploy.
        let mut two = good.clone();
        two.active = 2;
        snapshot.app_secrets = Observed::Ok(vec![two]);
        let findings = assert_findings(RuleId::AppSecret, &snapshot, 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert!(findings[0].fix.contains("zcd deploy"));

        // A name zcd.toml lists without its secret.
        snapshot.app_secrets = Observed::Ok(vec![good]);
        snapshot.local.manifest = Some(
            crate::manifest::Manifest::from_toml_str(
                "schema = 1\nname = \"todo\"\nrecipe = \"static\"\n[secrets]\nnames = \
                 [\"API_KEY\", \"STRIPE_KEY\"]\n",
            )
            .expect("manifest"),
        );
        let findings = assert_findings(RuleId::AppSecret, &snapshot, 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].resource, "secret zcd-todo-STRIPE_KEY");
        assert!(findings[0].fix.contains("zcd secret set todo STRIPE_KEY"));

        snapshot.app_secrets = Observed::Denied("Secret Manager access".into());
        assert_skipped_perm(RuleId::AppSecret, &snapshot);
    }

    #[test]
    fn app_secret_bundle_keys_and_readers() {
        use crate::audit::AppSecretView;
        let mut snapshot = clean();
        let runtime = crate::reconcile::neon::app_runtime_account(&project_id(), "todo")
            .member()
            .0;
        let bundle = AppSecretView {
            app: "todo".into(),
            env: "ZCD_SECRETS".into(),
            name: SecretName {
                project: project_id(),
                secret: "zcd-todo-bundle".into(),
            },
            active: 1,
            policy: private_policy("roles/secretmanager.secretAccessor", &runtime),
            bundle: true,
            keys: Some(vec!["API_KEY".into()]),
        };
        snapshot.local.manifest = Some(
            crate::manifest::Manifest::from_toml_str(
                "schema = 1\nname = \"todo\"\nrecipe = \"static\"\n[secrets]\nmode = \
                 \"bundle\"\nnames = [\"API_KEY\", \"STRIPE_KEY\"]\n",
            )
            .expect("manifest"),
        );
        snapshot.app_secrets = Observed::Ok(vec![bundle.clone()]);
        let findings = assert_findings(RuleId::AppSecret, &snapshot, 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert!(
            findings[0].message.contains("no such key"),
            "{}",
            findings[0].message
        );
        assert!(findings[0].message.contains("STRIPE_KEY"));
        assert_eq!(findings[0].resource, "secret zcd-todo-bundle");

        // Another reader of the bundle: an error.
        let mut shared = bundle.clone();
        shared.keys = Some(vec!["API_KEY".into(), "STRIPE_KEY".into()]);
        shared.policy.bindings[0]
            .members
            .push(Principal("user:someone@example.com".into()));
        snapshot.app_secrets = Observed::Ok(vec![shared]);
        let findings = assert_findings(RuleId::AppSecret, &snapshot, 1);
        assert_eq!(findings[0].severity, Severity::Error);
        assert!(
            findings[0].fix.contains("--mode bundle"),
            "{}",
            findings[0].fix
        );

        // Keys not recorded, or no bundle at all.
        let mut unknown = bundle;
        unknown.keys = None;
        snapshot.app_secrets = Observed::Ok(vec![unknown]);
        let findings = assert_findings(RuleId::AppSecret, &snapshot, 1);
        assert!(
            findings[0].message.contains("does not record"),
            "{}",
            findings[0].message
        );
        snapshot.app_secrets = Observed::Ok(Vec::new());
        let findings = assert_findings(RuleId::AppSecret, &snapshot, 1);
        assert!(
            findings[0].message.contains("no bundle secret"),
            "{}",
            findings[0].message
        );
    }

    #[test]
    fn app_secret_of_the_mode_zcd_toml_does_not_use_is_a_leftover() {
        use crate::audit::AppSecretView;
        let mut snapshot = clean();
        let runtime = crate::reconcile::neon::app_runtime_account(&project_id(), "todo")
            .member()
            .0;
        let view = |secret: &str, env: &str, bundle: bool| AppSecretView {
            app: "todo".into(),
            env: env.into(),
            name: SecretName {
                project: project_id(),
                secret: secret.into(),
            },
            active: 1,
            policy: private_policy("roles/secretmanager.secretAccessor", &runtime),
            bundle,
            keys: bundle.then(|| vec!["TEST_A".into()]),
        };
        let separate = view("zcd-todo-TEST_A", "TEST_A", false);
        let bundle = view("zcd-todo-bundle", "ZCD_SECRETS", true);
        let manifest = |mode: &str| {
            crate::manifest::Manifest::from_toml_str(&format!(
                "schema = 1\nname = \"todo\"\nrecipe = \"static\"\n[secrets]\nmode = \
                 \"{mode}\"\nnames = [\"TEST_A\"]\n"
            ))
            .expect("manifest")
        };
        snapshot.app_secrets = Observed::Ok(vec![separate.clone(), bundle.clone()]);

        // Bundle mode: the old separate secret is a leftover, a warning with the rm command.
        snapshot.local.manifest = Some(manifest("bundle"));
        let findings = assert_findings(RuleId::AppSecret, &snapshot, 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].resource, "secret zcd-todo-TEST_A");
        assert!(
            findings[0].message.contains("left over")
                && findings[0].message.contains("1 active version(s)"),
            "{}",
            findings[0].message
        );
        assert!(
            findings[0].fix.contains(&format!(
                "`zcd secret rm todo TEST_A --mode separate --project {}`",
                project_id().as_str()
            )),
            "{}",
            findings[0].fix
        );

        // Separate mode: the bundle is the leftover.
        snapshot.local.manifest = Some(manifest("separate"));
        let findings = assert_findings(RuleId::AppSecret, &snapshot, 1);
        assert_eq!(findings[0].resource, "secret zcd-todo-bundle");
        assert!(
            findings[0].fix.contains(&format!(
                "`zcd secret rm todo <KEY> --mode bundle --project {}` for each key",
                project_id().as_str()
            )),
            "{}",
            findings[0].fix
        );

        // Each mode with only its own secret, or no zcd.toml: no leftover.
        snapshot.app_secrets = Observed::Ok(vec![bundle]);
        snapshot.local.manifest = Some(manifest("bundle"));
        assert_pass(RuleId::AppSecret, &snapshot);
        snapshot.app_secrets = Observed::Ok(vec![separate]);
        snapshot.local.manifest = Some(manifest("separate"));
        assert_pass(RuleId::AppSecret, &snapshot);
        snapshot.local.manifest = None;
        assert_pass(RuleId::AppSecret, &snapshot);
    }
}
