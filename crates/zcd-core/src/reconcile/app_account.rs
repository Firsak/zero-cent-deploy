//! The own runtime account of an app that holds data: `api-neon` and `api-postgres-micro` (it
//! alone reads the database secret) and `api-firestore` (it alone holds `roles/datastore.user`).
//!
//! In a shared project every other app runs as the shared `zcd-run` and every app's CI may act as
//! `zcd-run`, so data access granted to `zcd-run` would be every app's. Such an app's production
//! service therefore runs as `zcd-run-<22 hex of sha256(app)>` ([`app_runtime_account_id`]),
//! which `zcd neon link` or `zcd firestore init` creates. Its identity is its display name
//! `zcd runtime of <app>` **and** the matching hash ([`app_of_account`]): an account that only
//! looks like one is never used. `zcd ci` lets only the app's own CI act as it, the kill switch may
//! act as it (closing a service patches it, which needs actAs; `zcd init` keeps that binding for
//! every such account), and `zcd down` deletes it after the app's services.

use crate::manifest::{Manifest, Recipe};
use crate::plan::sha256_hex;
use crate::ports::{
    IamApi, NewServiceAccount, PortError, Principal, ProjectId, ServiceAccount, ServiceAccountName,
};
use crate::reconcile::init::{ROLE_SA_USER, SA_KILLSWITCH, SA_RUN};

/// Prefix of an app's own runtime account ([`app_runtime_account_id`]).
pub const APP_RUNTIME_PREFIX: &str = "zcd-run-";
/// Hex characters of the app name's SHA-256 in [`app_runtime_account_id`]: as many as an
/// account ID takes (30 characters in all).
pub const APP_RUNTIME_HASH_CHARS: usize = 22;
/// How often a policy write is retried after a concurrent change (etag).
const IAM_ATTEMPTS: u32 = 3;
/// Start of the display name of an app's own runtime account; the app name follows.
const APP_RUNTIME_DISPLAY_PREFIX: &str = "zcd runtime of ";

/// `zcd-run-` and the first 22 hex characters of the SHA-256 of the app name: the runtime account
/// of the production service of an app with its own account, 30 characters for any app name (the
/// longest account ID). Its display name says which app it serves ([`is_apps_account`]); the kill
/// switch computes the same ID (`killswitch/tests/fixtures/app_accounts.json` pins both).
pub fn app_runtime_account_id(app: &str) -> String {
    let hash = sha256_hex(app.as_bytes());
    format!("{APP_RUNTIME_PREFIX}{}", &hash[..APP_RUNTIME_HASH_CHARS])
}

/// [`app_runtime_account_id`] of `app` in `project`.
pub fn app_runtime_account(project: &ProjectId, app: &str) -> ServiceAccountName {
    ServiceAccountName {
        project: project.clone(),
        account_id: app_runtime_account_id(app),
    }
}

/// The app's own runtime account as an IAM member.
pub fn app_runtime_member(project: &ProjectId, app: &str) -> Principal {
    app_runtime_account(project, app).member()
}

/// `true` for an account ID of the form [`app_runtime_account_id`] gives (of any app).
pub fn is_app_runtime_account_id(id: &str) -> bool {
    id.strip_prefix(APP_RUNTIME_PREFIX).is_some_and(|hash| {
        hash.len() == APP_RUNTIME_HASH_CHARS
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// `true` for a recipe whose production service runs as the app's own account.
pub fn uses_own_account(recipe: Recipe) -> bool {
    matches!(
        recipe,
        Recipe::ApiNeon | Recipe::ApiFirestore | Recipe::ApiPostgresMicro
    )
}

/// `true` when the production service of `manifest`'s app runs as the app's own account: a
/// recipe that holds data ([`uses_own_account`]), or any app with app secrets (`[secrets]`), which
/// only that account may read.
pub fn needs_own_account(manifest: &Manifest) -> bool {
    uses_own_account(manifest.recipe) || !manifest.secrets.is_empty()
}

/// The runtime account ID of the production service of `manifest`'s app: its own account for
/// `api-neon`, `api-firestore` and `api-postgres-micro` (they hold data) and for an app with app
/// secrets, else the shared `zcd-run`.
pub fn production_account_id(manifest: &Manifest) -> String {
    if needs_own_account(manifest) {
        app_runtime_account_id(&manifest.name)
    } else {
        SA_RUN.to_owned()
    }
}

/// The command that creates the app's own account for `recipe`, for hints.
pub fn setup_command(recipe: Recipe) -> &'static str {
    match recipe {
        Recipe::ApiFirestore => "zcd firestore init",
        Recipe::ApiPostgresMicro => "zcd postgres init",
        _ => "zcd neon link <neon-project-id>",
    }
}

/// Display name of the account [`app_runtime_account`] creates.
pub fn app_runtime_display_name(app: &str) -> String {
    format!("{APP_RUNTIME_DISPLAY_PREFIX}{app}")
}

/// The app whose own runtime account `account` is: its display name is "zcd runtime of <app>"
/// **and** its ID is [`app_runtime_account_id`] of that app. `None` for any other account,
/// including one that only looks like an app account. The one identity test of `zcd init`,
/// `zcd neon link`, `zcd firestore init`, the deploy check and the audit.
pub fn app_of_account(account: &ServiceAccount) -> Option<&str> {
    let app = account
        .display_name
        .strip_prefix(APP_RUNTIME_DISPLAY_PREFIX)?;
    (app_runtime_account_id(app) == account.name.account_id).then_some(app)
}

/// `true` if `account` is the one zcd made for `app` ([`app_of_account`]): an account with that
/// ID but another name is not zcd's to use.
pub fn is_apps_account(account: &ServiceAccount, app: &str) -> bool {
    app_of_account(account) == Some(app)
}

/// Display name and description of the account [`app_runtime_account`] creates; `purpose` says
/// what only this account may do.
pub fn app_runtime_spec(app: &str, purpose: &str) -> NewServiceAccount {
    NewServiceAccount {
        display_name: app_runtime_display_name(app),
        description: format!("Runtime identity of the zcd app {app}: {purpose}"),
    }
}

/// `serviceAccount:zcd-killswitch@<project>`: it closes services by patching them, which needs
/// actAs on their runtime account.
pub fn killswitch_member(project: &ProjectId) -> Principal {
    ServiceAccountName {
        project: project.clone(),
        account_id: SA_KILLSWITCH.to_owned(),
    }
    .member()
}

/// Creates the app's own account; one created at the same moment is used only when it is the one
/// zcd makes for this app.
pub async fn create_app_account(
    iam: &dyn IamApi,
    account: &ServiceAccountName,
    app: &str,
    purpose: &str,
) -> Result<(), PortError> {
    match iam
        .create_service_account(account, &app_runtime_spec(app, purpose))
        .await
    {
        Ok(_) => Ok(()),
        Err(PortError::AlreadyExists { .. }) => match iam.get_service_account(account).await? {
            Some(found) if is_apps_account(&found, app) => Ok(()),
            _ => Err(PortError::FailedPrecondition {
                message: format!(
                    "service account {} was created meanwhile, but not as zcd's runtime account \
                     of {app}",
                    account.email()
                ),
            }),
        },
        Err(err) => Err(err),
    }
}

/// Adds `member` to `iam.serviceAccountUser` on `account` (read-modify-write with the etag,
/// re-read after a concurrent change).
pub async fn allow_kill_switch(
    iam: &dyn IamApi,
    account: &ServiceAccountName,
    member: &Principal,
) -> Result<(), PortError> {
    let mut attempt = 1;
    loop {
        let mut policy = iam.get_service_account_policy(account).await?;
        if !policy.add_member(ROLE_SA_USER, member) {
            return Ok(());
        }
        match iam.set_service_account_policy(account, &policy).await {
            Ok(_) => return Ok(()),
            Err(PortError::Conflict { .. }) if attempt < IAM_ATTEMPTS => attempt += 1,
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(recipe: &str) -> Manifest {
        Manifest::from_toml_str(&format!(
            "schema = 1\nname = \"todo\"\nrecipe = \"{recipe}\"\n"
        ))
        .expect("manifest")
    }

    #[test]
    fn apps_holding_data_run_as_their_own_account() {
        for recipe in ["api-neon", "api-firestore", "api-postgres-micro"] {
            assert_eq!(
                production_account_id(&manifest(recipe)),
                app_runtime_account_id("todo"),
                "{recipe}"
            );
        }
        assert_eq!(production_account_id(&manifest("static")), SA_RUN);
        // App secrets move any app to its own account.
        let with_secrets = Manifest::from_toml_str(
            "schema = 1\nname = \"todo\"\nrecipe = \"static\"\n[secrets]\nnames = [\"API_KEY\"]\n",
        )
        .expect("manifest");
        assert_eq!(
            production_account_id(&with_secrets),
            app_runtime_account_id("todo")
        );
        assert_eq!(setup_command(Recipe::ApiFirestore), "zcd firestore init");
        assert_eq!(setup_command(Recipe::ApiPostgresMicro), "zcd postgres init");
        assert!(setup_command(Recipe::ApiNeon).starts_with("zcd neon link"));
    }

    #[test]
    fn app_account_ids_are_thirty_characters_of_prefix_and_hash() {
        let id = app_runtime_account_id("todo");
        assert_eq!(id.len(), 30);
        assert!(is_app_runtime_account_id(&id));
        assert!(!is_app_runtime_account_id("zcd-run"));
        assert!(!is_app_runtime_account_id("zcd-run-preview"));
        assert!(!is_app_runtime_account_id(&format!("{id}0")));
    }
}
