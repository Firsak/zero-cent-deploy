//! Firestore rules: the database (`firestore-database`), its security rules (`firestore-rules`)
//! and who may read or write its data (`datastore-access`). All warnings: none of them stops a
//! deploy.

use crate::reconcile::firestore::{
    DATA_ROLES, DEFAULT_DATABASE, RULES_RELEASE, remove_binding_command,
};
use crate::reconcile::init::{DEFAULT_REGION, LABEL_REGION};

use super::snapshot::{Observed, Snapshot};
use super::{Checked, Finding, RuleId};

/// The command that sets up Firestore for an app, for fixes.
const INIT: &str = "run `zcd firestore init` in the repository of the api-firestore app";

/// `firestore-database`: only `(default)` gets Firestore's free quota, it sits in the project
/// region (where the services run), and delete protection is on.
pub(super) fn firestore_database(snapshot: &Snapshot) -> Checked {
    let view = snapshot.firestore.get()?;
    let meta = snapshot.project_meta.get()?;
    let region = meta
        .labels
        .get(LABEL_REGION)
        .map_or(DEFAULT_REGION, String::as_str);
    let mut findings = Vec::new();
    for database in &view.databases {
        let resource = format!("Firestore database {}", database.id);
        if database.id != DEFAULT_DATABASE {
            findings.push(Finding::new(
                RuleId::FirestoreDatabase,
                &resource,
                format!(
                    "a named database: only {DEFAULT_DATABASE} gets Firestore's free quota, so \
                     this one is billed from its first read, write and stored byte"
                ),
                format!(
                    "move its data into {DEFAULT_DATABASE} and delete it (`gcloud firestore \
                     databases delete --database={} --project {}`)",
                    database.id, snapshot.project
                ),
            ));
            continue;
        }
        if database.location != region {
            findings.push(Finding::new(
                RuleId::FirestoreDatabase,
                &resource,
                format!(
                    "it is in {}, the project's services run in {region}: every request crosses \
                     regions (slower; what Google bills for that traffic is not verified), and \
                     the location can never change",
                    database.location
                ),
                format!(
                    "keep it if the latency is fine; otherwise move the data to a project of the \
                     app's own (`zcd init --isolated <app>`), where `zcd firestore init` creates \
                     the database in {region}"
                ),
            ));
        }
        if !database.delete_protection {
            findings.push(Finding::new(
                RuleId::FirestoreDatabase,
                &resource,
                "delete protection is off: one wrong command deletes the database with all its \
                 data",
                INIT,
            ));
        }
    }
    Ok(findings)
}

/// `firestore-rules`: the project has Firebase, so its public web config reaches Firestore from
/// any browser unless the rules deny it. zcd's apps use IAM, which the rules do not apply to.
pub(super) fn firestore_rules(snapshot: &Snapshot) -> Checked {
    let view = snapshot.firestore.get()?;
    if !view.databases.iter().any(|db| db.id == DEFAULT_DATABASE) {
        return Ok(Vec::new());
    }
    let resource = format!("Firestore database {DEFAULT_DATABASE} ({RULES_RELEASE})");
    let open = "anyone with the project's public Firebase web config may read and write the \
                data and use up the free quota";
    let finding = match &view.rules {
        Some(rules) if rules.deny_all => return Ok(Vec::new()),
        Some(rules) => Finding::new(
            RuleId::FirestoreRules,
            &resource,
            format!(
                "its security rules ({}) are not zcd's deny-all rules: zcd cannot tell what they \
                 allow; if they allow a client anything, {open}",
                rules.ruleset
            ),
            "if no browser or mobile client relies on them, run `zcd firestore init \
             --replace-rules` in the repository of the api-firestore app: it replaces them with \
             deny-all rules (clients that rely on them lose access)"
                .to_owned(),
        ),
        None => Finding::new(
            RuleId::FirestoreRules,
            &resource,
            format!(
                "no security rules are released for it: zcd cannot tell what Firestore enforces \
                 for clients; if it lets them in, {open}"
            ),
            format!("{INIT}: it releases deny-all rules"),
        ),
    };
    Ok(vec![finding])
}

/// `datastore-access`: a Firestore data role held by anything but zcd's own account of an app
/// (`zcd-run`, which every app and every app's CI may act as, another account, a person) reads
/// or writes the data of every app in the project. Once the project has a database, so does a
/// broad role (editor, Firebase admin, import/export) of a service account (Google's own agents
/// apart): whatever runs as that account reaches the data too.
pub(super) fn datastore_access(snapshot: &Snapshot) -> Checked {
    let access = snapshot.data_access.get()?;
    let has_database =
        matches!(&snapshot.firestore, Observed::Ok(view) if !view.databases.is_empty());
    Ok(access
        .grants
        .iter()
        .filter(|grant| !access.app_accounts.contains(&grant.member))
        .filter(|grant| has_database || DATA_ROLES.contains(&grant.role.as_str()))
        .map(|grant| {
            let (member, role) = (&grant.member, &grant.role);
            let what = if DATA_ROLES.contains(&role.as_str()) {
                format!("{member} holds {role}")
            } else {
                format!("{member} holds {role}, which includes Firestore data")
            };
            Finding::new(
                RuleId::DatastoreAccess,
                format!("project {} ({role})", snapshot.project),
                format!(
                    "{what}{}: it can reach the Firestore data of every app in the project; only \
                     the own account of an api-firestore app should (`zcd firestore init` grants \
                     it)",
                    if grant.condition.is_some() {
                        " (while its condition holds)"
                    } else {
                        ""
                    }
                ),
                format!(
                    "remove it unless it is needed: {}",
                    remove_binding_command(
                        &snapshot.project,
                        member,
                        role,
                        grant.condition.as_ref()
                    )
                ),
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use crate::audit::fixtures::*;
    use crate::audit::snapshot::{DataGrant, Observed, RulesView};
    use crate::audit::{RuleId, Snapshot};
    use crate::ports::FirestoreDatabase;

    fn with_database(snapshot: &mut Snapshot, id: &str, location: &str, protected: bool) {
        let Observed::Ok(view) = &mut snapshot.firestore else {
            panic!("firestore is observed");
        };
        view.databases.push(FirestoreDatabase {
            project: project_id(),
            id: id.into(),
            location: location.into(),
            database_type: "FIRESTORE_NATIVE".into(),
            delete_protection: protected,
        });
    }

    fn set_rules(snapshot: &mut Snapshot, rules: Option<RulesView>) {
        let Observed::Ok(view) = &mut snapshot.firestore else {
            panic!("firestore is observed");
        };
        view.rules = rules;
    }

    #[test]
    fn firestore_database_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::FirestoreDatabase, &snapshot);
        with_database(&mut snapshot, "(default)", "europe-west1", true);
        assert_pass(RuleId::FirestoreDatabase, &snapshot);

        let mut far = clean();
        with_database(&mut far, "(default)", "nam5", false);
        let findings = assert_findings(RuleId::FirestoreDatabase, &far, 2);
        assert!(
            findings[0].message.contains("crosses regions"),
            "{}",
            findings[0]
        );
        assert!(findings[1].message.contains("delete protection is off"));

        let mut named = clean();
        with_database(&mut named, "analytics", "europe-west1", true);
        let findings = assert_findings(RuleId::FirestoreDatabase, &named, 1);
        assert!(
            findings[0].message.contains("free quota"),
            "{}",
            findings[0]
        );

        let mut denied = clean();
        denied.firestore = Observed::Denied("no permission".into());
        assert_skipped_perm(RuleId::FirestoreDatabase, &denied);
    }

    #[test]
    fn firestore_rules_must_deny_every_client_once_default_exists() {
        // No database: nothing to protect, whatever the rules.
        assert_pass(RuleId::FirestoreRules, &clean());

        let mut snapshot = clean();
        with_database(&mut snapshot, "(default)", "europe-west1", true);
        let findings = assert_findings(RuleId::FirestoreRules, &snapshot, 1);
        assert!(findings[0].message.contains("no security rules"));

        set_rules(
            &mut snapshot,
            Some(RulesView {
                ruleset: "projects/zcd-home-4f2a1c/rulesets/open".into(),
                deny_all: false,
            }),
        );
        let findings = assert_findings(RuleId::FirestoreRules, &snapshot, 1);
        assert!(findings[0].message.contains("rulesets/open"));
        assert!(findings[0].message.contains("public Firebase web config"));

        set_rules(
            &mut snapshot,
            Some(RulesView {
                ruleset: "projects/zcd-home-4f2a1c/rulesets/zcd".into(),
                deny_all: true,
            }),
        );
        assert_pass(RuleId::FirestoreRules, &snapshot);
    }

    fn grant(member: &str, role: &str) -> DataGrant {
        DataGrant {
            member: member.into(),
            role: role.into(),
            condition: None,
        }
    }

    fn grants(snapshot: &mut Snapshot) -> &mut Vec<DataGrant> {
        let Observed::Ok(access) = &mut snapshot.data_access else {
            panic!("data access is observed");
        };
        &mut access.grants
    }

    #[test]
    fn datastore_access_belongs_to_app_accounts_only() {
        let own = crate::reconcile::app_account::app_runtime_member(&project_id(), "todo").0;
        let mut snapshot = clean();
        grants(&mut snapshot).push(grant(&own, "roles/datastore.user"));
        let Observed::Ok(access) = &mut snapshot.data_access else {
            panic!("data access is observed");
        };
        access.app_accounts.insert(own);
        assert_pass(RuleId::DatastoreAccess, &snapshot);

        grants(&mut snapshot).push(grant(
            "serviceAccount:zcd-run@zcd-home-4f2a1c.iam.gserviceaccount.com",
            "roles/datastore.user",
        ));
        grants(&mut snapshot).push(DataGrant {
            condition: Some(crate::ports::IamCondition {
                title: "until-2027".into(),
                description: None,
                expression: "request.time < timestamp('2027-01-01T00:00:00Z')".into(),
                location: None,
            }),
            ..grant("user:me@example.com", "roles/datastore.viewer")
        });
        let findings = assert_findings(RuleId::DatastoreAccess, &snapshot, 2);
        assert!(findings[0].message.contains("zcd-run@"), "{}", findings[0]);
        assert!(findings[0].fix.contains("remove-iam-policy-binding"));
        assert!(
            !findings[0].fix.contains("--condition"),
            "{}",
            findings[0].fix
        );
        // A `'` in the expression: gcloud reads the condition from a file, whose lines are shown.
        assert!(
            findings[1].fix.contains(
                "--member='user:EMAIL' --role=roles/datastore.viewer \
                 --condition-from-file=condition.yaml`, with these lines in condition.yaml: \
                 `expression: \"request.time < timestamp('2027-01-01T00:00:00Z')\"`, `title: \
                 \"until-2027\"` (EMAIL: the address of user:…@example.com, in full in `gcloud \
                 projects get-iam-policy "
            ),
            "{}",
            findings[1].fix
        );
        assert!(
            !findings[1].fix.contains("--condition='"),
            "{}",
            findings[1].fix
        );

        // A plain condition goes inline, in one quoted word.
        let mut plain = clean();
        grants(&mut plain).push(DataGrant {
            condition: Some(crate::ports::IamCondition {
                title: "until-2027".into(),
                description: Some("temporary".into()),
                expression: "request.time < timestamp(\"2027-01-01T00:00:00Z\")".into(),
                location: None,
            }),
            ..grant("user:me@example.com", "roles/datastore.viewer")
        });
        let findings = assert_findings(RuleId::DatastoreAccess, &plain, 1);
        assert!(
            findings[0].fix.contains(
                "--condition='expression=request.time < \
                 timestamp(\"2027-01-01T00:00:00Z\"),title=until-2027,description=temporary'`"
            ),
            "{}",
            findings[0].fix
        );

        let mut ci = clean();
        ci.data_access = Observed::Denied("the CI identity has no IAM access".into());
        assert_skipped_perm(RuleId::DatastoreAccess, &ci);
    }

    #[test]
    fn broad_roles_of_service_accounts_count_once_a_database_exists() {
        let compute = "serviceAccount:123-compute@developer.gserviceaccount.com";
        let mut snapshot = clean();
        grants(&mut snapshot).push(grant(compute, "roles/editor"));
        // No database: an editor role is no Firestore matter.
        assert_pass(RuleId::DatastoreAccess, &snapshot);
        with_database(&mut snapshot, "(default)", "europe-west1", true);
        let findings = assert_findings(RuleId::DatastoreAccess, &snapshot, 1);
        assert!(
            findings[0]
                .message
                .contains("which includes Firestore data"),
            "{}",
            findings[0]
        );
    }
}
