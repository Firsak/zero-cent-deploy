//! The end of an app's Cloud SQL instance in its paid project, in three steps a plan lists one by
//! one: an export of the app's database as a SQL dump into a bucket of the paid project (it stays
//! as long as the project does), deletion protection off, the instance deleted with all its data.
//! `zcd down <app> --delete-data=<app>` in the paid project and `zcd graduate --abort
//! --delete-data=<app>` both use it; an instance the move never restored into is empty, and an
//! abort deletes it without the export.

use crate::ks_state::Timestamp;
use crate::manifest::LABEL_PROJECT;
use crate::ports::{
    Bucket, BucketSpec, BucketsApi, CloudSqlApi, PortError, Principal, ProjectId, ProjectNumber,
    SqlInstanceName, SqlOperationOutcome,
};

use super::create::SQL_DATABASE;

/// Role of the instance's own account on the export bucket.
const ROLE_OBJECT_ADMIN: &str = "roles/storage.objectAdmin";
/// Waits for the export operation, each up to the adapter's polling deadline.
const EXPORT_WAITS: u32 = 120;

/// The bucket the exports of the paid project go to.
pub fn export_bucket(paid: ProjectNumber) -> String {
    format!("zcd-sql-export-{}", paid.0)
}

/// A bucket of zcd's predictable names (anyone may create one first) is used only when it is
/// the paid project's (number `number`, when the answer names one) and carries zcd's label for
/// `app`.
pub fn check_owned(bucket: &Bucket, number: ProjectNumber, app: &str) -> Result<(), PortError> {
    let other = bucket.project_number.filter(|found| *found != number);
    let label = bucket.labels.get(LABEL_PROJECT).map(String::as_str);
    if other.is_some() || label != Some(app) {
        return Err(PortError::FailedPrecondition {
            message: format!(
                "bucket gs://{} is not the one zcd made for {app} in project number {} ({}): zcd \
                 uses and deletes only its own; delete or rename that bucket if it is yours",
                bucket.name,
                number.0,
                match other {
                    Some(found) => format!("it belongs to project number {}", found.0),
                    None => format!("it has no label {LABEL_PROJECT}={app}"),
                }
            ),
        });
    }
    Ok(())
}

/// The bucket `name` when it exists and is the paid project's own ([`check_owned`]); `None`
/// when it does not exist.
pub async fn owned_bucket(
    buckets: &dyn BucketsApi,
    name: &str,
    number: ProjectNumber,
    app: &str,
) -> Result<Option<Bucket>, PortError> {
    match buckets.get_bucket(name).await? {
        Some(found) => check_owned(&found, number, app).map(|()| Some(found)),
        None => Ok(None),
    }
}

/// `gs://<bucket>/<instance>-<time>.sql.gz`: one object per export, never overwritten.
pub fn export_uri(bucket: &str, instance: &str, at: &Timestamp) -> String {
    let stamp: String = at
        .as_str()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    format!("gs://{bucket}/{instance}-{stamp}.sql.gz")
}

/// The region in a connection name `<project>:<region>:<instance>`.
fn region_of(connection: &str) -> Option<&str> {
    connection.split(':').nth(1).filter(|part| !part.is_empty())
}

/// Exports the app's database of `name` to a new object of [`export_bucket`]; returns its URI.
/// The bucket is made when missing (labelled for the app), and the instance's own account may
/// write objects there.
pub async fn export(
    cloudsql: &dyn CloudSqlApi,
    buckets: &dyn BucketsApi,
    name: &SqlInstanceName,
    number: ProjectNumber,
    app: &str,
    at: &Timestamp,
) -> Result<String, PortError> {
    let instance = cloudsql
        .get_instance(name)
        .await?
        .ok_or_else(|| PortError::NotFound {
            resource: format!("Cloud SQL instance {}", name.instance),
        })?;
    let bucket = export_bucket(number);
    let location = region_of(&instance.connection_name)
        .unwrap_or("us-central1")
        .to_owned();
    if owned_bucket(buckets, &bucket, number, app).await?.is_none() {
        let spec = BucketSpec {
            name: bucket.clone(),
            location,
            labels: [(LABEL_PROJECT.to_owned(), app.to_owned())].into(),
        };
        match buckets.create_bucket(&name.project, &spec).await {
            Ok(_) => {}
            Err(PortError::AlreadyExists { .. }) => {
                // Taken meanwhile: used only when it is ours.
                owned_bucket(buckets, &bucket, number, app)
                    .await?
                    .ok_or_else(|| PortError::Conflict {
                        resource: format!("bucket gs://{bucket}"),
                    })?;
            }
            Err(err) => return Err(err),
        }
    }
    let member = Principal(format!("serviceAccount:{}", instance.service_account_email));
    let mut policy = buckets.get_bucket_policy(&bucket).await?;
    if policy.add_member(ROLE_OBJECT_ADMIN, &member) {
        buckets.set_bucket_policy(&bucket, &policy).await?;
    }
    let uri = export_uri(&bucket, &name.instance, at);
    let operation = cloudsql.export_database(name, SQL_DATABASE, &uri).await?;
    for _ in 0..EXPORT_WAITS {
        match cloudsql.wait_operation(&operation).await? {
            SqlOperationOutcome::Done => return Ok(uri),
            SqlOperationOutcome::StillRunning => {}
            SqlOperationOutcome::Failed { message } => {
                return Err(PortError::FailedPrecondition {
                    message: format!(
                        "the export of Cloud SQL instance {} failed: {message}",
                        name.instance
                    ),
                });
            }
        }
    }
    Err(PortError::Unavailable {
        message: format!(
            "the export of Cloud SQL instance {} did not finish",
            name.instance
        ),
    })
}

/// Turns deletion protection off (nothing to do for a missing instance).
pub async fn unprotect(
    cloudsql: &dyn CloudSqlApi,
    name: &SqlInstanceName,
) -> Result<(), PortError> {
    match cloudsql.get_instance(name).await? {
        Some(instance) if instance.deletion_protection => {
            cloudsql.set_deletion_protection(name, false).await?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Deletes the instance with all its data; `false` when it was gone already.
pub async fn delete(cloudsql: &dyn CloudSqlApi, name: &SqlInstanceName) -> Result<bool, PortError> {
    match cloudsql.delete_instance(name).await {
        Ok(()) => Ok(true),
        Err(PortError::NotFound { .. }) => Ok(false),
        Err(err) => Err(err),
    }
}

/// The plan's text of the export.
pub fn export_text(project: &ProjectId, number: ProjectNumber, instance: &str) -> String {
    format!(
        "export the database of Cloud SQL instance {instance} as a SQL dump to gs://{}/ (the \
         bucket stays with project {project})",
        export_bucket(number)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_never_overwrite_one_another() {
        let a = Timestamp::parse("2026-12-14T10:00:00Z").expect("time");
        let b = Timestamp::parse("2026-12-14T10:00:01Z").expect("time");
        let bucket = export_bucket(ProjectNumber(222));
        assert_eq!(bucket, "zcd-sql-export-222");
        let first = export_uri(&bucket, "zcd-shop", &a);
        assert_eq!(
            first,
            "gs://zcd-sql-export-222/zcd-shop-20261214T100000Z.sql.gz"
        );
        assert_ne!(first, export_uri(&bucket, "zcd-shop", &b));
        assert_eq!(region_of("p:europe-west1:zcd-shop"), Some("europe-west1"));
        assert_eq!(region_of("nonsense"), None);
    }
}
