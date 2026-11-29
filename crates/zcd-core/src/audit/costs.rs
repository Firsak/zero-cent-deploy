//! Rules about resources that cost money outside Cloud Run: Artifact Registry (AR total),
//! Secret Manager versions, log retention, scanning APIs, VMs (free tier) and the Hosting
//! egress quota.

use std::collections::BTreeMap;

use crate::killswitch_image::SYSTEM_REPOSITORY;
use crate::ks_guard::KILLSWITCH_SERVICE;
use crate::ports::NEVER_ENABLE;

use super::snapshot::Snapshot;
use super::{
    AR_TOTAL_WARN_BYTES, Checked, FREE_SECRET_VERSIONS, Finding, HOSTING_FREE_BYTES_PER_DAY,
    HOSTING_WARN_PERCENT, MAX_IMAGES_PER_PACKAGE, MAX_LOG_RETENTION_DAYS, RuleId,
};

/// Bytes as MB with one decimal (`412.3 MB`).
fn megabytes(bytes: u64) -> String {
    let tenths = bytes / 100_000;
    format!("{}.{} MB", tenths / 10, tenths % 10)
}

/// Bytes as MiB with one decimal.
fn mebibytes(bytes: u64) -> String {
    let tenths = bytes * 10 / (1024 * 1024);
    format!("{}.{} MiB", tenths / 10, tenths % 10)
}

pub(super) fn images(snapshot: &Snapshot) -> Checked {
    let repositories = snapshot.repositories.get()?;
    let mut findings = Vec::new();
    for view in repositories {
        let name = &view.repository.name;
        let mut per_package: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for image in &view.images {
            let digests = per_package.entry(image.package.as_str()).or_default();
            if !digests.contains(&image.digest.as_str()) {
                digests.push(image.digest.as_str());
            }
        }
        for (package, digests) in per_package {
            if digests.len() <= MAX_IMAGES_PER_PACKAGE {
                continue;
            }
            let image = format!(
                "{}-docker.pkg.dev/{}/{}/{package}",
                name.location, name.project, name.repository
            );
            let finding = Finding::new(
                RuleId::Images,
                image.clone(),
                format!(
                    "{} image versions stored; zcd keeps {MAX_IMAGES_PER_PACKAGE} (storage beyond \
                     the free 0.5 GB is billed)",
                    digests.len()
                ),
                format!(
                    "`zcd deploy` prunes to {MAX_IMAGES_PER_PACKAGE} after each deploy; delete \
                     older versions now with `gcloud artifacts docker images delete \
                     {image}@<digest> --project {}`",
                    name.project
                ),
            );
            // A package is named like its service. The system repository holds the kill
            // switch's image, which the dispatch service of scheduled rebuilds shares: its
            // findings belong to the kill switch, not to the app being deployed.
            findings.push(finding.about(if name.repository == SYSTEM_REPOSITORY {
                KILLSWITCH_SERVICE
            } else {
                package
            }));
        }
    }
    Ok(findings)
}

pub(super) fn ar_total(snapshot: &Snapshot) -> Checked {
    let sizes = snapshot.ar_bytes.get()?;
    let total: u64 = sizes.iter().map(|(_, bytes)| bytes).sum();
    if total <= AR_TOTAL_WARN_BYTES {
        return Ok(Vec::new());
    }
    let parts: Vec<String> = sizes
        .iter()
        .filter(|(_, bytes)| *bytes > 0)
        .map(|(project, bytes)| format!("{project} {}", megabytes(*bytes)))
        .collect();
    Ok(vec![Finding::new(
        RuleId::ArTotal,
        "Artifact Registry (all zcd projects)",
        format!(
            "{} stored in total ({}); the free 0.5 GB is shared by the billing account, so the \
             next images will be billed",
            megabytes(total),
            parts.join(", ")
        ),
        "deploy once more in each project (`zcd deploy` keeps 2 versions per package) or delete \
         unused packages with `zcd down <app>`; right after a delete Google lowers the stored size \
         only over several hours (up to about 12 h), so check again later",
    )])
}

pub(super) fn secret_versions(snapshot: &Snapshot) -> Checked {
    let counts = snapshot.secret_versions.get()?;
    let total: usize = counts.iter().map(|(_, count)| count).sum();
    if total <= FREE_SECRET_VERSIONS {
        return Ok(Vec::new());
    }
    let parts: Vec<String> = counts
        .iter()
        .filter(|(_, count)| *count > 0)
        .map(|(project, count)| format!("{project}: {count}"))
        .collect();
    Ok(vec![Finding::new(
        RuleId::SecretVersions,
        "Secret Manager (all zcd projects)",
        format!(
            "{total} active secret versions in the zcd projects ({}): Google gives each billing \
             account {FREE_SECRET_VERSIONS} free (enabled and disabled versions count, per \
             location; destroyed ones are free), each further one costs about 0.06 USD a \
             month. Secrets of non-zcd projects on the same billing account count too",
            parts.join(", ")
        ),
        "destroy versions that are no longer needed (`gcloud secrets versions destroy <version> \
         --secret <secret> --project <project>`) or delete the secrets of apps you removed \
         (`zcd down <app>`)",
    )])
}

pub(super) fn log_retention(snapshot: &Snapshot) -> Checked {
    let bucket = snapshot.log_bucket.get()?;
    if bucket.retention_days <= MAX_LOG_RETENTION_DAYS {
        return Ok(Vec::new());
    }
    let project = &snapshot.project;
    let fix = if bucket.locked {
        "the bucket is locked, so its retention cannot be lowered; route new logs to a 30-day \
         bucket instead"
            .to_owned()
    } else {
        format!(
            "run `zcd init --project {project}`, or `gcloud logging buckets update _Default \
             --location=global --retention-days={MAX_LOG_RETENTION_DAYS} --project {project}`"
        )
    };
    Ok(vec![Finding::new(
        RuleId::LogRetention,
        format!("log bucket _Default ({project})"),
        format!(
            "logs are kept {} days; storage beyond {MAX_LOG_RETENTION_DAYS} days is billed",
            bucket.retention_days
        ),
        fix,
    )])
}

pub(super) fn scanning_apis(snapshot: &Snapshot) -> Checked {
    let enabled = snapshot.enabled_apis.get()?;
    let project = &snapshot.project;
    Ok(NEVER_ENABLE
        .iter()
        .filter(|api| enabled.contains(**api))
        .map(|api| {
            Finding::new(
                RuleId::ScanningApis,
                format!("API {api}"),
                "enabled: every pushed image is scanned and each scan is billed",
                format!("gcloud services disable {api} --project {project}"),
            )
        })
        .collect())
}

pub(super) fn vm_disk_type(snapshot: &Snapshot) -> Checked {
    let disks = snapshot.disks.get()?;
    Ok(disks
        .iter()
        .filter(|disk| disk.disk_type != "pd-standard")
        .map(|disk| {
            Finding::new(
                RuleId::VmDiskType,
                format!("disk {} ({})", disk.name, disk.location),
                format!(
                    "type {}: only pd-standard is in the free tier",
                    disk.disk_type
                ),
                "recreate the disk as pd-standard (snapshot, then `gcloud compute disks create \
                 --type=pd-standard --source-snapshot=...`)",
            )
        })
        .collect())
}

pub(super) fn vm_external_ip(snapshot: &Snapshot) -> Checked {
    let instances = snapshot.instances.get()?;
    Ok(instances
        .iter()
        .filter(|instance| instance.external_access)
        .map(|instance| {
            let name = &instance.name;
            let ips = if instance.external_ips.is_empty() {
                String::new()
            } else {
                format!(" ({})", instance.external_ips.join(", "))
            };
            Finding::new(
                RuleId::VmExternalIp,
                format!("VM {} ({})", name.instance, name.zone),
                format!(
                    "has an external IP address{ips}: external IPv4 addresses are billed and \
                     expose the VM"
                ),
                format!(
                    "gcloud compute instances delete-access-config {} --zone {} --project {} \
                     --access-config-name=\"external-nat\"",
                    name.instance, name.zone, name.project
                ),
            )
        })
        .collect())
}

pub(super) fn hosting_egress(snapshot: &Snapshot) -> Checked {
    let bytes = *snapshot.hosting_bytes.get()?;
    let threshold = HOSTING_FREE_BYTES_PER_DAY * HOSTING_WARN_PERCENT / 100;
    if bytes < threshold {
        return Ok(Vec::new());
    }
    Ok(vec![Finding::new(
        RuleId::HostingEgress,
        format!("Firebase Hosting ({})", snapshot.project),
        format!(
            "{} sent in the last 24 h, {}% of the free {} per day; above it Hosting \
             egress is billed",
            mebibytes(bytes),
            bytes * 100 / HOSTING_FREE_BYTES_PER_DAY,
            mebibytes(HOSTING_FREE_BYTES_PER_DAY)
        ),
        "check what is downloaded so often (large files, bots); long `max-age` for assets \
         keeps repeat views in browser caches",
    )])
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::super::fixtures::*;
    use super::*;
    use crate::audit::Observed;
    use crate::ports::{Disk, DockerImage, Instance, InstanceName, InstanceStatus, ProjectId};

    fn image(package: &str, digest: &str) -> DockerImage {
        DockerImage {
            package: package.into(),
            digest: digest.into(),
            tags: Vec::new(),
            size_bytes: 10_000_000,
            uploaded_at: UNIX_EPOCH,
        }
    }

    #[test]
    fn images_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::Images, &snapshot);
        if let Observed::Ok(repositories) = &mut snapshot.repositories {
            repositories[0].images.push(image("blog", "sha256:c"));
        }
        let findings = assert_findings(RuleId::Images, &snapshot, 1);
        assert_eq!(
            findings[0].resource,
            "europe-west1-docker.pkg.dev/zcd-home-4f2a1c/zcd-apps/blog"
        );
        assert!(findings[0].message.starts_with("3 image versions"));
        // A package is named like its service: only the deploy of `blog` stops on it.
        assert!(!findings[0].about_other_service("blog"));
        assert!(findings[0].about_other_service("shop"));

        // The kill switch's image is about the kill switch: only `zcd audit` fails on it, the
        // deploy of an app sees a warning.
        let mut snapshot = clean();
        if let Observed::Ok(repositories) = &mut snapshot.repositories {
            let mut system = repositories[0].clone();
            system.repository.name.location = "us-central1".into();
            system.repository.name.repository = SYSTEM_REPOSITORY.into();
            system.images = ["sha256:a", "sha256:b", "sha256:c"]
                .into_iter()
                .map(|digest| image("killswitch", digest))
                .collect();
            repositories.push(system);
        }
        let findings = assert_findings(RuleId::Images, &snapshot, 1);
        assert!(findings[0].resource.ends_with("/zcd-system/killswitch"));
        assert!(findings[0].about_other_service("blog"));
        assert!(!findings[0].about_other_service(KILLSWITCH_SERVICE));
    }

    #[test]
    fn ar_total_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::ArTotal, &snapshot);
        let other = ProjectId::parse("zcd-other-000001").expect("project");
        snapshot.ar_bytes = Observed::Ok(vec![(project_id(), 250_000_000), (other, 160_000_000)]);
        let findings = assert_findings(RuleId::ArTotal, &snapshot, 1);
        assert!(findings[0].message.starts_with("410.0 MB stored"));
    }

    #[test]
    fn secret_versions_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::SecretVersions, &snapshot);
        let other = ProjectId::parse("zcd-other-000001").expect("project");
        snapshot.secret_versions = Observed::Ok(vec![(project_id(), 4), (other.clone(), 2)]);
        assert_pass(RuleId::SecretVersions, &snapshot);
        snapshot.secret_versions = Observed::Ok(vec![(project_id(), 4), (other, 3)]);
        let findings = assert_findings(RuleId::SecretVersions, &snapshot, 1);
        let message = &findings[0].message;
        assert!(message.starts_with("7 active secret versions"), "{message}");
        assert!(message.contains("zcd-other-000001: 3"), "{message}");
        assert!(message.contains("non-zcd projects"), "{message}");
        snapshot.secret_versions = Observed::Denied("CI".into());
        assert_skipped_perm(RuleId::SecretVersions, &snapshot);
    }

    #[test]
    fn log_retention_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::LogRetention, &snapshot);
        if let Observed::Ok(bucket) = &mut snapshot.log_bucket {
            bucket.retention_days = 31;
        }
        let findings = assert_findings(RuleId::LogRetention, &snapshot, 1);
        assert!(findings[0].fix.contains("--retention-days=30"));
    }

    #[test]
    fn scanning_apis_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::ScanningApis, &snapshot);
        if let Observed::Ok(apis) = &mut snapshot.enabled_apis {
            apis.insert("containerscanning.googleapis.com".into());
            apis.insert("ondemandscanning.googleapis.com".into());
        }
        assert_findings(RuleId::ScanningApis, &snapshot, 2);
    }

    #[test]
    fn vm_disk_type_bad_and_good() {
        let mut snapshot = clean();
        let disk = |disk_type: &str| Disk {
            project: project_id(),
            location: "us-central1-a".into(),
            name: "pg".into(),
            disk_type: disk_type.into(),
            size_gb: 10,
            users: vec!["pg-micro".into()],
            labels: Default::default(),
            attached_before: false,
        };
        snapshot.disks = Observed::Ok(vec![disk("pd-standard")]);
        assert_pass(RuleId::VmDiskType, &snapshot);
        snapshot.disks = Observed::Ok(vec![disk("pd-balanced")]);
        assert_findings(RuleId::VmDiskType, &snapshot, 1);
    }

    #[test]
    fn vm_external_ip_bad_and_good() {
        let mut snapshot = clean();
        let vm = |external: bool| Instance {
            name: InstanceName {
                project: project_id(),
                zone: "us-central1-a".into(),
                instance: "pg-micro".into(),
            },
            status: InstanceStatus::Running,
            external_access: external,
            external_ips: if external {
                vec!["34.1.2.3".into()]
            } else {
                Vec::new()
            },
            machine_type: String::new(),
            labels: Default::default(),
            tags: Vec::new(),
            service_accounts: Vec::new(),
            network_interfaces: Vec::new(),
            disks: Vec::new(),
            deletion_protection: false,
            metadata: Default::default(),
            last_start: None,
        };
        snapshot.instances = Observed::Ok(vec![vm(false)]);
        assert_pass(RuleId::VmExternalIp, &snapshot);
        snapshot.instances = Observed::Ok(vec![vm(true)]);
        let findings = assert_findings(RuleId::VmExternalIp, &snapshot, 1);
        assert!(findings[0].message.contains("34.1.2.3"));
    }

    #[test]
    fn hosting_egress_bad_and_good() {
        let mut snapshot = clean();
        assert_pass(RuleId::HostingEgress, &snapshot);
        snapshot.hosting_bytes = Observed::Ok(HOSTING_FREE_BYTES_PER_DAY * 79 / 100);
        assert_pass(RuleId::HostingEgress, &snapshot);
        snapshot.hosting_bytes = Observed::Ok(300 * 1024 * 1024);
        let findings = assert_findings(RuleId::HostingEgress, &snapshot, 1);
        assert!(findings[0].message.starts_with("300.0 MiB sent"));
        assert!(findings[0].message.contains("83%"));
    }
}
