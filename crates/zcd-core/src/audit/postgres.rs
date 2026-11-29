//! VM rules of the `api-postgres-micro` recipe, also for any other VM of a zcd project:
//! * `vm-free-tier` (warning): the machine type is not e2-micro, the zone is outside the free
//!   regions, the pd-standard disks of the zcd projects on the billing account add up to more
//!   than 30 GB, or more than one e2-micro runs on it (the free e2-micro and the free 30 GB are
//!   per billing account; a stopped e2-micro does not use the free VM);
//! * `vm-service-account` (error): a VM runs as the project's default compute account, which
//!   holds the editor role;
//! * `vm-firewall` (error): a rule of the zcd network opens Postgres (5432) or SSH (22) to more
//!   than the zcd subnet (other ranges, network tags, service accounts, or every source);
//! * `vm-private-access` (error): Private Google Access is off on the zcd subnet, so the VM can
//!   neither pull its image nor read its password;
//! * `vm-nat` (warning): a Cloud NAT in any network of the project, or a Cloud Router in the zcd
//!   network (billed).
//!
//! The audit inside a deploy reads VMs and the network only for an `api-postgres-micro` app; the
//! other deploys skip these rules (`zcd audit` runs them).

use crate::reconcile::postgres::{
    FREE_DISK_GB, FREE_VM_REGIONS, MACHINE_TYPE, NETWORK, POSTGRES_PORT, POSTGRES_REGION, SUBNET,
    SUBNET_DESCRIPTION, SUBNET_RANGE, is_default_compute_account, pd_standard_gb,
};

use super::snapshot::{Observed, Snapshot};
use super::{Checked, Finding, Outcome, RuleId};

/// SSH: never opened by zcd.
const SSH_PORT: u16 = 22;

/// Skips a VM rule in the audit of a deploy of an app that is not `api-postgres-micro`.
fn only_for_postgres(snapshot: &Snapshot) -> Result<(), Outcome> {
    match &snapshot.postgres {
        Observed::NotApplicable(_) => snapshot.postgres.get().map(|_| ()),
        _ => Ok(()),
    }
}

/// `vm-free-tier`.
pub(super) fn vm_free_tier(snapshot: &Snapshot) -> Checked {
    only_for_postgres(snapshot)?;
    let instances = snapshot.instances.get()?;
    let disks = snapshot.disks.get()?;
    let mut findings = Vec::new();
    for instance in instances {
        let name = &instance.name;
        let resource = format!("VM {} ({})", name.instance, name.zone);
        if !instance.machine_type.is_empty() && instance.machine_type != MACHINE_TYPE {
            findings.push(Finding::new(
                RuleId::VmFreeTier,
                &resource,
                format!(
                    "machine type {}: only an e2-micro is in the free tier",
                    instance.machine_type
                ),
                format!(
                    "stop it, then `gcloud compute instances set-machine-type {} --zone {} \
                     --machine-type {MACHINE_TYPE} --project {}`",
                    name.instance, name.zone, name.project
                ),
            ));
        }
        if !FREE_VM_REGIONS.contains(&name.region()) {
            findings.push(Finding::new(
                RuleId::VmFreeTier,
                &resource,
                format!(
                    "zone {} is outside {}: the free e2-micro exists only there",
                    name.zone,
                    FREE_VM_REGIONS.join(", ")
                ),
                "recreate the VM in one of those regions (zcd uses us-central1)",
            ));
        }
    }
    // The other zcd projects on the billing account; without them only this project counts,
    // and the rule passes only on what it saw.
    let (account, unread) = match &snapshot.account_compute {
        Observed::Ok(account) => (Some(account), None),
        Observed::NotApplicable(_) => (None, None),
        other => (None, other.get().err()),
    };
    let own_gb = pd_standard_gb(disks);
    let mut places = vec![format!("{} {own_gb} GB", snapshot.project)];
    let mut total = own_gb;
    if let Some(account) = account {
        total += account.disks_gb();
        places.extend(
            account
                .disks
                .iter()
                .map(|(project, size)| format!("{project} {size} GB")),
        );
    }
    if total > FREE_DISK_GB {
        findings.push(Finding::new(
            RuleId::VmFreeTier,
            format!("disks of {}", snapshot.project),
            format!(
                "{total} GB of pd-standard on the billing account ({}): the free tier covers \
                 {FREE_DISK_GB} GB-month per billing account, the rest is billed",
                places.join(", ")
            ),
            "delete disks nothing needs (`gcloud compute disks list`), or keep the data disk of a \
             removed app only as long as you need it",
        ));
    }
    let micros = |up: bool| -> Vec<String> {
        instances
            .iter()
            .filter(|instance| instance.machine_type == MACHINE_TYPE && instance.status.up() == up)
            .map(|instance| format!("{} ({})", instance.name.instance, snapshot.project))
            .collect()
    };
    let mut running = micros(true);
    let mut stopped = micros(false);
    if let Some(account) = account {
        running.extend(account.running.iter().cloned());
        stopped.extend(account.stopped.iter().cloned());
    }
    if running.len() > 1 {
        let stopped_text = if stopped.is_empty() {
            String::new()
        } else {
            format!(
                "; the stopped e2-micro VM(s) {} do not use the free VM while stopped (check \
                 Google's free tier page)",
                stopped.join(", ")
            )
        };
        findings.push(Finding::new(
            RuleId::VmFreeTier,
            "e2-micro VMs of the billing account",
            format!(
                "{} e2-micro VMs run in zcd projects on the billing account ({}): only one per \
                 billing account is free, the others are billed (VMs of projects that are not \
                 zcd's count too){stopped_text}",
                running.len(),
                running.join(", ")
            ),
            "keep one database VM running per billing account; stop or remove the others, or \
             move those apps to api-neon or api-firestore",
        ));
    }
    match unread {
        Some(outcome) if findings.is_empty() => Err(outcome),
        _ => Ok(findings),
    }
}

/// `vm-service-account`.
pub(super) fn vm_service_account(snapshot: &Snapshot) -> Checked {
    only_for_postgres(snapshot)?;
    let instances = snapshot.instances.get()?;
    Ok(instances
        .iter()
        .filter(|instance| {
            instance
                .service_accounts
                .iter()
                .any(|email| is_default_compute_account(email))
        })
        .map(|instance| {
            let name = &instance.name;
            Finding::new(
                RuleId::VmServiceAccount,
                format!("VM {} ({})", name.instance, name.zone),
                "runs as the default compute account, which holds the editor role on the \
                 project: anything on the VM can change the whole project",
                format!(
                    "stop it and give it an account of its own: `gcloud compute instances \
                     set-service-account {} --zone {} --service-account <account> --scopes \
                     cloud-platform --project {}` (a zcd database VM gets one from `zcd postgres \
                     init`)",
                    name.instance, name.zone, name.project
                ),
            )
        })
        .collect())
}

/// The senders of `rule` beyond the zcd subnet: zcd makes only the exact subnet range, so any
/// other range, any network tag (it can match other VMs of the network) and any service account
/// counts as wider.
fn wide_sources(rule: &crate::ports::Firewall) -> Vec<String> {
    if rule.any_source() {
        return vec!["any address (the rule names no source)".to_owned()];
    }
    let mut wide: Vec<String> = rule
        .source_ranges
        .iter()
        .filter(|range| range.as_str() != SUBNET_RANGE)
        .cloned()
        .collect();
    wide.extend(
        rule.source_tags
            .iter()
            .map(|tag| format!("the network tag {tag}")),
    );
    wide.extend(
        rule.source_service_accounts
            .iter()
            .map(|account| format!("the service account {account}")),
    );
    wide
}

/// `vm-firewall`.
pub(super) fn vm_firewall(snapshot: &Snapshot) -> Checked {
    let view = snapshot.postgres.get()?;
    let mut findings = Vec::new();
    for rule in &view.firewalls {
        for (port, what) in [(POSTGRES_PORT, "Postgres"), (SSH_PORT, "SSH")] {
            if !rule.allows_tcp(port) {
                continue;
            }
            let wide = wide_sources(rule);
            if wide.is_empty() {
                continue;
            }
            findings.push(Finding::new(
                RuleId::VmFirewall,
                format!("firewall rule {} ({NETWORK})", rule.name),
                format!(
                    "opens {what} (TCP {port}) to {}: only the zcd subnet {SUBNET_RANGE} may reach \
                     the database VMs, and zcd never opens SSH",
                    wide.join(", ")
                ),
                format!(
                    "`gcloud compute firewall-rules delete {} --project {}` (zcd postgres init \
                     makes the rule it needs again)",
                    rule.name, snapshot.project
                ),
            ));
        }
    }
    Ok(findings)
}

/// `vm-private-access`.
pub(super) fn vm_private_access(snapshot: &Snapshot) -> Checked {
    let view = snapshot.postgres.get()?;
    Ok(match &view.subnet {
        Some(subnet)
            if subnet.description == SUBNET_DESCRIPTION && !subnet.private_google_access =>
        {
            vec![Finding::new(
                RuleId::VmPrivateAccess,
                format!("subnet {SUBNET} ({POSTGRES_REGION})"),
                "Private Google Access is off: the database VMs have no external address, so \
                 they can neither pull their image nor read their password",
                format!(
                    "`gcloud compute networks subnets update {SUBNET} --region {POSTGRES_REGION} \
                     --enable-private-ip-google-access --project {}`",
                    snapshot.project
                ),
            )]
        }
        _ => Vec::new(),
    })
}

/// `vm-nat`.
pub(super) fn vm_nat(snapshot: &Snapshot) -> Checked {
    let view = snapshot.postgres.get()?;
    Ok(view
        .routers
        .iter()
        .filter(|router| !router.nats.is_empty() || router.network == NETWORK)
        .map(|router| {
            let message = if router.nats.is_empty() {
                "a Cloud Router in the zcd network: zcd needs none (for what a Cloud NAT on it \
                 costs, see Google's VPC pricing page)"
                    .to_owned()
            } else {
                format!(
                    "Cloud NAT {} in the network {}: the database VMs need no internet access, \
                     and Cloud NAT is not part of the free tier (see Google's VPC pricing page)",
                    router.nats.join(", "),
                    router.network
                )
            };
            Finding::new(
                RuleId::VmNat,
                format!("router {} ({})", router.name, router.region),
                message,
                format!(
                    "`gcloud compute routers delete {} --region {} --project {}` (or remove the \
                     NAT if something else needs the router)",
                    router.name, router.region, snapshot.project
                ),
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::fixtures::{
        assert_findings, assert_pass, assert_skipped_perm, clean, project_id,
    };
    use crate::audit::snapshot::PostgresView;
    use crate::ports::{
        AttachedDisk, Disk, Firewall, FirewallAllow, Instance, InstanceName, InstanceStatus,
        ProjectId, Router, Subnetwork,
    };
    use crate::reconcile::postgres::AccountCompute;

    fn vm(name: &str, zone: &str, machine: &str, account: &str) -> Instance {
        let mut vm = Instance::bare(
            InstanceName {
                project: project_id(),
                zone: zone.into(),
                instance: name.into(),
            },
            InstanceStatus::Running,
        );
        vm.machine_type = machine.into();
        vm.service_accounts = vec![account.into()];
        vm.disks = vec![AttachedDisk {
            device_name: "persistent-disk-0".into(),
            disk: name.into(),
            size_gb: 10,
            boot: true,
            auto_delete: true,
        }];
        vm
    }

    fn disk(name: &str, size_gb: u64) -> Disk {
        Disk {
            project: project_id(),
            location: "us-central1-a".into(),
            name: name.into(),
            disk_type: "pd-standard".into(),
            size_gb,
            users: Vec::new(),
            labels: Default::default(),
            attached_before: false,
        }
    }

    fn rule(name: &str, port: &str, source: &str) -> Firewall {
        Firewall {
            project: project_id(),
            name: name.into(),
            description: String::new(),
            network: NETWORK.into(),
            direction: "INGRESS".into(),
            priority: 1000,
            source_ranges: vec![source.into()],
            source_tags: Vec::new(),
            source_service_accounts: Vec::new(),
            target_tags: Vec::new(),
            target_service_accounts: Vec::new(),
            destination_ranges: Vec::new(),
            allowed: vec![FirewallAllow {
                protocol: "tcp".into(),
                ports: vec![port.into()],
            }],
            denies: false,
            disabled: false,
        }
    }

    fn subnet(private: bool) -> Subnetwork {
        Subnetwork {
            project: project_id(),
            region: POSTGRES_REGION.into(),
            name: SUBNET.into(),
            description: SUBNET_DESCRIPTION.into(),
            network: NETWORK.into(),
            ip_cidr_range: SUBNET_RANGE.into(),
            private_google_access: private,
        }
    }

    const OWN: &str = "zcd-db-0123456789abcdef012345@zcd-home-4f2a1c.iam.gserviceaccount.com";

    #[test]
    fn free_tier_wants_one_e2_micro_in_the_us_and_30_gb() {
        let mut snapshot = clean();
        snapshot.instances = Observed::Ok(vec![vm("pg", "us-central1-a", "e2-micro", OWN)]);
        snapshot.disks = Observed::Ok(vec![disk("pg", 10), disk("pg-data", 20)]);
        assert_pass(RuleId::VmFreeTier, &snapshot);

        snapshot.instances = Observed::Ok(vec![vm("big", "europe-west1-b", "e2-small", OWN)]);
        snapshot.disks = Observed::Ok(vec![disk("pg", 10), disk("pg-data", 21)]);
        let findings = assert_findings(RuleId::VmFreeTier, &snapshot, 3);
        assert!(findings[0].message.contains("e2-small"));
        assert!(findings[1].message.contains("europe-west1-b"));
        assert!(findings[2].message.starts_with("31 GB of pd-standard"));

        // The free e2-micro and the free 30 GB are per billing account: the other zcd projects
        // on it count.
        let mut two = clean();
        two.instances = Observed::Ok(vec![vm("zcd-pg-todo-vm", "us-central1-a", "e2-micro", OWN)]);
        two.disks = Observed::Ok(vec![
            disk("zcd-pg-todo-vm", 10),
            disk("zcd-pg-todo-data", 10),
        ]);
        let other = ProjectId::parse("zcd-other-000001").expect("project");
        two.account_compute = Observed::Ok(AccountCompute {
            running: vec![format!("zcd-pg-notes-vm ({other})")],
            stopped: vec![format!("zcd-pg-old-vm ({other})")],
            disks: vec![(other.to_string(), 20)],
        });
        let findings = assert_findings(RuleId::VmFreeTier, &two, 2);
        assert!(
            findings[0]
                .message
                .starts_with("40 GB of pd-standard on the billing account"),
            "{}",
            findings[0]
        );
        assert!(findings[0].message.contains("zcd-other-000001 20 GB"));
        assert!(
            findings[1].message.starts_with("2 e2-micro VMs"),
            "{}",
            findings[1]
        );
        assert!(
            findings[1]
                .message
                .contains("zcd-pg-notes-vm (zcd-other-000001)")
        );
        assert!(
            findings[1]
                .message
                .contains("zcd-pg-old-vm (zcd-other-000001) do not use the free VM while stopped")
        );

        // Stopped e2-micros elsewhere leave the free VM to this one.
        two.account_compute = Observed::Ok(AccountCompute {
            stopped: vec![format!("zcd-pg-notes-vm ({other})")],
            ..AccountCompute::default()
        });
        assert_pass(RuleId::VmFreeTier, &two);

        // Without the other projects, a pass is not claimed; findings of this project stay.
        two.account_compute = Observed::Failed("VMs of zcd-other-000001: unavailable".into());
        assert!(matches!(
            crate::audit::evaluate_rule(RuleId::VmFreeTier, &two).outcome,
            crate::audit::Outcome::Unknown { .. }
        ));
        two.disks = Observed::Ok(vec![disk("big", 31)]);
        assert_findings(RuleId::VmFreeTier, &two, 1);
    }

    #[test]
    fn a_deploy_of_another_recipe_skips_the_vm_rules() {
        let mut snapshot = clean();
        snapshot.instances = Observed::Ok(vec![vm(
            "big",
            "europe-west1-b",
            "e2-small",
            "123456789012-compute@developer.gserviceaccount.com",
        )]);
        snapshot.postgres = Observed::NotApplicable("not an api-postgres-micro deploy".into());
        snapshot.account_compute =
            Observed::NotApplicable("not an api-postgres-micro deploy".into());
        for rule in [
            RuleId::VmFreeTier,
            RuleId::VmServiceAccount,
            RuleId::VmFirewall,
            RuleId::VmNat,
        ] {
            assert!(
                matches!(
                    crate::audit::evaluate_rule(rule, &snapshot).outcome,
                    crate::audit::Outcome::Skipped { .. }
                ),
                "{rule:?}"
            );
        }
    }

    #[test]
    fn the_default_compute_account_is_an_error() {
        let mut snapshot = clean();
        snapshot.instances = Observed::Ok(vec![vm("pg", "us-central1-a", "e2-micro", OWN)]);
        assert_pass(RuleId::VmServiceAccount, &snapshot);
        snapshot.instances = Observed::Ok(vec![vm(
            "pg",
            "us-central1-a",
            "e2-micro",
            "123456789012-compute@developer.gserviceaccount.com",
        )]);
        let findings = assert_findings(RuleId::VmServiceAccount, &snapshot, 1);
        assert!(findings[0].message.contains("editor role"));
        snapshot.instances = Observed::Denied("CI".into());
        assert_skipped_perm(RuleId::VmServiceAccount, &snapshot);
    }

    #[test]
    fn firewall_rules_may_open_postgres_only_to_the_subnet_and_never_ssh() {
        let mut snapshot = clean();
        let zcd = rule("zcd-pg-todo-5432", "5432", SUBNET_RANGE);
        let mut view = PostgresView {
            firewalls: vec![zcd.clone()],
            ..PostgresView::default()
        };
        snapshot.postgres = Observed::Ok(view.clone());
        assert_pass(RuleId::VmFirewall, &snapshot);

        // No source at all means every address; network tags and service accounts are wider.
        let mut open = zcd.clone();
        open.source_ranges = Vec::new();
        let mut tagged = zcd.clone();
        tagged.name = "tagged".into();
        tagged.source_tags = vec!["web".into()];
        let mut accounts = zcd;
        accounts.name = "accounts".into();
        accounts.source_service_accounts = vec!["x@p.iam.gserviceaccount.com".into()];
        view.firewalls = vec![open, tagged, accounts];
        snapshot.postgres = Observed::Ok(view.clone());
        let findings = assert_findings(RuleId::VmFirewall, &snapshot, 3);
        assert!(
            findings[0].message.contains("to any address"),
            "{}",
            findings[0]
        );
        assert!(findings[1].message.contains("the network tag web"));
        assert!(
            findings[2]
                .message
                .contains("the service account x@p.iam.gserviceaccount.com")
        );
        view.firewalls = vec![
            rule("open-pg", "5432", "0.0.0.0/0"),
            rule("ssh", "22", "35.235.240.0/20"),
            rule("web", "443", "0.0.0.0/0"),
        ];
        snapshot.postgres = Observed::Ok(view);
        let findings = assert_findings(RuleId::VmFirewall, &snapshot, 2);
        assert!(
            findings[0]
                .message
                .contains("Postgres (TCP 5432) to 0.0.0.0/0")
        );
        assert!(findings[1].message.contains("SSH (TCP 22)"));
    }

    #[test]
    fn private_google_access_must_stay_on() {
        let mut snapshot = clean();
        snapshot.postgres = Observed::Ok(PostgresView {
            subnet: Some(subnet(true)),
            ..PostgresView::default()
        });
        assert_pass(RuleId::VmPrivateAccess, &snapshot);
        snapshot.postgres = Observed::Ok(PostgresView {
            subnet: Some(subnet(false)),
            ..PostgresView::default()
        });
        let findings = assert_findings(RuleId::VmPrivateAccess, &snapshot, 1);
        assert!(
            findings[0]
                .fix
                .contains("--enable-private-ip-google-access")
        );
        snapshot.postgres = Observed::NotApplicable("not an api-postgres-micro deploy".into());
        assert!(matches!(
            crate::audit::evaluate_rule(RuleId::VmPrivateAccess, &snapshot).outcome,
            crate::audit::Outcome::Skipped { .. }
        ));
    }

    #[test]
    fn a_cloud_nat_in_any_network_is_a_warning() {
        let mut snapshot = clean();
        assert_pass(RuleId::VmNat, &snapshot);
        let router = |name: &str, network: &str, nats: &[&str]| Router {
            project: project_id(),
            region: POSTGRES_REGION.into(),
            name: name.into(),
            network: network.into(),
            nats: nats.iter().map(|nat| (*nat).to_owned()).collect(),
        };
        snapshot.postgres = Observed::Ok(PostgresView {
            routers: vec![
                router("nat-router", NETWORK, &["nat-1"]),
                router("default-nat", "default", &["nat-2"]),
                // A bare router of another network (a VPN, say) is not zcd's business.
                router("vpn", "default", &[]),
                router("bare", NETWORK, &[]),
            ],
            ..PostgresView::default()
        });
        let findings = assert_findings(RuleId::VmNat, &snapshot, 3);
        assert!(
            findings[0]
                .message
                .contains("Cloud NAT nat-1 in the network zcd-net")
        );
        assert!(
            findings[1]
                .message
                .contains("Cloud NAT nat-2 in the network default")
        );
        assert!(
            findings[2]
                .message
                .starts_with("a Cloud Router in the zcd network")
        );
    }
}
