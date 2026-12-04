# Removing things, and seeing the cost

How to remove one app or everything zcd created, and where to see what it cost.

**On this page:** [Remove one app](#remove-one-app) · [Remove everything](#remove-everything) ·
[See the cost](#see-the-cost)

## Remove one app

`zcd down <name>` (in the app's repository, or with `--project`) plans removing one app; `zcd apply
<plan-id>` runs it.

**It removes:**

- the app's Cloud Run services (the app and `<name>-preview`), their images and the Hosting rewrites
  to them;
- its secrets with all versions (for example its app secrets, an `api-neon` connection string or the GitHub token of
  scheduled rebuilds) and the preview password file on this machine;
- the app's own runtime account (`api-neon`, `api-firestore`, `api-postgres-micro`);
- its CI access and its GitHub OIDC provider `gh-<name>` (Google keeps a deleted provider for 30 days;
  a later `zcd ci` restores it);
- its Cloud Scheduler jobs, and the schedule lines of its workflow file only when `zcd down` runs in the
  app's repository or gets `--repo <dir>`: with `--project` from anywhere else, remove those lines yourself;
- for `api-postgres-micro`: the VM with its boot disk, its reserved address, its firewall rule and the
  VM's own account;
- shared parts, once no other app uses them: the scheduled-rebuild path (the service `zcd-dispatch` and
  the accounts `zcd-dispatch` and `zcd-scheduler`), the Postgres image copy, and the zcd network with its
  subnet.

**It keeps:**

- the project and its billing link, the budget, the kill switch, its state bucket and the image
  repositories;
- the Hosting sites and custom domains, DNS records, the Workload Identity pool;
- a Firestore database or Postgres data disk (unless `--delete-data=<name>`), a Neon project;
- the GitHub token itself at GitHub;
- your own files (`zcd.toml`, the rest of the workflow).

**Checking that it is gone.** After the apply, `zcd down` searches Google's asset index (it lags about
45 s, so it retries) and ends with "Asset Search finds nothing labelled zcd-project=<name>" when no
resource of the app is left; `zcd ls` shows the remaining services and `zcd audit` reports what still
looks wrong. A second `zcd down <name>` answers "nothing to delete", with one exception: Cloud Run holds the
subnet of an `api-postgres-micro` app for 1-2 hours after its services are gone. The first `zcd down` says
so; run it again after that to remove the subnet and the network.

## Remove everything

> [!CAUTION]
> Never leave DNS records pointing at Firebase without a bound domain: a CNAME left pointing at
> `<site>.web.app` (or an A record at Firebase) without a bound domain lets someone else take the subdomain
> over. That is why step 1 removes the records before the custom domain.

In this order:

1. **Custom domains.** Remove their DNS records first, while the custom domain is still bound in
   Firebase and the project still exists. Remove the custom domain in Firebase only after that.
   - On Cloudflare, `zcd domain <domain> --rollback` (then `zcd apply <plan-id>`) puts the A, AAAA and
     CNAME records back as they were before Firebase, or removes them for a domain that had none; it needs
     the backup that `--apply-dns` saved, on this machine or in the project's state bucket (readable only
     while billing is linked), and leaves TXT records, so delete those yourself.
   - With another DNS provider, delete them all by hand.
   - Once the setup is complete, `zcd domain <domain>` lists no records any more, so go by this list:
     - the address record: the CNAME to `<site>.web.app` of a subdomain, or the A record
       `199.36.158.100` of an apex;
     - on an apex, the ownership TXT `hosting-site=<site>`;
     - the TXT record `_acme-challenge.<domain>`.
2. **Every app:** `zcd down <name>`.
3. **The GitHub token of scheduled rebuilds:** revoke it at GitHub (Settings, Developer settings,
   Fine-grained tokens). `zcd down` deletes only zcd's copy in Secret Manager.
4. **A Neon database:** `zcd down` never touches Neon; delete the Neon project in the Neon console if
   nothing else needs it, and `zcd neon logout` deletes the stored Neon key file. A key kept with
   `--store secret-manager` goes with its project, or `gcloud secrets delete zcd-neon-api-key --project
   <project-id>` deletes it.
5. **The project:** `gcloud projects delete <project-id>` (for `zcd init --isolated` projects too). That
   also removes the kill switch, and it unlinks billing from the project, which frees one of the billing
   account's project links. Google keeps a deleted project for 30 days (`gcloud projects undelete` brings
   it back) and then deletes it for good, data included.
6. **The budget** belongs to the billing account and outlives the project: delete `zcd budget
   <project-id>` under Billing, Budgets & alerts.

## See the cost

The cost shows in the console under Billing, Reports: choose the billing account and filter by Projects.
`zcd ls` and `zcd dashboard` show this month's spend of each zcd project too. All of it lags by up to 10 to
12 hours, see [Kill switch](kill-switch.md#kill-switch-and-traffic-tripwire).
