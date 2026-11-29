# Recipe: api-postgres-micro

An API in Cloud Run whose data lives in Postgres on its own small VM: an e2-micro in
`us-central1`, the machine Google's free tier covers once per billing account. The VM has no
external address; the service reaches it over a private subnet through Direct VPC egress, and
zcd keeps the password and the connection string in Secret Manager. Example:
[`examples/api-postgres-micro`](../examples/api-postgres-micro).

**Status: experimental.** This recipe has been run live in a test project only; some parts are
still unverified. See "Verified live, and what is not yet" at the end.

## Cost

Free only while all of this holds (Google's free tier page):

- **One e2-micro per billing account and month**, in `us-west1`, `us-central1` or `us-east1`.
  The allowance belongs to the billing account, not to the project: **any other project on the
  same billing account that runs an e2-micro uses it up**. A second e2-micro is billed.
  `zcd postgres init` reads the VMs of the other zcd projects on the same billing account and
  refuses while one of them runs an e2-micro, naming it; it refuses a second VM in the same
  project outright. Google counts the allowance by time, not by instance: the hours of all e2-micros
  on the account are free up to the hours of the month (Google's free tier page). A stopped
  e2-micro uses none, so zcd only mentions it; running it next to this VM is billed.
  Projects that are not zcd's stay invisible to zcd. The plan still needs your confirmation:
  `--accept-free-tier-vm`.
- **30 GB-month of pd-standard** per billing account: the VM's 10 GB boot disk plus its data
  disk (10 GB by default, `--disk-size` up to 20). The pd-standard disks of the project and of
  the other zcd projects on the same billing account count too; zcd refuses a plan that would go
  over 30 GB and names the projects. A data disk that `zcd down` kept keeps counting.
- **Secret Manager: 6 active secret versions** per billing account. This recipe keeps two (the
  password and the connection string), one version each; `zcd audit` counts them across your
  zcd projects.
- **Artifact Registry: 0.5 GB** of storage. The copy of the Postgres image (see "The image")
  counts toward it next to the app's own images.
- **Direct VPC egress** has no separate fee; standard VPC network rates apply to the traffic
  (Google's Cloud Run Direct VPC egress page). The service and the VM sit in the same region, but
  Cloud Run picks its own zones: **whether Google bills traffic between the service and the VM
  across zones has not been verified at volume** (a small test API over three days showed no such
  line in the billing report); check Google's VPC network pricing page.
- A project with a VPC network shows Network Intelligence Center resource-hours in its billing
  report. Google's Network Intelligence Center pricing page lists those modules at a 100 %
  discount for all users, with 90 days' notice before any change: they appear as a cost and the
  same amount as a saving, and the budget counts both.
- No external address and no Cloud NAT exist: the VM needs neither (for what they would cost,
  see Google's VPC network pricing page). `zcd audit` warns when a Cloud NAT appears in any
  network of the project, or a Cloud Router in the zcd network.
- Cloud Run scales to zero; a small API stays inside the free tier like any other zcd app.
  Requests that go straight to `*.run.app` pay for egress: route the API under a Hosting site
  (`[route]`) and share that URL.

**The kill switch stops the VM.** At 50 % of the budget it closes the service (ingress internal)
and stops every VM of the project, this one included; its disks and data stay (and keep counting
toward the 30 GB; what a stopped VM costs: Google's Compute Engine pricing page). `zcd revive`
starts the VM again and reopens the service.

**With the hard stop on**, the kill switch unlinks billing at 100 % of the budget. Google may then
delete the project's resources for good, **the data disk included** (check Google's page on
disabling billing); `zcd postgres init` says so in its plan.

## Region

Everything runs in `us-central1`: the VM in zone `us-central1-a`, the service next to it. That
is the recipe's region whatever the project's region is: `region` in zcd.toml may be left out or
set to `us-central1`, and `zcd audit` knows the exception. When the zcd project's region is
another one, the app's container images still go to the repository in the project region, so the
service pulls them across regions; Google may bill that transfer (not verified; see Google's
Artifact Registry pricing page). A project of its own avoids it: `zcd init --isolated <name>
--region us-central1`, with `isolated = true` in zcd.toml.

## Setup

1. **Database.** In the app's repository:

   ```sh
   zcd postgres init                          # refused: shows the warning and the flag
   zcd postgres init --accept-free-tier-vm    # plans it
   zcd postgres init --accept-free-tier-vm --disk-size 15
   ```

   It prints a plan; `zcd apply <plan-id>`:
   - enables the Compute Engine API when it is off;
   - creates the VPC network `zcd-net` (custom mode) and its subnet `zcd-net-us-central1`
     (`10.80.0.0/24`) with Private Google Access; one network per project, shared by its
     api-postgres-micro apps. A network or subnet of that name that zcd did not make is refused;
   - creates the firewall rule `zcd-pg-<name>-5432`: TCP 5432 from the subnet to the VM's
     network tag only. Nothing else is opened: no SSH, no other port, no `0.0.0.0/0`. A rule of
     that name that was changed is patched back in place. See "Who can reach the database";
   - reserves the internal address `zcd-pg-<name>-ip` in the subnet, so the connection string
     never changes;
   - creates the app's own runtime account (see "Its own runtime account") and lets the kill
     switch act as it;
   - creates the VM's own service account `zcd-db-<hash>` ("zcd database VM of <name>"), never
     the default compute account, with `roles/artifactregistry.reader` on `zcd-system` and
     `roles/logging.logWriter` on the project; nothing else;
   - copies the official `postgres:17-alpine` image into `zcd-system` (see "The image");
   - creates the secrets `zcd-<name>-db-password` (readable only by the VM's account) and
     `zcd-<name>-database-url` (readable only by the app's account), draws a random password and
     stores it in the first and the connection string in the second, one version each;
   - creates the VM `zcd-pg-<name>-vm`: e2-micro, Container-Optimized OS, no external address,
     Shielded VM, deletion protection on, a 10 GB pd-standard boot disk and the data disk
     `zcd-pg-<name>-data` (pd-standard), which is never deleted with the VM (its auto-delete is
     off; when it was turned on, `zcd postgres init` and `zcd down` turn it off again).

   Running it again prints "0 changes". The first start of the VM formats the data disk and
   starts Postgres, which takes a few minutes. Only a disk without data is ever formatted: one
   zcd created together with the VM, or a kept zcd data disk that was never attached. A kept
   disk that was attached before and has no file system stops Postgres from starting; it is
   never formatted over.
2. **Deploy.** `zcd deploy` as for any app (the first deploy prints a plan as well), then
   `zcd route` for the Hosting rewrite. A deploy refuses before it builds anything when the
   subnet, the VM or the connection string is missing, or the VM is not running, with the hint to
   run `zcd postgres init` (or `zcd revive` after a budget trip).
3. **CI** (optional). Run `zcd ci` after `zcd postgres init`, as for api-neon. Deploys from CI
   never read Secret Manager or Compute Engine.

The image copy runs `docker buildx` on your machine and pushes to
`us-central1-docker.pkg.dev`; docker must be able to push there (`gcloud auth configure-docker
us-central1-docker.pkg.dev`).

## zcd.toml

```toml
schema = 1
name = "todo-api"                    # Cloud Run service and zcd-project label
recipe = "api-postgres-micro"
project = "zcd-home-4f2a1c"          # the project `zcd init` planned
region = "us-central1"               # optional: the recipe's only region

[run]
port = 8080
command = "python app.py"            # python: required unless a Procfile has `web:`

[route]
domain = "zcd-home-4f2a1c.web.app"
path = "/todo-api"

[db]
kind = "postgres-micro"
env = "DATABASE_URL"                 # the default; any upper-case variable name
```

## How the service reaches the database

- The production revision has Direct VPC egress into `zcd-net-us-central1` for private ranges
  only: traffic to the VM's internal address goes through the subnet, everything else leaves as
  before. No Serverless VPC Access connector is used.
- It carries `[db].env` (default `DATABASE_URL`) as a reference to the `latest` version of
  `zcd-<name>-database-url`: `postgres://app:<password>@<internal address>:5432/app`. Cloud Run
  reads it when an instance starts; it is never in the image, the plan, the workflow or zcd's
  output. The connection is not encrypted; it never leaves the private subnet.
- **Who can reach the database.** The firewall rule admits the whole zcd subnet: an ingress
  rule cannot tell Cloud Run services apart (Google's Direct VPC egress page lists network tags
  and service identity in ingress rules as not supported). Any Cloud Run service of the project
  can be attached to any subnet of the project, because Cloud Run's own service agent uses the
  subnet, not the service's account. So **in a shared project another app's service could
  reach port 5432 of this VM**; what keeps it out is the strong random password, which only
  this app's account can read. A subnet per app would not change that. To give the database a
  project of its own, use an isolated project: `zcd init --isolated <name> --region
  us-central1` and `isolated = true` in zcd.toml.
- **New credentials.** When a secret version is missing or no longer matches, `zcd postgres init`
  stores a new password and connection string and restarts the VM. Running instances of the
  service keep the old connection string until Cloud Run replaces them: run `zcd deploy` after
  that apply (the plan says so).
- **The local check before a deploy runs the image without the variable.** The app must start
  and answer its route path without a database; connect on the first request that needs it
  (the example does).
- A Cloud Run service of a zcd app runs at most 2 instances. Each instance takes several
  addresses of the subnet (Google's Direct VPC egress page), which the `/24` leaves room for,
  also for several apps.

## The VM

- Container-Optimized OS runs Postgres in a container, started by a systemd unit that zcd's
  cloud-init file writes (`templates/postgres-micro/cloud-init.yaml`). zcd does not use the
  container declaration of the Compute Engine console: Google deprecated the agent behind it.
- At every boot the VM fetches the password from Secret Manager with its own account (over
  Private Google Access, without internet access) into a file only the Postgres container
  reads, mounts the data disk at `/mnt/disks/zcd-pgdata`, starts Postgres and sets the
  password of the role `app`, with statement logging off for that session. So a kept data disk
  works with new credentials, and a restart picks up a new password; `zcd postgres init` also
  restarts a VM that started before the newest password.
- **The start-up configuration stays current.** zcd writes a revision number next to the
  VM's cloud-init file (metadata item `zcd-pg-startup-revision`) and raises it only when a new
  version of zcd changes what the VM does. When a VM's revision is missing (a VM created by an
  older zcd) or lower, `zcd postgres init` plans to rewrite the configuration. The apply changes
  only the `user-data` item, the revision and the VM's last start time as Google reports it
  (`zcd-pg-startup-written`), with the fingerprint of its read, and keeps every other metadata
  item as it is; the data disk is not touched. A running VM is then stopped and started: a stop,
  not a reset, so the shutdown stops Postgres through its unit (`docker stop --time 60`), and the
  fresh boot leaves no rule of the old configuration loaded. A VM that is not running is not
  started: it gets the new configuration at its next start, from `zcd revive` after a budget trip
  or a manual `gcloud compute instances start`. A VM that is starting, stopping or suspended is
  left alone; run `zcd postgres init` again once it is running or stopped.
- A configuration with the same revision is left as it is, also when its text differs (an edit
  by hand, or another wording that does nothing else): the plan says so, and removing the
  metadata item `zcd-pg-startup-revision` makes zcd write its own again. A higher revision comes
  from a newer zcd; the plan asks you to update zcd, and nothing is changed.
- **A restart needs the kill switch's say.** zcd restarts a VM only while the kill-switch guard
  `zcd deploy` uses is clear: after a trip, or while the kill-switch state cannot be read or is
  not to be trusted (rebuilt, corrupt, missing), the plan leaves the VM running as it is, holds
  back new credentials as well (Postgres would not know the new password), and says why. The
  apply reads the VM and the guard again right before its stop: a VM that the kill switch or its
  owner stopped meanwhile is neither stopped nor started, and a guard that is no longer clear
  stops nothing.
- **A restart that did not finish is repaired by the next `zcd postgres init`.** zcd compares
  only Google's own start times of the VM, for equality, never with the clock of the machine
  that runs zcd. A running VM whose last start is still the one recorded with its configuration
  (a failed or interrupted stop, or a write that went through but answered an error) is
  restarted. Before its own stop, zcd labels the VM `zcd-pg-restarting` with its last start and
  removes the label after the start. A stopped VM that still carries the label of its last start
  is started again by the next `zcd postgres init`; a label left behind on a VM that runs or
  started since is removed; a VM that is still stopping keeps the label until it has stopped.
  After its own stop, zcd starts the VM again unless the kill switch tripped meanwhile (a guard
  that cannot be read is read again a few times first): then the VM stays stopped with the label,
  and `zcd postgres init` starts it after `zcd revive`.
- The role `app` owns the database `app` and is no superuser. The superuser `postgres` has no
  password, so it can only be used inside the VM.
- Postgres listens only on the internal address. The network's firewall rule admits only the
  zcd subnet; in addition the VM drops traffic to port 5432 that does not come from the zcd
  subnet, in docker's `DOCKER-USER` chain (docker publishes the port past the `INPUT` chain).
- The VM has no internet access: Container-Optimized OS may not be able to download its
  automatic updates (not verified). Its logs go to Cloud Logging.
- Nobody can log in: no SSH rule exists. To look inside, add a firewall rule for IAP yourself and
  remove it afterwards; `zcd audit` reports SSH open in the zcd network as an error.

## The image

The VM has no internet access, so it cannot pull from Docker Hub. `zcd postgres init` reads the
digest of `docker.io/library/postgres:17-alpine` when it plans (anonymously, from Docker Hub)
and the apply copies exactly that digest into `us-central1-docker.pkg.dev/<project>/zcd-system/
postgres:17-alpine-<digest prefix>`. The VM runs the copy by digest. A VM keeps its image: a
later `zcd postgres init` does not update Postgres, also when it rewrites the VM's start-up
configuration, which runs the image recorded at the VM's creation. When the configuration was
edited to run another image, the rewrite moves it back only within one major version of Postgres
(below 10, major and minor number: 9.5 is not 9.6) and names both images in the plan. Another
major version, an image whose version zcd cannot tell, or a configuration whose image is not
pinned by digest leaves the configuration as it is, with a warning in the plan; the rest of the
plan still runs. A data directory starts only under the major version that created it.
Upgrading the major version of Postgres on a kept data disk is not handled by zcd.

## Its own runtime account

The production service runs as its own service account `zcd-run-<first 22 hex characters of the
SHA-256 of the app name>` ("zcd runtime of <name>"), as for api-neon: only that account may read
the connection string, `zcd ci` lets only this app's production CI act as it, and the kill switch
may act as it. The VM has an account of its own too (`zcd-db-<same hash>`), which only reads the
password and the image.

## Previews

**Previews are not available for api-postgres-micro.** zcd's password-protected previews exist
only for the static recipe. A second environment is a second app with its own VM, which is not
free next to the first.

## What zcd checks

- `zcd audit`, rule `vm-free-tier` (warning): VMs are e2-micro in a free region, and the zcd
  projects on the billing account together keep their pd-standard disks within 30 GB and run at
  most one e2-micro (stopped ones are listed, not counted).
- `zcd audit`, rule `vm-external-ip` (error): no VM has an external address.
- `zcd audit`, rule `vm-disk-type` (error): VM disks are pd-standard.
- `zcd audit`, rule `vm-service-account` (error): no VM runs as the default compute account.
- `zcd audit`, rule `vm-firewall` (error): the zcd network opens Postgres only to the zcd
  subnet, never to other ranges, network tags, service accounts or every source, and never opens
  SSH.
- `zcd audit`, rule `vm-private-access` (error): Private Google Access is on in the zcd subnet.
- `zcd audit`, rule `vm-nat` (warning): no Cloud NAT in any network of the project, no Cloud
  Router in the zcd network.
- A deploy runs the VM rules only for an api-postgres-micro app; `zcd audit` always runs them.
- `zcd audit`, rules `database-secret` and `runtime-sa`, as for api-neon.
- `zcd ls` and `zcd dashboard` list the VM with its zone and status and the app it belongs to.

## Remove

`zcd down <name>` deletes the app's services, images, routes and secrets, then turns off the VM's
deletion protection and deletes the VM with its boot disk, the address, the firewall rule, the
VM's grants and account and the app's own account, and the Postgres image copy when no other
app's VM uses it. **The data disk stays** (if its auto-delete was turned on, the down turns it
off before it deletes the VM); the plan says so and how to delete it:

```sh
zcd down todo-api --delete-data=todo-api
```

`--delete-data` repeats the app name, like `--confirm`, and the plugin asks before it runs. It
deletes the data disk right after the VM. **This cannot be undone.** It is refused for a disk
without zcd's labels for the app and for a disk attached to another VM. A later
`zcd postgres init` attaches a kept data disk to a new VM.

**The network goes last, and often later.** When no other VM, firewall rule or Cloud Router
uses the zcd network, the subnet and the network are the last steps of the plan. Cloud Run
releases the subnet only 1-2 hours after the services that used it are gone (Google's Direct
VPC egress page), so the down usually reports them as waiting instead of failing, with what
Google says still uses them:

```text
      later: delete the subnet zcd-net-us-central1 (us-central1): ... (in use: used by '.../addresses/serverless-ipv4-...')
      later: delete the VPC network zcd-net (...) (after the subnet)
Cloud Run releases the subnet 1-2 h after its services are gone (Google's Direct VPC egress page); run `zcd down todo-api` again then to remove the subnet and the network.
```

When something else uses them, the down names it the same way and asks you to remove it first.

Run `zcd down <name>` again after that time, in the app's repository: the app is gone by then,
and zcd finds the leftover network through zcd.toml (`recipe = "api-postgres-micro"`), the kept
data disk or the VM's account, and removes the subnet and the network when no other
api-postgres-micro app uses them. Without the repository and after `--delete-data`, nothing
points to the network any more: delete it by hand (`gcloud compute networks subnets delete
zcd-net-us-central1 --region us-central1`, then `gcloud compute networks delete zcd-net`).

## Verified live, and what is not yet

Live runs in a test project (2026-11-21 to 2026-11-26) checked:

- the Compute Engine calls of `zcd postgres init` and `zcd down` (network, subnet, firewall
  rule, address, VM, disks), a second `init` with 0 changes, and the reads of the other zcd
  projects' billing and VMs;
- cloud-init on Container-Optimized OS, `docker-credential-gcr` pulling the Postgres copy from
  Artifact Registry and the password from Secret Manager over Private Google Access, without
  internet access;
- the `DOCKER-USER` rule (after a fix: the first version also dropped Postgres' replies);
- `/health`, create, read and delete through Hosting;
- the kill switch stopping the VM at 50 % (also while its state refused writes) and
  `zcd revive` starting it;
- `zcd down --delete-data`, and the subnet that Cloud Run still holds, reported for a later
  `zcd down`;
- a deploy from CI: no extra rights on the subnet were needed;
- three days of a running VM in the billing report: €0 after the free tier;
- the rewrite of an existing VM's start-up configuration and its restart: the data on the disk
  was kept, and a second `zcd postgres init` reported 0 changes; when the text already matched,
  zcd only recorded the revision and did not restart;
- a stale fingerprint: Google answers `setMetadata` and `setLabels` with HTTP 412
  `conditionNotMet`, which zcd reads as "read it again";
- the kill switch tripping while zcd restarted the VM: zcd left it stopped with the restart
  label and said so; after `zcd revive`, the next `zcd postgres init` started it;
- `zcd revive --restore-earlier-episodes` starting a VM that an earlier episode stopped while the
  kill switch's state refused writes (without the flag, `revive` lists it and `zcd audit` warns).

Not verified yet:

- Container-Optimized OS automatic updates without internet access.
- Whether traffic between the service and the VM across zones is billed at volume.
- `firewalls.patch` clearing fields sent as empty lists, `setDiskAutoDelete`, and the
  `lastStartTimestamp` of an instance and `lastAttachTimestamp` of a disk.
- A start that fails right after zcd's own stop, and a VM found stopping or suspended when
  `zcd postgres init` runs: tested against fakes only.
