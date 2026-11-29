# Zero Cent Deploy (`zcd`)

> **Status: 0.1.0, the first release.** Linux x86_64 only. Expect breaking changes before 1.0.

Zero Cent Deploy puts pet projects (static sites, small APIs) on Google Cloud and keeps the bill at about
0 €. It has three parts:

- **`zcd`**, a Rust CLI. It plans and applies everything: the Google Cloud project, the budget, Cloud Run
  services, Firebase Hosting routes, keyless GitHub Actions CI, scheduled rebuilds and custom domains. It
  also audits what could start costing money.
- **A budget kill switch**, a small Python service in each zcd project. It closes the project when the
  budget trips, and unlinks billing if you allow it.
- **A Claude Code plugin**. Its skill turns "deploy this repo" into `zcd` commands, and its hook makes
  Claude Code ask you before any command that changes something.

It is meant for a blog, a portfolio or a hobby API whose owner would rather see it stop than get a bill.
It is not meant for apps that must stay up whatever it costs.

## What "about 0 €" means

- zcd picks defaults that fit Google's [free tiers](https://cloud.google.com/free/docs/free-cloud-features):
  Cloud Run scaled to zero (no instance runs while nobody visits), Firebase Hosting in front as router and
  CDN, two images kept per app, one shared project for all apps.
- Each zcd project gets a monthly budget of 1 unit of the billing account's currency (1 € on a euro
  account). The kill switch acts at 50 % and 100 % of it.
- Free tiers are counted per billing account (Hosting egress per project). Your other projects on the
  same account use them up too, and once they are used up zcd's apps pay from the first byte.
- Some things cost money whatever the free tier: traffic straight to `*.run.app` (from the first byte),
  Cloud Scheduler jobs beyond three per billing account, and the optional fast alerts once Google charges
  for alerting. `zcd audit` names each one it finds.
- Google can change free tiers and prices. Measured numbers below come from live test projects in November
  2026.
- Google's billing data lags hours behind the spend. 0 € is the goal and the budget is a cap you hear about
  late, not a hard ceiling. See [Risks](#risks).

## How it works

`zcd init` creates one shared Google Cloud project (`zcd-home-<6 hex digits>`) with the budget, the kill
switch and the image repositories. Every app becomes a Cloud Run service in it, built from the repository's
Dockerfile (zcd writes one when there is none and never overwrites yours). Each app is routed under its own
path prefix of the project's Hosting site, `https://<project>.web.app/<app>/`, or of a custom domain.
An app can also take a whole domain: with `path = "/"` in `[route]` and a Hosting site of its own it
answers at `https://<domain>/`. `zcd route --site <name>` creates that site (the name must be free on
`web.app`), and `zcd domain <domain> --site <name>` binds your domain to it. A
site has room for one app at `/`; the others on it use prefixes.
`zcd ci` sets up GitHub Actions so that a push to the deploy branch deploys again, without stored keys.

App services run in `europe-west1` by default (`zcd init --region`). Behind Hosting the region does not
change the price: Google bills the traffic from Cloud Run to Hosting at 0 in every region (checked in the
billing report). The kill switch, its state bucket and the scheduled-rebuild dispatcher run in
`us-central1`.

## Install

### Prerequisites

- **Linux x86_64.** There are no release builds for other platforms yet; a source build may work there,
  but it is untested.
- **Google Cloud CLI** (`gcloud`), signed in twice:
  `gcloud auth login` and `gcloud auth application-default login`. zcd uses Application Default
  Credentials and falls back to gcloud's login. It never uses service-account keys.
- **Docker with buildx.** zcd builds images locally (`linux/amd64`) and pushes them to Artifact Registry.
  Docker needs your gcloud login for those registries:
  `gcloud auth configure-docker us-central1-docker.pkg.dev,europe-west1-docker.pkg.dev`
  (the command takes a comma-separated list of registry hosts). `us-central1` holds the kill switch image
  `zcd init` builds. The other host is the project's region, where the app images go: `europe-west1`
  unless you passed `zcd init --region`; the plan `zcd init` prints names it as "services region". This
  is the project's region even when one app sets a different `region` in `zcd.toml`. `zcd doctor` checks
  both hosts (the project's own region with `--project`, else `europe-west1`) and prints this command
  with the hosts that lack a login. If you skip it, `zcd deploy` stops before the build with the command
  for its host; `zcd init` learns it only when docker refuses the push of the kill switch image, after
  the build, and then prints the command.
- **GitHub CLI** (`gh`), only for two things. `zcd ci` reads the repository's numeric IDs with `gh api`
  (signed in with `gh auth login`; or pass `--github-owner-id` and `--github-repository-id` and skip
  `gh`). And until the repository is public, the plugin shim may download the release with it (see
  [Claude Code plugin](#claude-code-plugin)). Deploying, routing and the rest do not use it.
- **curl and xz** (`xz-utils` on Debian and Ubuntu) for the plugin shim: it downloads the release with
  curl (or `gh`, see above) and unpacks the `.tar.xz` with `tar` (a release you unpack by hand needs xz
  too). It also needs `sha256sum` (or `shasum`), `awk` and `find`, which most Linux installs have.
- **A Cloud Billing account** with a payment method (see [Manual steps](#manual-steps)).

`zcd doctor` checks the local part and prints the command that fixes each problem;
`zcd doctor --project <project-id>` also checks the billing side.

### Claude Code plugin

```text
/plugin marketplace add Firsak/zero-cent-deploy
/plugin install zero-cent-deploy@zero-cent-deploy
```

The plugin puts a `zcd` shim on the PATH of Claude Code's Bash tool. On first use the shim downloads the
pinned zcd release from GitHub Releases, checks it against the sha256 pinned in the shim and caches it
as `${XDG_DATA_HOME:-~/.local/share}/zcd/<version>/x86_64-unknown-linux-musl/zcd` (`ZCD_CACHE_DIR`
replaces the `.../zcd` part), with the binary's own sha256 in `zcd.sha256` next to it. On a
mismatch it stops and runs nothing. Every later run checks the cached binary against `zcd.sha256` and
refuses to run a binary that changed; this catches a corrupted or swapped binary, not someone who can
rewrite both files. A cache without `zcd.sha256` (from an older shim) is downloaded and verified again.
Until the repository is public, the marketplace and the releases need read access to it; the shim then
downloads with `gh release download` (your gh login) or with `ZCD_GITHUB_TOKEN`.

### CLI only

zcd works without Claude Code, but then nothing asks before you apply a plan: you run every command
yourself. Take `zcd-cli-x86_64-unknown-linux-musl.tar.xz` and `sha256.sum` from the release, check them
(`sha256sum -c --ignore-missing sha256.sum`) and put `zcd` on your PATH. To build from source, see
[Development](#development); `zcd init` uploads zcd for CI only from the static musl build.

## Quick start

With the plugin, open Claude Code in the app's repository and ask "deploy this repo". The skill reads the
matching recipe, runs zcd and tells you what each plan does before Claude Code asks you to approve it. It
does not expect a `zcd.toml`: when `zcd deploy` reports that it is missing, the skill proposes one from the
recipe, shows it to you and writes it only after you agree. If you already have one (the example below
ships with one), it uses that. `zcd init` still comes first: it sets up the one shared project, which
later runs find again by its `zcd-host=shared` label (a second machine needs no new `zcd init`), and
`zcd init --isolated <app>` does the same for each app that gets its own project. Running it again only
plans what differs, usually nothing.

By hand:

```sh
zcd doctor                 # local setup, one line per check, a fix for each problem
zcd init                   # plans the shared project: billing link, APIs, kill switch, budget, buckets, IAM
zcd apply <plan-id>        # executes the plan (with the plugin, Claude Code asks you first)
```

`zcd init` prints the project id in the first line of its plan, e.g.
`zcd init: project zcd-home-4f2a1c (new), services region europe-west1, billing account ...`. After the
apply, `zcd ls` lists every zcd project with its services and this month's spend, and
`zcd doctor --project <id>` checks one. To try the example instead of your own app, copy
[`examples/static`](examples/static) out of a checkout; its README shows how.

In the app's repository, write `zcd.toml` from a recipe and set `project` to the project `zcd init`
planned. `project` is optional in the file: without it `zcd deploy` and `zcd route` stop with a "no ...
project" error unless you pass `--project <id>` each time. `zcd init` does not write the file for you.

```toml
schema = 1
name = "my-site"                     # becomes the Cloud Run service name
recipe = "static"
project = "zcd-home-4f2a1c"          # the project zcd init planned

[route]
domain = "zcd-home-4f2a1c.web.app"   # the project's Hosting site, or your own domain
path = "/my-site"
```

```sh
zcd deploy                 # no Dockerfile yet: plans the generated files; zcd apply <plan-id>
zcd deploy                 # first deploy: plans the public service; zcd apply <plan-id>
zcd route                  # plans the Hosting rewrite for /my-site; zcd apply <plan-id>
zcd audit                  # no findings expected
zcd ci                     # optional, deploys on push: zcd apply <plan-id>, then commit
                           # .github/workflows/zcd-deploy.yml
```

The site answers at `https://<project>.web.app/my-site/`. Recipes:
[static sites](recipes/static.md), [node, python and go apps](recipes/stacks.md),
[an API with a Neon Postgres database](recipes/api-neon.md),
[an API with a Firestore database](recipes/api-firestore.md),
[an API with Postgres on a free e2-micro VM](recipes/api-postgres-micro.md) (experimental).

## Manual steps

zcd does everything it can through Google's and GitHub's APIs (it also adds Firebase to the project, with
no console step). What is left for you:

1. **Install and sign in**: gcloud, docker with buildx, and the three `gcloud auth` commands of
   [Prerequisites](#prerequisites). `gh` only for `zcd ci`.
2. **Create a billing account** with a payment method in the Google Cloud console. If you have several open
   accounts, pass `zcd init --billing-account <id>`.
3. **Mind the project-link quota.** A billing account can be linked to only a few projects (zcd assumes
   the default of 5). `zcd doctor --project <project-id>` shows how many are linked. At the limit
   `zcd init` fails with "Cloud billing quota exceeded": unlink a project you no longer need, or ask Google
   for more at <https://support.google.com/code/contact/billing_quota_increase> (our request was granted
   within an hour). All apps share one link; each `zcd init --isolated <app>` uses one more.
4. **Decide on the hard stop.** It is off by default. Only `zcd init --accept-hard-stop <project-id>`,
   naming the project, lets the kill switch unlink billing (see [Kill switch](#kill-switch-and-traffic-tripwire)).
5. **Commit the workflow and protect the branches.** `zcd ci` writes `.github/workflows/zcd-deploy.yml`;
   commit it on the branches its plan names. Protect those branches in the repository settings: anyone who
   can push to the deploy branch can deploy production, and anyone who can push to the preview branch can
   deploy the preview.
6. **Store a GitHub token for scheduled rebuilds**, only if `zcd.toml` has `[deploy].schedule`. See
   [Scheduled rebuilds](#scheduled-rebuilds).
7. **Add DNS records for a custom domain** (optional). Firebase lists the records a custom domain needs
   only once that domain exists on the Hosting site. So for a new domain, `zcd domain <domain>` prints a
   plan that creates it and changes no DNS record; `zcd apply <plan-id>` creates it, re-reads it for up
   to 30 s until Firebase lists the certificate's `_acme-challenge` record (as missing, or as already in
   DNS, e.g. left by a deleted domain of the same name), and prints the records, for any DNS provider,
   in the order to add them, marking those already in DNS (if the list is still incomplete, it says to
   look again in a minute). After that, `zcd domain <domain>` prints the records still missing and the
   states. A site's own `<site>.web.app` (or `<site>.firebaseapp.com`) is refused: there is nothing to bind. On
   Cloudflare, `zcd domain <domain> --apply-dns` takes two runs: the first plan only creates the custom
   domain, the second shows the exact records and writes them
   (`CLOUDFLARE_API_TOKEN`: a custom token with two permissions, Zone: Read and DNS: Edit, on that one
   zone; this pair worked live, and Cloudflare answers "Invalid access token" to a valid token that
   cannot read the zone). Other records of the zone, such as MX,
   stay as they are.
   - The certificate can take longer than usual: Firebase looks up its `_acme-challenge` record as soon
     as the domain is created, before the record exists, and DNS resolvers may remember that the name did
     not exist. For a zone on Cloudflare that is 1800 s (30 minutes); other DNS providers may keep it
     longer. While the certificate is not issued and Firebase has not listed its `_acme-challenge.<domain>`
     record (as missing, or as already in DNS with the value it asks for), `--apply-dns` and `--cutover`
     write only the TXT records and hold the address records back for a later run, with the reason. A
     record of that name that Firebase has not asked for, such as an old value, does not count.
   - Do not open the domain before `zcd domain` shows `HOST_ACTIVE`: a request sent earlier leaves
     "Site Not Found" in the CDN for over an hour. `--apply-dns` waits for `HOST_ACTIVE` (about 3 minutes
     at most; if it is not active by then, run `--apply-dns` again once `zcd domain` shows it) and then
     publishes a new Hosting version, which clears it; with records added by hand, zcd does not. In one
     live check, with the records added right after the create, `HOST_ACTIVE` came about 7 minutes later;
     right after that the certificate showed `CERT_VALIDATING`, and later `CERT_PROPAGATING`.
   - On a domain that is already complete, `--apply-dns` (and `--cutover`) reports 0 changes once it has
     published that new Hosting version after `HOST_ACTIVE`: zcd writes the domain into that release's
     message and looks for it. Until it finds one, and whenever it changes DNS, it plans the new version
     again. Only a run that changes DNS backs up the records. The message also names the local DNS
     backups (`--rollback` takes one too), so a version published before a later DNS change made by zcd
     on this machine no longer counts; changes made by hand or from another machine are not seen.
   - A custom domain removed in the Firebase console is kept as deleted until Firebase purges it (30
     days later in one live check) and serves nothing; `zcd domain <domain>` creates it anew.
   - Keep the records DNS only ("grey cloud") for good: Firebase renews the certificate through them, and a
     proxied record breaks issuing and renewal.

## Commands

| Command | What it does |
|---|---|
| `zcd doctor` | Checks gcloud, docker and buildx, the docker logins for both registry hosts, credentials, the ADC quota project and (with `--project`) billing; prints a fix for each problem |
| `zcd init` | Plans the shared project: billing link, APIs, kill switch, budget, buckets, IAM, image repositories. `--isolated <app>` plans an app's own project; `--accept-hard-stop`, `--tripwire` and `--fast-alerts` set the kill switch |
| `zcd deploy` | Builds the app's Dockerfile, checks the image locally and deploys it to Cloud Run through a tested candidate revision. Without a Dockerfile it plans the generated files |
| `zcd deploy --preview` | Deploys the password-protected preview `<name>-preview`; `--rotate-password` draws a new password, saved in a file only you can read (`--print-password` prints it instead) |
| `zcd route` | Plans the Hosting rewrite of `[route].path` to the app on the project's site; `--remove` takes it away |
| `zcd route --preview` | Plans the same path to the preview on the preview site `<project>-preview.web.app` |
| `zcd domain` | Prints the DNS records and states of a custom domain; for a new one, plans creating it first (Firebase lists the records only then); `--apply-dns`, `--cutover` and `--rollback` plan them through Cloudflare; `--preview` binds the preview's domain and `--site` binds a domain to a given site |
| `zcd ci` | Plans keyless CI: a Workload Identity provider for the repository, the CI roles, the workflow file and the Cloud Scheduler jobs of `[deploy].schedule`. `--set-github-token` stores the token those jobs use |
| `zcd audit` | Read-only: finds what costs money, weakens the kill switch or leaks access; exits with 1 on any warning or error (`--fail-on` sets the level) |
| `zcd ls` | Read-only: services, domains, databases, kill switch level and this month's spend of every zcd project (`--json`); Neon projects with a Neon key |
| `zcd dashboard` | Read-only local dashboard on `127.0.0.1`: spend, free-tier use, services, databases, findings |
| `zcd down <name>` | Plans removing an app: its services, images, routes, secrets, CI access and schedule, and the database VM of an `api-postgres-micro` app. A Firestore database or a Postgres data disk stays; `--delete-data=<name>` deletes it with all its data |
| `zcd revive --project <id>` | Plans bringing a project back after the kill switch tripped: link billing, re-arm, reopen; `--restore-earlier-episodes` also reopens what the kill switch closed in an earlier time it could not write its state |
| `zcd killswitch status` | Read-only: trip level, billing link, hard stop, budget, traffic tripwire, heartbeat |
| `zcd killswitch test --level 50\|100` | Sends a fake budget message; only in projects labelled `zcd-purpose=test` |
| `zcd apply <plan-id>` | Executes a plan |
| `zcd plan show <plan-id>` | Read-only: summary of a stored plan |
| `zcd debug whoami` | Read-only: the account, token source and quota project zcd would use |
| `zcd schema` | Prints the JSON Schema of `zcd.toml` |
| `zcd neon login` | Checks a Neon API key (from `NEON_API_KEY` or a hidden prompt) and stores it in `$XDG_CONFIG_HOME/zcd/neon-api-key` (default `~/.config/zcd/`, mode 0600); run it yourself in a terminal |
| `zcd neon link <neon-project>` | Plans an `api-neon` app's database: its own runtime account (the kill switch may act as it, so it can close the service) and a Secret Manager secret with the connection string that only that account reads. `--branch` picks a branch |
| `zcd neon logout` | Deletes the stored Neon key |
| `zcd firestore init` | Plans an `api-firestore` app's database: its own runtime account with `roles/datastore.user`, the Firestore `(default)` database in the project region with delete protection, and deny-all security rules (rules that are not zcd's need `--keep-rules` or `--replace-rules`). The location never changes, so it needs `--accept-location <location>` |
| `zcd postgres init` | Plans an `api-postgres-micro` app's database in `us-central1`: the zcd network and subnet with Private Google Access, a firewall rule that admits only the subnet on port 5432 (in a shared project another app's service could reach it: the random password guards it, `--isolated` separates it), a reserved internal address, the app's own runtime account, the VM's own account, a copy of the Postgres image, the password and connection-string secrets, and the e2-micro VM without external address with a data disk that outlives it. Only one e2-micro per billing account is free: it refuses while another zcd project on the billing account runs one or the disks would pass 30 GB, and it needs `--accept-free-tier-vm`; `--disk-size` sets the data disk (10-20 GB) |

**Plans and consent.** Commands that change something (`init`, `route`, `ci`, `down`, `revive`, `neon link`, `firestore init`, `postgres init`, `domain`
for a domain not bound yet or with `--apply-dns`, `--cutover` or `--rollback`, a first `deploy`, generated files) only read and then print
a plan with its id. `zcd apply <plan-id>` executes it. A plan expires after 15 minutes, and `zcd apply`
refuses it when what it was planned against has changed (or, with `--project`, when it targets another
project). The plugin's hook
makes Claude Code ask you before `zcd apply` and before every command that changes something at once
(`zcd down --confirm=<name>`, `zcd killswitch test`, `--rotate-password`, `--adopt`, `--repair-state`,
`zcd ci --set-github-token`, `zcd neon login`, any command line with a literal `NEON_API_KEY=` value) and before
every `zcd down --delete-data`, and shows the plan's summary in that dialog. Deploys of an existing service run
without a plan.

## Removing things, and seeing the cost

`zcd down <name>` (in the app's repository, or with `--project`) plans removing one app; `zcd apply
<plan-id>` runs it. It removes:

- the app's Cloud Run services (the app and `<name>-preview`), their images and the Hosting rewrites
  to them;
- its secrets with all versions (for example an `api-neon` connection string or the GitHub token of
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

It keeps the project and its billing link, the budget, the kill switch, its state bucket and the image
repositories, the Hosting sites and custom domains, DNS records, the Workload Identity pool, a Firestore
database or Postgres data disk (unless `--delete-data=<name>`), a Neon project, the GitHub token itself at
GitHub, and your own files (`zcd.toml`, the rest of the workflow). After the apply, `zcd down` searches
Google's asset index (it lags about 45 s, so it retries) and ends with "Asset Search finds nothing labelled
zcd-project=<name>" when no resource of the app is left; `zcd ls` shows the remaining services and
`zcd audit` reports what still looks wrong. A second `zcd down <name>` answers "nothing to delete", with one
exception: Cloud Run holds the subnet of an `api-postgres-micro` app for 1-2 hours after its services are
gone. The first `zcd down` says so; run it again after that to remove the subnet and the network.

To remove everything, in this order:

1. **Custom domains.** Remove their DNS records first, while the custom domain is still bound in
   Firebase and the project still exists: a CNAME left pointing at `<site>.web.app` (or an A record at
   Firebase) without a bound domain lets someone else take the subdomain over. Remove the custom domain
   in Firebase only after that. On
   Cloudflare, `zcd domain <domain> --rollback` (then `zcd apply <plan-id>`) puts the A, AAAA and CNAME
   records back as they were before Firebase, or removes them for a domain that had none; it needs the
   backup that `--apply-dns` saved on that machine and leaves TXT records, so delete those yourself. With
   another DNS provider, delete them all by hand. Once the setup is complete, `zcd domain <domain>` lists
   no records any more, so go by this list:
   - the address record: the CNAME to `<site>.web.app` of a subdomain, or the A record
     `199.36.158.100` of an apex;
   - on an apex, the ownership TXT `hosting-site=<site>`;
   - the TXT record `_acme-challenge.<domain>`.
2. **Every app:** `zcd down <name>`.
3. **The GitHub token of scheduled rebuilds:** revoke it at GitHub (Settings, Developer settings,
   Fine-grained tokens). `zcd down` deletes only zcd's copy in Secret Manager.
4. **A Neon database:** `zcd down` never touches Neon; delete the Neon project in the Neon console if
   nothing else needs it, and `zcd neon logout` deletes the stored Neon key.
5. **The project:** `gcloud projects delete <project-id>` (for `zcd init --isolated` projects too). That
   also removes the kill switch, and it unlinks billing from the project, which frees one of the billing
   account's project links. Google keeps a deleted project for 30 days (`gcloud projects undelete` brings
   it back) and then deletes it for good, data included.
6. **The budget** belongs to the billing account and outlives the project: delete `zcd budget
   <project-id>` under Billing, Budgets & alerts.

The cost shows in the console under Billing, Reports: choose the billing account and filter by Projects.
`zcd ls` and `zcd dashboard` show this month's spend of each zcd project too. All of it lags by up to 10 to 12
hours, see [Kill switch](#kill-switch-and-traffic-tripwire).

## Projects and isolation

By default every app shares one Google Cloud project and one Artifact Registry repository (`zcd-apps`).
This keeps the number of projects linked to the billing account low and lets all apps share the free tier
and one kill switch.

The trade-off: GitHub Actions of each app may push and delete images in the shared repository, so the CI of
one app can delete the images of another app in the same project. Artifact Registry has no IAM conditions
per package, so zcd cannot narrow this. Every other CI right is per app (its own Cloud Run services, its own
Workload Identity provider). An app that must be separate gets a project of its own:
`zcd init --isolated <app>`. Hosting can route only to services of its own project, so an isolated app
gets its own `<project>.web.app` site or domain.

## Previews

`[preview]` in `zcd.toml` adds a password-protected copy of the app, deployed from another branch:
`zcd deploy --preview` deploys `<name>-preview` behind basic auth, and `zcd route --preview` serves
it at `https://<project>-preview.web.app/<path>/`. A password zcd draws is saved once in
`~/.config/zcd/preview-<project>-<name>.password` (`$XDG_CONFIG_HOME/zcd/` when set), readable only by
you, and zcd prints only that path: inside Claude Code, everything zcd prints lands in the chat
transcript. Read it with `cat` in your own terminal, not through Claude Code, keep it elsewhere and
delete the file (`zcd down` deletes it too); `--print-password` prints the password instead, for
scripts, and the plugin asks before such a command runs. Every preview answer
carries `Cache-Control: private, no-store` and `X-Robots-Tag: noindex, nofollow`, so the CDN never caches
it. Details: [recipes/static.md](recipes/static.md#preview-optional).

Previews are kept apart from production: they run as their own service account `zcd-run-preview`, with
images in their own repository `zcd-apps-preview`, and CI runs of the preview branch get no rights on
production's account or images. A preview deployed by an older zcd moves there the next time you run
`zcd deploy --preview` on your machine (CI refuses to deploy it until then).

## Scheduled rebuilds

For sites that publish date-gated pages (a post that goes live on Wednesday), `[deploy].schedule` rebuilds
production on a cron schedule, always without the build cache:

```toml
[deploy]
schedule = ["17 2 * * 3"]   # five cron fields, always UTC
```

- **Cloud Scheduler starts them** (the default, `scheduler = "cloud"`). `zcd ci` plans one Cloud Scheduler
  job per entry. The job calls a small private Cloud Run service, `zcd-dispatch`, which starts the app's
  workflow through GitHub's `workflow_dispatch` API. In a live test the run started 13 s after the slot and
  the new page was online 81 s after it.
- **GitHub's own `schedule` trigger is not used by default**: GitHub delays or drops scheduled runs at busy
  times, and some accounts never get them (we saw none at all, in private and public repositories).
  `scheduler = "github"` still uses it, with a fallback slot two hours after each entry and no token. Its
  runs are UTC only and may come late or not at all, and in public repositories GitHub disables them after
  60 days without repository activity.
- **Cost:** three Cloud Scheduler jobs per billing account are free; each further job costs $0.10 per 31 days
  ($0.003 a day; a paused job counts too, Google's Cloud Scheduler pricing page). Jobs of your other projects on the same account count too. `zcd audit` warns above three.
- **The GitHub token:** create a fine-grained token for this one repository with the permission
  Actions: Read and write and an expiry of at most one year (zcd refuses classic tokens). Run
  `zcd ci --set-github-token` **yourself, in your own terminal** (hidden input, never in a chat). zcd checks
  the token with GitHub and stores it only in Secret Manager, where only `zcd-dispatch` reads it; it never
  prints it. `zcd ci` and `zcd audit` warn 14 days before it expires; after that the rebuilds stop until
  you store a new one the same way.
- GitHub starts a dispatched workflow only when the workflow file is also on the repository's default
  branch.

## Kill switch and traffic tripwire

Google sends a budget message to the kill switch about every 20 minutes. What happens then:

| Spend this month | What the kill switch does |
|---|---|
| 50 % of the budget | Closes every Cloud Run service of the project to internal traffic, disables the Hosting sites zcd serves, stops VMs and sets service-level scaling that keeps instances to none. Visitors get 404. Reversible with `zcd revive`. Measured: all services closed 16 s after the message |
| 100 %, hard stop off (the default) | The same as at 50 %. Billing stays linked |
| 100 %, hard stop on | Also unlinks billing from the project: every service stops, and Google may delete data (Firestore, VM disks) for good. Measured: billing unlinked 11 s after the message |

- **Billing data lags.** In our tests the budget saw spend about 10 to 12 hours after the spend started, so the
  budget alone reacts late. The traffic tripwire below narrows that gap for traffic.
- **The budget e-mail is the fallback.** Google also e-mails the billing account's administrators when a
  threshold is crossed; zcd leaves these e-mails on. If the kill switch is broken (`zcd audit` checks that it
  exists, is private and answered within the last 26 hours), act on that e-mail yourself.
- **The budget month** starts at midnight Pacific time, not UTC.
- **Revive.** `zcd revive --project <id>` plans the way back: link billing again if the hard stop unlinked
  it, re-arm the kill switch relative to the spend so far, reopen what it closed, and publish new Hosting
  versions so the CDN drops cached 404s. It then closes again once this month's spend grows by another half
  of the budget. `zcd revive --raise-budget <amount>` raises the budget instead; **a raised budget stays
  raised until the next `zcd init`** sets it back to 1.
- **A revive that stops halfway** (a lost connection, a closed terminal): `zcd revive --resume` finishes
  it. A site whose earlier Hosting version is gone gets a new version built from the config the kill
  switch recorded; `zcd route --rebuild --site <site>` does that for one site while a revive is
  unfinished. Both seen live.
- While the project is closed, `zcd deploy` and `zcd route` refuse with exit code 20.

**Keep the state bucket as zcd made it.** The kill switch records every trip in the bucket
`zcd-state-<project number>`. Do not delete this bucket, change its permissions, or add a retention policy
or a hold to it. If the kill switch cannot write there, it still closes the project at 50 % and 100 %, but
keeps the old settings only as labels on each service and VM it closes (and in the message of each Hosting
release that disables a site), and **does not unlink billing while it cannot write there**, even with the
hard stop on. A VM whose labels it cannot write (on a project set up by an older zcd, until `zcd init`
runs again) is stopped all the same; its logs name it, and `zcd revive` does not start it. As soon as it can write
again, it records what it closed and the hard stop applies again. It answers the budget
message with an error for 30 minutes, so Google retries it, and then stops retrying. `zcd audit` (rule
`state-bucket`), `zcd killswitch status` and the dashboard show such a kill switch as degraded, and
`zcd deploy`, `zcd route` and `zcd domain` refuse (exit code 21 while only the labels show the trip). To
fix it:

1. Remove any retention policy or hold, and run `zcd init --project <id>`: it restores the kill switch's
   permissions, and makes a deleted bucket again.
2. Run `zcd doctor --repair-state --project <id>`: it records what the labels show. If the bucket was
   deleted, the state object is missing until the kill switch's next budget message (about every 20
   minutes) rebuilds it from the labels; run the command after that.
3. Run `zcd revive --project <id>`. It restores only what this episode closed. A service or VM an earlier
   episode closed and the state does not record keeps its labels, and the plan lists it as left closed:
   `zcd revive --project <id> --restore-earlier-episodes` restores those too, each service to the ingress
   its label recorded and each VM started. The plugin asks before that command, since a person may have
   meant some of them to stay closed. Without the flag, nothing is reopened that someone closed by hand.
   With it, anything that still carries the kill switch's labels is reopened, also when someone closed
   it again since: check the plan's list first. `zcd revive` with nothing to revive and `zcd audit` (rule
   `earlier-episode-items`) list these items too. If a revive cannot remove the labels, it says so and
   prints the command that removes them.

**Traffic tripwire.** On every budget message the kill switch also reads the last hour of the project's
Cloud Monitoring metrics (Hosting egress, Cloud Run egress to the internet, instance time and requests),
estimates the spend per hour at list prices minus the free allowances, and closes the project at level 50,
as a budget trip would, when the estimate reaches 10 % of the budget per hour (0.1 per hour at a budget of 1;
never below 0.05). It acts on the next budget message after the last hour's average reaches the threshold.
That should take about 20–40 minutes for traffic far above it and up to about an hour and a half for
traffic just at it (estimates from the delay of Google's metrics). In a live test at 5 %, 320 MiB pulled
through Hosting within a minute tripped it at the next budget message, 16 minutes later; it closed the
sites and services in about 15 seconds. The estimate counts traffic served through Hosting twice (Google reports
Cloud Run's answers to Hosting as internet egress too), so it runs high and can trip early. These metric
reads are free at this volume. It sees only these metrics (not VMs, databases or other APIs) and
never unlinks billing. `zcd init --tripwire 25` sets another percent, `--tripwire off` turns it off;
`zcd killswitch status`, `zcd audit` and the dashboard show the setting and any trip it raised.

**Fast alerts** (`zcd init --fast-alerts`, opt-in) add a Cloud Monitoring alert policy that tells the kill
switch within minutes. **With this option the 0 € promise does not hold:** Google charges for alerting from
2027-09-01 at the earliest ($0.35 a month per metric reference, one per condition, plus $0.50 per million points, about $0.79 a month
for zcd's two conditions; the plan shows the price before you apply it). Every `zcd init` without the flag
removes the policy again.

## Risks

- **Billing data lags 10–12 hours.** Spend can pass the budget before the kill switch hears about it; the
  tripwire covers traffic only.
- **The hard stop stops everything and may delete data.** Unlinking billing stops every service of the
  project; Google may delete resources for good, and getting them back is manual and not guaranteed.
- **Closing is not stopping.** At 50 % instances that a revision keeps running (minimum instances, CPU
  always allocated) stay billed; only the unlink at 100 % with the hard stop stops them. zcd deploys neither
  by default, and `zcd audit` flags both.
- **Neon is outside the kill switch's reach.** A Neon database is billed by Neon, not by Google: the budget
  and the kill switch neither see nor stop it. On Neon's free plan a database suspends after about 5
  minutes without queries, so the first request after that waits for it to wake up.
- **Firestore data outlives a closed service.** The kill switch closes an `api-firestore` app's service, which
  stops the app's reads and writes, but Firestore itself cannot be closed: stored data above the free quota
  stays billed, and the hard stop's billing unlink may delete it. `zcd down` never deletes the database
  unless you pass `--delete-data`.
- **The free e2-micro is one per billing account.** An `api-postgres-micro` VM is free only while no other
  project on the same billing account runs an e2-micro, and its disks stay within 30 GB of pd-standard
  (Google's free tier page); zcd counts the zcd projects on the billing account and sees no others. The
  kill switch stops the VM at 50 %; its data disk stays, and `zcd down` keeps it unless you pass
  `--delete-data`. Cloud Run holds the zcd subnet for 1-2 h after the app's service is gone, so `zcd down`
  may leave the subnet and the network for a second `zcd down <name>` later; it says so.
- **The free tier is shared per billing account.** Other projects on the account can use it up; zcd's apps
  then pay from the first byte.
- **Cloudflare records must stay grey.** A proxied record in front of Firebase Hosting breaks issuing and
  renewing the certificate.
- **Claude Code's bypass mode removes the consent gate.** With `--dangerously-skip-permissions` the hook's
  question is expected to be skipped, so an agent could apply plans with no human in the loop; this was not
  tested. Do not run zcd in bypass mode.
- **Direct `run.app` traffic pays egress.** Requests straight to `*.run.app` are billed from the first byte
  (0.09–0.11 € per GiB to Europe in our billed test). Through Hosting, 360 MB a day per project are free (Firebase's pricing page;
  our billing report counted 360 MiB) and more costs $0.15 per GB there (0.1347 € per GiB in our bill); `zcd audit` warns at 80 % of a day's allowance. Always share the Hosting
  URL.
- **A raised budget stays raised** until `zcd init` resets it.
- **A broken kill switch** leaves only the budget e-mail.
- **Accepted risks** (details in the [threat model](docs/security/threat-model.md)):
  - one app's CI can push, overwrite or delete the images of another app in the shared repository;
  - CI can read the project's billing account ID (the ID alone grants no access);
  - anyone who can push to the deploy or preview branch can deploy it;
  - the scheduled-rebuild token can start that repository's workflows until it expires;
  - generated Dockerfiles use official base images by version tag, not by digest;
  - the release workflow installs its build tool with `curl | sh` from a versioned release URL;
  - the consent hook matches command text and cannot see zcd started from a script file or a renamed copy;
  - a preview password and the dashboard URL appear once in your terminal or agent transcript.

## Known limits

- A scheduled rebuild that GitHub refuses (a revoked or expired token, a missing permission) still shows as a success in Cloud Scheduler. `zcd audit` (rule `dispatch-refused`) reads the refusals in the log of `zcd-dispatch` for the last 7 days and warns about every app refused after its last accepted rebuild, and about refused requests that name no app (a Cloud Scheduler job body that is not zcd's). A token stored after an app's latest refusal counts as the fix until the next scheduled run tells. It checks the 5 apps with the newest refusals for a later accepted rebuild and names any others as not checked; when the log holds more refusals than one audit reads (300), it says that the older ones were not read. A refusal more than 7 days old, such as one of a monthly schedule, is not seen. CI deploys cannot read the log and skip this rule. Verified live: a refusal for a disabled workflow (422) and one for an unusable token version were reported, and storing a new token cleared the second. Not seen live: a later accepted rebuild clearing a warning, and a log long enough to need a second page.
- The kill switch closes only Cloud Run services that run as one of zcd's own accounts. A service you
  deploy into a zcd project some other way, as another account (for example the default Compute
  Engine account), stays open when the budget trips: the kill switch logs an ALERT that it could not
  close it, and `zcd audit` (rule `runtime-sa`) flags it beforehand. Seen live.
- After `zcd down`, the reported size of the image registry can lag for up to about 12 hours, so `zcd audit` (rule `ar-total`) may warn falsely for a while.
- Generated node and go images were deployed live once each (a minimal server behind Hosting, no CI
  build); larger apps on these stacks are untested.

## Troubleshooting

- **"GOOGLE_APPLICATION_CREDENTIALS is set and refused".** The variable, often exported in a shell profile
  for another project, would make zcd act as someone else's key, so zcd refuses and never opens the file.
  Start without it (`env -u GOOGLE_APPLICATION_CREDENTIALS claude`, or the same before `zcd`) or remove it
  from your profile. Set `ZCD_ALLOW_CREDENTIALS_ENV=1` only if that key really is the identity zcd should
  use. The same variable makes `gcloud auth application-default login` stop at a question without a
  terminal: run that with `env -u GOOGLE_APPLICATION_CREDENTIALS` too.
- **The ADC quota project names another project.** `gcloud auth application-default login` records your
  current gcloud project. zcd ignores it and sends its own project as quota project on every call;
  `zcd doctor --project <id>` shows both. Aligning them is optional:
  `gcloud auth application-default set-quota-project <id>`.
- **"docker has no credential helper or login for `<region>`-docker.pkg.dev".** `zcd deploy` checks this
  before the build. Run `gcloud auth configure-docker <region>-docker.pkg.dev` (`us-central1` too, for
  `zcd init`). If your client keeps its logins elsewhere (podman and the like), set
  `ZCD_SKIP_REGISTRY_CHECK=1`.
- **A CI deploy is refused after upgrading zcd.** The app's workflow was written by an older zcd: run
  `zcd init` (it uploads the new zcd for CI), then `zcd ci` in the app's repository, apply its plan and
  commit the updated workflow. `zcd audit` reports a pin that lags (`dist-mismatch`).
- **CI refuses to deploy the preview** because it still runs as `zcd-run`: run `zcd deploy --preview` once
  on your machine (and `zcd init` first if it asks); CI deploys it again afterwards.
- **Exit code 20**: the kill switch tripped; see `zcd killswitch status` and `zcd revive`. **Exit code 21**:
  its state is missing or damaged; `zcd doctor --repair-state --project <id>` accepts a rebuilt one.
- **403 right after `zcd init` or `zcd ci`.** Google takes a few minutes to apply new IAM grants (seen for
  Artifact Registry on the first CI push); run it again after a few minutes.

## Security

- zcd never creates service-account keys. It uses your own login locally and Workload Identity Federation in
  CI, bound to the numeric IDs of the app's repository, so forks and look-alike repositories are refused.
- CI may deploy only its own app's services. It has no billing, budget, IAM, secret or kill switch rights.
- Access tokens and GitHub tokens are never printed or logged, and error messages are scrubbed of the
  token even when a server echoes it back. A preview password is saved once, when it is drawn, in a file
  only you can read; zcd prints only its path unless you pass `--print-password`.
- Every change except a deploy of an existing service is a plan you approve; the plugin's hook asks before
  each one.

How zcd can lose you money or access, and what it does about each case:
[docs/security/threat-model.md](docs/security/threat-model.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md).

## Development

| Path | What |
|---|---|
| `crates/` | Rust workspace: `zcd-core` (domain, no I/O), `zcd-gcp`, `zcd-ext`, `zcd-testkit`, `zcd-dashboard`, `zcd-cli` |
| `killswitch/` | Python 3.12 budget kill switch (Cloud Run, Pub/Sub push) |
| `skills/` | Claude Code skill that drives `zcd` |
| `hooks/` | Plugin hook that asks for approval before destructive `zcd` commands |
| `bin/` | `zcd` shim: downloads and verifies the pinned release |
| `templates/` | Files `zcd` renders into projects (nginx overlays and similar) |
| `recipes/`, `examples/` | Deploy recipes and sample projects |
| `e2e/` | End-to-end scripts (the live ones need a real Google Cloud project; never run in CI) |

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

cd killswitch && python3.12 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt && .venv/bin/pytest
```

`bash scripts/check.sh` runs all local checks. Tests never talk to Google Cloud: Python tests run with
`--disable-socket`, and CI fails if a test log mentions `googleapis.com`.

Shell parts (shim `bin/zcd`, consent hook, release pin script, e2e guard) have offline tests with stubs:
`sh tests/plugin/run.sh`. `claude plugin validate .` checks the plugin and marketplace manifests, the hook
and the skill; `scripts/check.sh` runs it when Claude Code is installed. `sh tests/plugin/headless.sh` sends
three requests through `claude -p` with a fake `zcd` and checks the commands they turn into. It needs a
Claude Code login and spends tokens (about 0.15 USD), so it is not part of CI.

### Plugin shim and local builds

The shim `bin/zcd` runs the pinned release: public GitHub Releases, then `gh release download`, then the
GitHub API with `ZCD_GITHUB_TOKEN`, each checked against the pinned sha256. To run your own build instead:

```sh
cargo install --locked --path crates/zcd-cli --root "$HOME/.local/zcd-dev"
export ZCD_BIN="$HOME/.local/zcd-dev/bin/zcd"
```

### zcd for CI (dist bucket)

CI downloads `gs://zcd-dist-<project-number>/zcd/<version>/zcd-x86_64-unknown-linux-musl`. `zcd init` uploads
it only when zcd itself is that static musl build; any other build prints a warning and skips the upload. The
shim runs the musl release on Linux x86_64, so `zcd init` through the plugin uploads it. From a source
checkout, build the musl binary in Docker and run `zcd init` with it:

```sh
docker run --rm --user "$(id -u):$(id -g)" -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/src/target/musl \
  -e RUSTUP_TOOLCHAIN=1.99.1-x86_64-unknown-linux-musl -v "$PWD":/src -w /src rust:1.99-alpine \
  cargo build --release --locked -p zcd-cli
ZCD_BIN="$PWD/target/musl/release/zcd" zcd init
```

### Releases

A version tag (`v<version>`, matching `version` in `Cargo.toml` and `.claude-plugin/plugin.json`) runs the
dist-generated `release.yml`: Linux gnu and musl archives and `sha256.sum` in GitHub Releases. Afterwards
`pin-shim.yml` opens a pull request that pins `bin/zcd` to the new release.

`python3 scripts/check-versions.py` (in CI) checks that `Cargo.toml`, `Cargo.lock`, `plugin.json` and the
shim agree. The shim may lag behind until the pin pull request is merged; `--exact` checks that it caught up.
Do not tag with `claude plugin tag`: its `<plugin>--v<version>` tag also starts `release.yml`, and dist
refuses it.

## Roadmap

Google Cloud first. After v0.1: a paid path for apps that outgrow the free tier, code hosting and CI beyond
GitHub, then AWS and hosts with built-in free limits. See [ROADMAP.md](ROADMAP.md).

## License

MIT, see [LICENSE](LICENSE).
