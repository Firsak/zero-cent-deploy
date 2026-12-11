# Roadmap

Zero Cent Deploy starts with Google Cloud only. Other providers come **after** the Google Cloud version has
run every recipe at 0 € for 30 days in a row.

> [!NOTE]
> This file lists the direction, not commitments or dates.

**On this page:** [At a glance](#at-a-glance) · [Provider criteria](#what-a-provider-must-offer-to-be-supported) ·
[Stages](#stages) · [Security](#security-every-stage) · [Rules for moving between stages](#rules-for-moving-between-stages) ·
[Not planned](#not-planned)

## At a glance

| Stage | Focus | Status |
|---|---|---|
| [v0.1](#v01-google-cloud) | Google Cloud: Cloud Run behind Firebase Hosting, the budget kill switch, `audit`, the local dashboard, four recipes | ✅ Released (0.1.0, 2026-11-29) |
| [v0.2](#v02-google-cloud-hardening) | Google Cloud hardening: state in Google Cloud, raised-budget reminders, macOS, app secrets | ✅ Released (0.2.0, 2026-12-04) |
| [v0.3](#v03-growing-past-0--graduation) | Growing past 0 €: a paid path for one app that outgrows the free tier; a native Windows build | 🔜 Next |
| [v0.4](#v04-code-hosting-and-ci-beyond-github) | Code hosting and CI beyond GitHub | 📋 Planned |
| [v0.5](#v05-a-provider-neutral-core) | A provider-neutral core (refactor, no new features) | 📋 Planned |
| [v0.6](#v06-aws) | AWS | 📋 Planned |
| [v0.7 and later](#v07-and-later-hosts-with-built-in-limits) | Hosts with built-in limits | 🔭 Exploring |

```mermaid
flowchart LR
  subgraph gc["Google Cloud"]
    direction TB
    v01["✅ v0.1: Google Cloud"]:::done --> v02["✅ v0.2: Hardening"]:::done --> v03["v0.3: Growing past 0 €"]
  end
  subgraph next["After that"]
    direction TB
    v04["v0.4: Beyond GitHub"] --> v05["v0.5: Provider-neutral core"] --> v06["v0.6: AWS"] --> v07["v0.7+: Hosts with built-in limits"]
  end
  gc --> next
  classDef done fill:#2da44e,stroke:#1a7f37,color:#ffffff
```

A new provider (AWS, then the hosts with built-in limits) starts only after the previous one has a release
and 30 days in a row at 0 €; see [Rules for moving between stages](#rules-for-moving-between-stages).

## What a provider must offer to be supported

A provider is added only if all five hold. Each one is checked with small experiments against the live API,
the same way as for Google Cloud:

| # | Criterion | What it means |
|---|---|---|
| 1 | **A free tier that fits a pet project** | A static site or a small API runs for a month at 0 € |
| 2 | **A hard stop on spending** | Either the provider caps usage itself (the site pauses at the limit), or zcd can stop the spend automatically through an API, the way the Google Cloud kill switch does |
| 3 | **Everything through an API** | The only manual steps allowed are creating the account and accepting terms |
| 4 | **Spend that can be measured** | Billing data per SKU or per usage meter, so the "0 €" claim can be checked |
| 5 | **Deploys from GitHub Actions without stored keys** | OIDC or an equivalent short-lived token |

## Stages

### v0.1: Google Cloud

**Released** as 0.1.0 on 2026-11-29. The first release, Linux x86_64 only, checked live on test projects:

- [x] Cloud Run behind Firebase Hosting
- [x] The budget kill switch
- [x] `audit`
- [x] The local dashboard
- [x] Four recipes

After this release, the maintainer's two blogs move from Coolify to zcd.

### v0.2: Google Cloud hardening

**Released** as 0.2.0 on 2026-12-04, checked live on test projects and by a person on a Mac:

- [x] **State in Google Cloud:** DNS backups move to the state bucket, and a local copy stays so a rollback
  works while billing is unlinked. The Neon token can optionally be stored in Secret Manager.
- [x] **A raised budget stays raised** until you run `zcd init`, which returns it to 1. `zcd audit`,
  `zcd killswitch status`, `zcd ls`, the dashboard and `zcd deploy` remind you of it.
- [x] **macOS** (Intel and Apple Silicon): release builds and a shim that picks the right one; on a Mac the
  shim also fetches the verified Linux build that `zcd init` uploads for CI. CI tests them on GitHub's macOS
  runners, which have no Docker, so a full deploy on a Mac is checked by a person with a Mac.
- [x] **App secrets.** Users store their own deploy secrets (API keys, tokens) for an app.

<details>
<summary>App secrets: how they work</summary>

- `zcd secret set <app> <NAME>` reads the value from a hidden prompt in the terminal or from stdin, never
  from arguments, chat or `zcd.toml`, so it never passes through the agent or shell history. The skill
  asks the user to run it themselves, and the plugin asks before an agent runs it.
- Values live in Secret Manager as `zcd-<app>-<NAME>`, labelled with the app. Only the app's own runtime
  account can read that one secret; an app with secrets runs as that account. Older versions are
  destroyed, except the one the live service still uses until the next deploy.
- `[secrets]` in `zcd.toml` lists names only; `zcd deploy` passes them to Cloud Run as environment
  variables resolved at instance start, pinned to a version number. `zcd secret ls` shows names and
  versions, never values; `zcd secret rm` plans deleting one; `zcd down` deletes them.
- CI never gets Secret Manager access: a CI deploy keeps the versions the live service already uses.
- Bundle mode (`mode = "bundle"`): all secrets of an app in one secret, one active version, passed as
  the JSON variable `ZCD_SECRETS` that the app loads at startup with a small loader (`zcd secret snippet`
  prints one for Python, Node.js, TypeScript, Go, Rust, Ruby, PHP and Java).
- The free tier (6 active versions per billing account, shared with preview passwords and database
  secrets): `zcd secret set` refuses a new secret beyond it unless `--accept-cost`, and suggests bundle
  mode. `audit` flags
  secrets readable by anyone but the app's account, extra versions and names without a secret.
- Open: build-time secrets (`docker buildx --secret`) and a GitHub Actions secrets mode for apps that need
  them during the build; flagging values that look like keys in `zcd.toml`, env files or the repository;
  an automatic switch between the two modes.

</details>

### v0.3: Growing past 0 € (graduation)

A pet project can become popular. When its traffic outgrows the free tier, the owner should be able to keep it
running with zcd and pay for it, instead of leaving for another tool.

> [!IMPORTANT]
> Graduation is always an explicit choice for one app, made through plan/apply. It never happens
> automatically.

**When zcd suggests it.** `audit` and the dashboard already track free-tier use per app (for example Hosting
egress against 360 MiB per day, Cloud Run requests and vCPU-seconds). When an app stays near a limit, zcd says
so and shows what graduating would cost at the current traffic.

**What `zcd graduate <app>` would do (candidate design, to be confirmed):**

- [ ] **Own project and budget.** The app moves to its own project, using the `--isolated` mode that exists
  in v0.1. Its spending then cannot trip the kill switch for the owner's other pet projects.
- [ ] **The owner chooses the monthly cap,** for example 20 €. The budget guard stays, but its default
  actions change, because a popular site should not go dark at the first spike:
  - alert only;
  - reversible stop at the cap (ingress internal): **the default**;
  - hard stop (billing unlink): off unless the owner turns it on, since unlinking billing can delete data.

- [ ] **Paid resources become allowed, and each one is visible in the plan:** minimum instances (no cold
  starts), more CPU and memory, a paid database tier (Neon paid or Cloud SQL), and optionally a load
  balancer with Cloud CDN and Cloud Armor. Every resource shows its monthly cost estimate before apply.
- [ ] **The domain keeps working.** An isolated app cannot sit under the shared Firebase Hosting site (a
  limit of v0.1). Graduation moves its route to its own Hosting site or domain and keeps the old URL as a
  redirect.
- [ ] **A way back.** `zcd downgrade <app>` returns the app to the 0 € setup when traffic drops, through the
  same plan/apply. The plan lists what is lost, such as minimum instances or the paid database tier.
- [ ] **Same guarantees.** These stay: the human gate for destructive actions; `audit` rules (adjusted to
  the chosen cap instead of 0 €); CI deploys without stored keys; tests that never call the cloud.

**Spikes must answer:**

- How to move a Cloud Run service and its data to a new project with no downtime.
- The real monthly cost of each paid option at a few traffic levels.
- How to redirect from the shared site without losing search ranking.

**Also in v0.3: Windows.** A native Windows build (`x86_64-pc-windows-msvc`): the shim and the consent
hook run in Git Bash, which Claude Code uses on Windows; zcd finds `gcloud.cmd`, hides typed secrets in the
Windows console and relies on the user profile for file permissions. It is experimental and checked on
GitHub's Windows runners; nobody has run a deploy from a Windows PC yet. WSL2 is no longer a step of its
own: it could not be checked in a Windows virtual machine, because Windows' own hypervisor, which WSL2
needs, would not start inside one. Inside WSL2 the Linux build is the one to use, unchecked.

### v0.4: Code hosting and CI beyond GitHub

In v0.1 the code lives on GitHub and deploys run in GitHub Actions. Users should not depend on one platform
for their code or for their free build minutes.

- [ ] **Other forges and CI services.** Candidates are GitLab (gitlab.com CI), Bitbucket Pipelines, Codeberg
  (Forgejo, Woodpecker CI), and self-hosted Gitea or Forgejo with their Actions runners. `zcd ci` gets one
  generator per CI system, with the same plan/apply, pinned zcd download and least-privilege roles.
- [ ] **Keyless login is the bar.** A CI system is supported only if its jobs can get an OIDC token that
  Google Workload Identity Federation accepts, with a condition pinned to one repository. Otherwise a
  long-lived key would be needed, and zcd does not create keys. Spikes check this per service.
- [ ] **Free limits.** Each candidate's free build minutes and storage are checked before work starts, the
  same way as cloud providers.
- [x] **Deploys without any CI.** `zcd deploy` from the developer's machine already works and stays a
  first-class path, for example with a cron job on a home server for scheduled rebuilds.

### v0.5: A provider-neutral core

Before the second provider comes the refactor; no features change in this stage.

- [ ] Split `zcd-core` into a provider-neutral domain (app, route, budget guard, inventory, audit rules) and
  provider adapters. Google Cloud becomes the first adapter.
- [ ] `zcd.toml` gets a `provider` field. Its default is `gcp`, so existing manifests keep working.
- [ ] The skill phrases stay the same ("deploy this", "what is running", "turn it off"); the provider is
  chosen in `zcd.toml` or with `zcd init --provider`.

### v0.6: AWS

Candidate mapping, to be confirmed by spikes:

| zcd piece | Google Cloud | AWS candidate |
|---|---|---|
| Container or function | Cloud Run | Lambda with container images and Function URLs |
| Router and CDN under one domain | Firebase Hosting | CloudFront |
| Static files | Cloud Run (nginx) | Amazon S3 behind CloudFront |
| Budget signal | Budgets → Pub/Sub | AWS Budgets → SNS |
| Kill switch action | Cloud Run ingress internal, unlink billing | Lambda reserved concurrency 0, disable the CloudFront distribution, Budgets Actions with a deny policy |
| CI auth | Workload Identity Federation | IAM OIDC provider for GitHub |

**Spikes must answer:**

- What the free tier gives a new account today. The AWS free tier changed in 2025, so this needs fresh data.
- How late the budget data arrives.
- Whether every step works without the console.

### v0.7 and later: hosts with built-in limits

Platforms that pause or reject traffic at the free limit, so overspending is impossible by design. For them
the kill switch only watches and reports; it does not need to act. On these hosts, graduation means the
provider's own paid plan, and zcd keeps managing the app.

| Candidate | Why it is interesting | What to check first |
|---|---|---|
| Cloudflare (Workers, Pages) | Generous free requests, hard daily limits | Container support, limits for an API recipe |
| Netlify | Static sites and functions, a free plan | Current pricing model and what happens at the limit |
| Vercel | Static sites and functions, a free Hobby plan | Hobby is non-commercial only: users must be warned |
| Azure Container Apps | Monthly free grant, scale to zero | Spending cap and budget actions |
| Oracle Cloud Always Free | Free VMs for the `postgres-micro` recipe | Account approval and reclaiming of idle VMs |

The free tiers and terms of these platforms change often. Before work on any of them starts, a spike collects
current facts with sources, the way it was done for Google Cloud.

## Security (every stage)

A deploy tool holds the keys to its users' cloud accounts, so a security problem means real money. Before v0.1
and before every later release:

| Area | What it covers |
|---|---|
| **A threat model** | Every way zcd could cost a user money or access: leaked keys and tokens, Workload Identity that lets another repository deploy, CI rights that could change the budget or billing, a disabled kill switch, public buckets or secrets, a swapped binary, compromised dependencies |
| **No leaks from the project itself** | Secret scanning of the whole git history and of every push, tests that logs never print tokens or keys, no account IDs in fixtures or docs |
| **No leaks at users' side** | zcd never creates service account keys (only local login and keyless CI), and `audit` flags keys, public buckets or secrets, and loose Workload Identity conditions as errors |
| **Attack checks** | A deploy from a fork or another repository is refused. The CI identity cannot unlink billing, change the budget or remove the kill switch. A swapped binary is refused |
| **Dependencies** | `cargo audit`, `cargo deny`, `pip-audit`, Dependabot, actions pinned by commit SHA |
| **Reporting** | `SECURITY.md` explains how to report a vulnerability privately |

When the tool has real users, an external security audit is added before major releases.

## Rules for moving between stages

- A new provider starts only after the previous one has a release and **30 days in a row at 0 €** on the
  maintainer's live test projects: every recipe deployed, synthetic traffic every 15 minutes, checked per SKU in
  the billing report. A test that spends money on purpose restarts the count.
- One provider at a time. A provider's adapters, kill switch and recipes are finished before the next starts.
- The guarantees stay the same on every provider: plan/apply with a human gate for destructive actions, a
  budget signal, an `audit` that flags anything that can cost money, and tests that never call the cloud.

## Not planned

- Paid tiers as a default, or "cheap but not free" setups. Paying is only ever an explicit graduation of one
  app (v0.3).
- Kubernetes and self-managed clusters.
- Deploying one app to several providers at once.
