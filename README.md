# Zero Cent Deploy (`zcd`)

[![CI](https://github.com/Firsak/zero-cent-deploy/actions/workflows/ci.yml/badge.svg)](https://github.com/Firsak/zero-cent-deploy/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/Firsak/zero-cent-deploy?sort=semver)](https://github.com/Firsak/zero-cent-deploy/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Put pet projects on Google Cloud and keep the bill at about 0 €, with a budget kill switch in every
project.**

> [!NOTE]
> **Status: 0.2.1.** Linux x86_64 and macOS (Apple Silicon and Intel); Windows x86_64 is experimental (see
> [Windows](#windows-experimental)). Expect breaking changes before 1.0.

[Install](#install) · [Quick start](#quick-start) · [Documentation](#documentation) ·
[Roadmap](ROADMAP.md) · [Security](#security)

## Why zcd

zcd is for pet projects (static sites, small APIs): a blog, a portfolio or a hobby API whose owner would
rather see it stop than get a bill. It is not meant for apps that must stay up whatever it costs.

- **Free-tier defaults.** Cloud Run scaled to zero behind Firebase Hosting, at most 2 instances per app, two
  images kept per app, one shared project for all apps.
- **Plan, then apply.** Every change except a deploy of an existing service is a plan you approve.
- **No stored keys.** Your own login locally, Workload Identity Federation in GitHub Actions.

It has three parts:

| Part | What it does |
|---|---|
| **`zcd`**, a Rust CLI | Plans and applies everything: the Google Cloud project, the budget, Cloud Run services, Firebase Hosting routes, keyless GitHub Actions CI, scheduled rebuilds and custom domains. It also audits what could start costing money |
| **A budget kill switch**, a small Python service in each zcd project | Closes the project when the budget trips, and unlinks billing if you allow it |
| **A Claude Code plugin** | Its skill turns "deploy this repo" into `zcd` commands, and its hook makes Claude Code ask you before any command that changes something |

## How it works

```mermaid
flowchart TB
  you(["You, or Claude Code with the zcd plugin<br/>(it asks before any change)"])
  cli["zcd CLI: plan, then apply"]
  gha["GitHub Actions: keyless CI"]
  visitors(["Visitors"])
  subgraph gcp["One shared Google Cloud project"]
    hosting["Firebase Hosting: router and CDN"]
    run["Cloud Run: one service per app"]
    budget["Budget: 1 unit a month"]
    ks["Kill switch"]
  end
  you --> cli
  cli -->|"creates and changes"| gcp
  gha -->|"deploys on push"| run
  visitors --> hosting -->|"/app/ path"| run
  budget -->|"budget messages"| ks
  ks -.->|"closes at 50 % and 100 %"| run
```

`zcd init` creates one shared Google Cloud project (`zcd-home-<6 hex digits>`) with the budget, the kill
switch and the image repositories. Every app becomes a Cloud Run service in it, built from the repository's
Dockerfile (zcd writes one when there is none and never overwrites yours).

- **Routing.** Each app is routed under its own path prefix of the project's Hosting site,
  `https://<project>.web.app/<app>/`, or of a custom domain.
- **A whole domain for one app.** With `path = "/"` in `[route]` and a Hosting site of its own, an app
  answers at `https://<domain>/`. `zcd route --site <name>` creates that site (the name must be free on
  `web.app`), and `zcd domain <domain> --site <name>` binds your domain to it. A site has room for one app
  at `/`; the others on it use prefixes.
- **CI.** `zcd ci` sets up GitHub Actions so that a push to the deploy branch deploys again, without stored
  keys.
- **Regions.** App services run in `europe-west1` by default (`zcd init --region`). Behind Hosting the
  region does not change the price: Google bills the traffic from Cloud Run to Hosting at 0 in every region
  (checked in the billing report). The kill switch, its state bucket and the scheduled-rebuild dispatcher
  run in `us-central1`.

## What "about 0 €" means

- zcd picks defaults that fit Google's [free tiers](https://cloud.google.com/free/docs/free-cloud-features):
  Cloud Run scaled to zero (no instance runs while nobody visits), Firebase Hosting in front as router and
  CDN, two images kept per app, one shared project for all apps.
- Each app runs at most 2 Cloud Run instances by default (`max_instances` under `[run]` in `zcd.toml`). A
  traffic spike or a retry loop then makes responses slower, not instances more numerous. The cap acts at
  once, while cost data reaches the budget up to 10–12 hours late: the cap limits how fast an app can
  spend, the kill switch limits how much. `zcd audit` warns when a service allows more than 2 instances or
  sets no cap (Cloud Run then allows up to 100).
- Each zcd project gets a monthly budget of 1 unit of the billing account's currency (1 € on a euro
  account). The kill switch acts at 50 % and 100 % of it.
- Free tiers are counted per billing account (Hosting egress per project). Your other projects on the
  same account use them up too, and once they are used up zcd's apps pay from the first byte.
- Some things cost money whatever the free tier: traffic straight to `*.run.app` (from the first byte),
  Cloud Scheduler jobs beyond three per billing account, and the optional fast alerts once Google charges
  for alerting. `zcd audit` names each one it finds.
- Google can change free tiers and prices. Measured numbers in these docs come from live test projects in
  November 2026.

> [!WARNING]
> Google's billing data lags hours behind the spend. 0 € is the goal and the budget is a cap you hear about
> late, not a hard ceiling. See [Risks](docs/risks-and-limits.md#risks).

## When an app outgrows 0 €

`zcd graduate` moves one app into a Google Cloud project of its own that pays for a warm instance, more CPU
or memory, or Cloud SQL, under a monthly **ceiling** you set in `[graduate]` of its `zcd.toml`. It runs in
stages (`create`, `ci`, `data`, `switch`, `cleanup`), each one a plan you approve, and `zcd downgrade` moves
the app back. The money, honestly:

- **The ceiling can be passed by up to about 10 %.** Billing data reaches the budget 10–12 hours late
  (verified live) and budget messages come about every 20 minutes, so zcd stops the app early, from a
  forecast, but a moderate rise in spend can still slip through until the next message. Google's own spend
  cap for Cloud Run needs a few minutes more to take effect; that tail is counted inside the ceiling.
- **At the ceiling the app stops.** Google's spend cap answers every request of the paid project with
  Google's own bare 503 page, until the next month or `zcd revive --lift-spend-cap`; zcd's kill switch
  closes the app until `zcd revive`. With `on_ceiling = "alert"` nothing stops and only e-mails warn you.
- **Neon is outside the ceiling.** A paid Neon plan is billed by Neon and set in the Neon console by hand.
- **Prices are list prices in your billing account's currency**, from Google's price catalog, without the
  free tier or discounts. One warm instance (1 vCPU, 512 MiB) is about 9 € a month in europe-west1.
- **Use a second billing account.** The free tier is per account: a warm instance uses most of it, and your
  zero-cost projects would start paying and be closed by their kill switch. `--share-billing-account`
  accepts exactly that.
- **While the data moves, writes pause** for minutes (Firestore 7–10 minutes each way): reads work, saving
  shows a maintenance page, and the app gets `ZCD_MAINTENANCE=1` to show a banner. The database's read-only
  mode stops ordinary app code, not a deliberate bypass: tables created during the window, Postgres large
  objects and code that drops zcd's triggers are not covered.
- **The redirect from the old address becomes permanent (301) on your own domain at `cleanup`**, and
  browsers keep a 301 forever. A new domain may show certificate errors for about 30 minutes. Telling
  Google Search Console about the move is up to you.

See [Growing past 0 €](docs/graduate.md).

## Install

### Prerequisites

| You need | What for |
|---|---|
| **Linux x86_64, or macOS** on Apple Silicon or Intel | Release builds exist for these. Windows x86_64 is experimental, see [Windows](#windows-experimental); other platforms need a source build, which is untested |
| **Google Cloud CLI** (`gcloud`), signed in twice | zcd uses Application Default Credentials and falls back to gcloud's login. It never uses service-account keys |
| **Docker with buildx** | zcd builds images locally (`linux/amd64`) and pushes them to Artifact Registry. On Apple Silicon these builds run under emulation, see below |
| **GitHub CLI** (`gh`), only for `zcd ci` | Deploying, routing and the rest do not use it (details below) |
| **curl and xz** (`xz-utils` on Debian and Ubuntu) | The plugin shim downloads and unpacks the release with them. It also needs `sha256sum` (or `shasum`), `awk` and `find`, which most Linux installs have. macOS has all of it: its `tar` unpacks `.tar.xz` without `xz` |
| **A Cloud Billing account** with a payment method | See [Manual steps](docs/manual-steps.md#manual-steps) |

Sign in to Google Cloud, and give Docker your gcloud login for the two registry hosts:

```sh
gcloud auth login
gcloud auth application-default login
gcloud auth configure-docker us-central1-docker.pkg.dev,europe-west1-docker.pkg.dev
```

`europe-west1` is the project's region unless you pass `zcd init --region`; `zcd doctor` prints this
command with the hosts that lack a login. Then check the local setup:

```sh
zcd doctor                          # checks the local part, prints the command that fixes each problem
zcd doctor --project <project-id>   # also checks the billing side
```

<details>
<summary>More on the registry login, <code>gh</code> and the shim's tools</summary>

- **Registry hosts.** `gcloud auth configure-docker` takes a comma-separated list of registry hosts.
  `us-central1` holds the kill switch image `zcd init` builds. The other host is the project's region, where
  the app images go: `europe-west1` unless you passed `zcd init --region`; the plan `zcd init` prints names
  it as "services region". This is the project's region even when one app sets a different `region` in
  `zcd.toml`. `zcd doctor` checks both hosts (the project's own region with `--project`, else
  `europe-west1`) and prints this command with the hosts that lack a login. If you skip it, `zcd deploy`
  stops before the build with the command for its host; `zcd init` learns it only when docker refuses the
  push of the kill switch image, after the build, and then prints the command.
- **`gh`.** `zcd ci` reads the repository's numeric IDs with `gh api` (signed in with `gh auth login`; or
  pass `--github-owner-id` and `--github-repository-id` and skip `gh`).
- **curl and xz.** The plugin shim downloads the release with curl and unpacks the
  `.tar.xz` with `tar` (a release you unpack by hand needs xz too).
- **Docker on Apple Silicon.** Cloud Run runs `linux/amd64` images, so on an Apple Silicon Mac Docker
  builds them under emulation: it works, but a build takes several times longer than on an Intel machine.
  Docker Desktop does this out of the box (its Rosetta option makes it faster); other runtimes, such as
  Colima, need amd64 emulation turned on. The same applies to the kill switch image `zcd init` builds.

</details>

### Claude Code plugin

```text
/plugin marketplace add Firsak/zero-cent-deploy
/plugin install zero-cent-deploy@zero-cent-deploy
```

The plugin puts a `zcd` shim on the PATH of Claude Code's Bash tool. On first use the shim downloads the
pinned zcd release from GitHub Releases and checks it against the sha256 pinned in the shim; on a mismatch
it stops and runs nothing. The download needs no GitHub login.

The plugin's consent hook fails closed: if it crashes, cannot start or runs out of time, Claude Code
blocks the command instead of letting it run. This needs Claude Code v2.1.295 or later; older versions
let the command through when the hook fails.

A few commands you run yourself in your own terminal, so that a value stays out of the chat (`zcd secret
set`, the Neon and GitHub keys). Claude Code puts the shim on the PATH of its Bash tool only, and the
plugin's folder changes with each version. To use `zcd` in your own terminal, ask the agent to install the
launcher, or run `zcd-launcher install` through it: it writes `~/.local/bin/zcd`, which runs the plugin's
shim (the one Claude Code ran last, so it follows plugin updates), and when that folder is not on your PATH
it adds one marked line that appends it to PATH in your shell's startup file (`.zshrc`; `~/.bashrc`, or on
macOS the login file bash reads; `--no-profile` only prints the line). It never replaces a `zcd` that is
not the launcher (except a link to a plugin shim, which would break on the next update), and says so when another `zcd` comes first on your PATH. `zcd-launcher uninstall` removes
the launcher and that line. Without the launcher, the agent gives you each command with the shim's full path.

<details>
<summary>Where the shim caches zcd, and how it checks the cache</summary>

The shim caches the verified binary as
`${XDG_DATA_HOME:-~/.local/share}/zcd/<version>/<target>/zcd` (`ZCD_CACHE_DIR` replaces the `.../zcd`
part), with the binary's own sha256 in `zcd.sha256` next to it. The target is
`x86_64-unknown-linux-musl` on Linux, `aarch64-apple-darwin` on Apple Silicon (also from a terminal that
runs under Rosetta), `x86_64-apple-darwin` on an Intel Mac and `x86_64-pc-windows-msvc` in Git Bash on
Windows, where the binary is `zcd.exe` (with `zcd.exe.sha256`). Every later run checks the cached binary
against `zcd.sha256` and refuses to run a binary that changed; this catches a corrupted or swapped binary,
not someone who can rewrite both files. A cache without `zcd.sha256` (from an older shim) is downloaded and
verified again.

On a Mac and on Windows the shim also caches the Linux musl build of the same release, verified the same way, and passes
its path to zcd in `ZCD_DIST_BINARY`: CI runs on Linux, and `zcd init` uploads that build for it (see
[zcd for CI](docs/development.md#zcd-for-ci-dist-bucket)). zcd checks it against its `zcd.sha256` whenever
it reads it. If that download fails, zcd still runs, `zcd init` skips the upload, and the next run tries
again.

</details>

### CLI only

> [!IMPORTANT]
> zcd works without Claude Code, but then nothing asks before you apply a plan: you run every command
> yourself.

Take the archive for your platform and `sha256.sum` from the release, check them and put `zcd` on your
PATH:

| Platform | Archive |
|---|---|
| Linux x86_64 | `zcd-cli-x86_64-unknown-linux-musl.tar.xz` |
| macOS, Apple Silicon | `zcd-cli-aarch64-apple-darwin.tar.xz` |
| macOS, Intel | `zcd-cli-x86_64-apple-darwin.tar.xz` |
| Windows x86_64 (experimental) | `zcd-cli-x86_64-pc-windows-msvc.zip` |

```sh
sha256sum -c --ignore-missing sha256.sum                                  # Linux
grep aarch64-apple-darwin.tar.xz sha256.sum | shasum -a 256 -c            # macOS (x86_64-apple-darwin on Intel)
```

Download with `curl -LO` rather than a browser: macOS refuses to open an unsigned program that a browser
downloaded. If it does, `xattr -d com.apple.quarantine zcd` clears that mark.

`zcd init` uploads the static musl build for CI. On a Mac without the plugin, download
`zcd-cli-x86_64-unknown-linux-musl.tar.xz` as well, check it the same way, and point `ZCD_DIST_BINARY` at
the `zcd` inside it when you run `zcd init` and `zcd apply` (see
[zcd for CI](docs/development.md#zcd-for-ci-dist-bucket)). To build from source, see
[Development](docs/development.md#development).

### Windows (experimental)

zcd builds for Windows x86_64 (`x86_64-pc-windows-msvc`), starting with the first release after 0.2.1;
until then the shim says it has no build for this platform. It is checked only on GitHub's Windows
runners: the build, the tests, `zcd.exe --version` and the consent hook under Git Bash. Nobody has run a
deploy from a Windows PC yet.

- **Git for Windows (Git Bash) is required for the plugin.** Claude Code runs its Bash tool and plugin
  hooks with Git Bash; the shim and the consent hook are shell scripts. Without Git Bash the plugin does
  not work, and the hook fails closed, as everywhere: a command it cannot check is blocked. The hook
  also checks `zcd` commands of Claude Code's PowerShell tool (`zcd.exe` and the other names Windows runs,
  or zcd behind a Windows path).
- **Docker Desktop with Linux containers** (its default) and buildx, for the `linux/amd64` images.
- **Google Cloud CLI for Windows.** It installs `gcloud.cmd`; zcd finds it through `PATH` and `PATHEXT`.
  zcd reads the Application Default Credentials where gcloud writes them on Windows
  (`%APPDATA%\gcloud\application_default_credentials.json`).
- **unzip or PowerShell.** The shim unpacks the release `.zip` with `unzip`, or with PowerShell's
  `Expand-Archive` when Git Bash has no `unzip`. On Windows the shim also caches the Linux musl build that
  `zcd init` uploads for CI, which needs `tar` with `xz`.
- **Files and permissions.** zcd keeps its files in the same places under your user profile as on Linux
  under your home folder (`%USERPROFILE%\.config\zcd`, `%USERPROFILE%\.local\state\zcd`), even when `HOME`
  points elsewhere; it reads Docker's login config from `%USERPROFILE%\.docker`, as Docker does. The shim
  keeps its cache in `~/.local/share/zcd` of Git Bash. On Linux and macOS zcd makes the files that hold keys,
  passwords and plans readable only by you (modes 600 and 700). On Windows it sets no permissions of its
  own and relies on the default access rules of your user profile, which keep it to you and the
  administrators of the PC.
- **Hidden input.** `zcd secret set`, `zcd neon login` and `zcd ci --set-github-token` hide what you type
  only in a Windows console: Windows Terminal (Git Bash inside it too), PowerShell or cmd. In mintty, Git
  Bash's own window, zcd refuses to read the value rather than show it.
- **Not checked on Windows:** `zcd-launcher` (zcd in your own terminal), the dashboard in a browser, and a
  full deploy with Docker Desktop.

## Quick start

### With the plugin

Open Claude Code in the app's repository and ask "deploy this repo". The skill reads the matching recipe,
runs zcd and tells you what each plan does before Claude Code asks you to approve it.

- It does not expect a `zcd.toml`: when `zcd deploy` reports that it is missing, the skill proposes one
  from the recipe, shows it to you and writes it only after you agree. If you already have one (the
  example below ships with one), it uses that.
- `zcd init` still comes first: it sets up the one shared project, which later runs find again by its
  `zcd-host=shared` label (a second machine needs no new `zcd init`), and `zcd init --isolated <app>` does
  the same for each app that gets its own project. Running it again only plans what differs, usually
  nothing.

### By hand

**1. Set up the shared project** (once):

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

**2. Write `zcd.toml`** in the app's repository, from a recipe, and set `project` to the project
`zcd init` planned:

```toml
schema = 1
name = "my-site"                     # becomes the Cloud Run service name
recipe = "static"
project = "zcd-home-4f2a1c"          # the project zcd init planned

[route]
domain = "zcd-home-4f2a1c.web.app"   # the project's Hosting site, or your own domain
path = "/my-site"
```

`project` is optional in the file: without it `zcd deploy` and `zcd route` stop with a "no ... project"
error unless you pass `--project <id>` each time. `zcd init` does not write the file for you.

**3. Deploy and route.** Each command that plans prints a plan id; run `zcd apply <plan-id>` after it:

```sh
zcd deploy                 # no Dockerfile yet: plans the generated files; zcd apply <plan-id>
zcd deploy                 # first deploy: plans the public service; zcd apply <plan-id>
zcd route                  # plans the Hosting rewrite for /my-site; zcd apply <plan-id>
zcd audit                  # no findings expected
zcd ci                     # optional, deploys on push: zcd apply <plan-id>, then commit
                           # .github/workflows/zcd-deploy.yml
```

**4. Open the site** at `https://<project>.web.app/my-site/`.

### Recipes

| Recipe | For |
|---|---|
| [static](recipes/static.md) | Static sites |
| [stacks](recipes/stacks.md) | Node, Python and Go apps |
| [api-neon](recipes/api-neon.md) | An API with a Neon Postgres database |
| [api-firestore](recipes/api-firestore.md) | An API with a Firestore database |
| [api-postgres-micro](recipes/api-postgres-micro.md) | An API with Postgres on a free e2-micro VM (experimental) |

## Security

- zcd never creates service-account keys. It uses your own login locally and Workload Identity Federation in
  CI, bound to the numeric IDs of the app's repository, so forks and look-alike repositories are refused.
- CI may deploy only its own app's services. It has no billing, budget, IAM, secret or kill switch rights.
- App secrets (API keys, tokens) live only in Secret Manager: you type the value into
  `zcd secret set <app> <NAME>` in your own terminal, `zcd.toml` lists only the names, and only the app's own
  runtime account can read them. Bundle mode keeps all of an app's secrets in one secret, within the free
  tier, with a small loader in the app. See [App secrets](docs/commands.md#app-secrets).
- Access tokens and GitHub tokens are never printed or logged, and error messages are scrubbed of the
  token even when a server echoes it back. A preview password is saved once, when it is drawn, in a file
  only you can read; zcd prints only its path unless you pass `--print-password`.
- Every change except a deploy of an existing service is a plan you approve; the plugin's hook asks before
  each one.

How zcd can lose you money or access, and what it does about each case:
[docs/security/threat-model.md](docs/security/threat-model.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md).

## Documentation

| Page | What it covers |
|---|---|
| **Getting set up** | |
| [Manual steps](docs/manual-steps.md) | What is left for you: billing account, project quota, hard stop, CI workflow, GitHub token, DNS |
| [Commands](docs/commands.md) | What each `zcd` command does |
| [Projects, isolation and previews](docs/projects-and-previews.md) | Shared and isolated projects, password-protected previews |
| [Scheduled rebuilds](docs/scheduled-rebuilds.md) | Date-gated pages through Cloud Scheduler |
| **Money and safety** | |
| [Kill switch and traffic tripwire](docs/kill-switch.md) | What closes the project, when, and how to revive it |
| [Risks and known limits](docs/risks-and-limits.md) | Where zcd can cost you money or fall short |
| [Removing things, and seeing the cost](docs/removing-and-cost.md) | `zcd down`, the dashboard and the bill |
| [Growing past 0 €](docs/graduate.md) | `zcd graduate` and `zcd downgrade`: a paid project under a monthly ceiling, and back |
| [Threat model](docs/security/threat-model.md) and [SECURITY.md](SECURITY.md) | How money or access can be lost, and how to report a vulnerability |
| **When something goes wrong, and beyond** | |
| [Troubleshooting](docs/troubleshooting.md) | Common errors and exit codes |
| [Development](docs/development.md) | Building, testing and releasing zcd |
| [ROADMAP.md](ROADMAP.md) | What comes after 0.1 |

## Roadmap

Google Cloud first. After v0.1: a paid path for apps that outgrow the free tier, code hosting and CI beyond
GitHub, then AWS and hosts with built-in free limits. See [ROADMAP.md](ROADMAP.md).

## License

MIT, see [LICENSE](LICENSE).
