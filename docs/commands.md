# Commands

What each `zcd` command does, grouped by task. Commands marked read-only change nothing; which of the
others plan first and which act at once is in [Plans and consent](#plans-and-consent).

**On this page:** [Set up and deploy](#set-up-and-deploy) · [Inspect](#inspect) ·
[Remove and recover](#remove-and-recover) · [Databases](#databases) · [App secrets](#app-secrets) ·
[Plans and consent](#plans-and-consent)

## Set up and deploy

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

## Inspect

| Command | What it does |
|---|---|
| `zcd audit` | Read-only: finds what costs money, weakens the kill switch or leaks access; exits with 1 on any warning or error (`--fail-on` sets the level) |
| `zcd ls` | Read-only: services, domains, databases, kill switch level and this month's spend of every zcd project (`--json`); Neon projects with a Neon key |
| `zcd dashboard` | Read-only local dashboard on `127.0.0.1`: spend, free-tier use, services, databases, findings |
| `zcd killswitch status` | Read-only: trip level, billing link, hard stop, budget, traffic tripwire, heartbeat |
| `zcd debug whoami` | Read-only: the account, token source and quota project zcd would use |
| `zcd schema` | Prints the JSON Schema of `zcd.toml` |

## Remove and recover

| Command | What it does |
|---|---|
| `zcd down <name>` | Plans removing an app: its services, images, routes, secrets, CI access and schedule, and the database VM of an `api-postgres-micro` app. A Firestore database or a Postgres data disk stays; `--delete-data=<name>` deletes it with all its data |
| `zcd revive --project <id>` | Plans bringing a project back after the kill switch tripped: link billing, re-arm, reopen; `--restore-earlier-episodes` also reopens what the kill switch closed in an earlier time it could not write its state; `--lift-spend-cap` lifts Google's spend cap of a paid project until the next month |
| `zcd killswitch test --level 50\|100` | Sends a fake budget message; only in projects labelled `zcd-purpose=test` |
| `zcd graduate [<app>]` | Plans the next stage (`create`, `ci`, `data`, `switch`, `cleanup`) of moving an app to a paid project of its own under `[graduate].ceiling`; the first needs `--billing-account <ID>` or `--share-billing-account`. `--stage`, `--resume`, `--abort`; `--confirm=<name>` for `cleanup`, `--delete-data=<name>`, `--accept-hard-stop=<name>`, `--accept-downtime=<name>`, `--no-maintenance=<name>`, `--no-maintenance-filter`. See [Growing past 0 €](graduate.md) |
| `zcd downgrade [<app>]` | Plans moving a graduated app back to its zero-cost project in the same stages; `--database neon\|firestore` for a Cloud SQL database |

More: [Removing things, and seeing the cost](removing-and-cost.md) and
[Kill switch](kill-switch.md#kill-switch-and-traffic-tripwire).

## Databases

| Command | What it does |
|---|---|
| `zcd neon login` | Checks a Neon API key (from `NEON_API_KEY` or a hidden prompt) and stores it in `$XDG_CONFIG_HOME/zcd/neon-api-key` (default `~/.config/zcd/`, mode 0600), or with `--store secret-manager` in Secret Manager of a zcd project; run it yourself in a terminal |
| `zcd neon link <neon-project>` | Plans an `api-neon` app's database: its own runtime account (the kill switch may act as it, so it can close the service) and a Secret Manager secret with the connection string that only that account reads. `--branch` picks a branch |
| `zcd neon logout` | Deletes the stored Neon key file (a key kept in Secret Manager stays) |
| `zcd firestore init` | Plans an `api-firestore` app's database: its own runtime account with `roles/datastore.user`, the Firestore `(default)` database in the project region with delete protection, and deny-all security rules (rules that are not zcd's need `--keep-rules` or `--replace-rules`). The location never changes, so it needs `--accept-location <location>` |
| `zcd postgres init` | Plans an `api-postgres-micro` app's database in `us-central1` on an e2-micro VM; the list follows below |

`zcd postgres init` plans, in `us-central1`:

- the zcd network and subnet with Private Google Access;
- a firewall rule that admits only the subnet on port 5432 (in a shared project another app's service
  could reach it: the random password guards it, `--isolated` separates it);
- a reserved internal address;
- the app's own runtime account and the VM's own account;
- a copy of the Postgres image;
- the password and connection-string secrets;
- the e2-micro VM without external address, with a data disk that outlives it. `--disk-size` sets the
  data disk (10-20 GB).

> [!IMPORTANT]
> Only one e2-micro per billing account is free: `zcd postgres init` refuses while another zcd project on
> the billing account runs one or the disks would pass 30 GB, and it needs `--accept-free-tier-vm`.

## App secrets

An app reads an API key or a token from an environment variable. `zcd.toml` lists only the names, and how
they are stored:

```toml
[secrets]
names = ["API_KEY", "STRIPE_KEY"]
mode = "separate"   # the default; or "bundle"
```

Two modes:

| | `separate` (default) | `bundle` |
|---|---|---|
| Storage | one Secret Manager secret per name, `zcd-<app>-<NAME>` | one secret per app, `zcd-<app>-bundle`, holding a JSON object `{"NAME": "value", ...}` |
| What the service gets | one environment variable per name | one environment variable, `ZCD_SECRETS`, with the JSON object |
| Your app | works unchanged | must load `ZCD_SECRETS` at startup (a loader below) |
| Free versions used | one per name | one per app, whatever it holds |
| Size | 32 KiB per value | 32 KiB for the whole JSON |

| Command | What it does |
|---|---|
| `zcd secret set <app> <NAME>` | Stores the value: in the secret `zcd-<app>-<NAME>`, or in bundle mode as the key `NAME` of the app's bundle. It reads the value from a hidden prompt in your terminal, or from stdin (`< file` for a value longer than one line), never from an argument, an environment variable or `zcd.toml`, and never prints it. Run it yourself; the plugin asks before an agent runs it. `--accept-cost` allows a new secret beyond the free versions (below). `--mode` picks the mode where there is no `zcd.toml` of the app |
| `zcd secret ls <app>` | Lists the app's secrets: name (for a bundle, its key names), newest version and when it was added, active versions, the version the live service uses, and whether `zcd.toml` lists it. Never values |
| `zcd secret rm <app> <NAME>` | Plans deleting the secret with all its versions, or in bundle mode removing the key from the bundle (and deleting the bundle when it was the last key and nothing reads it; an empty bundle left while a service still read it goes the same way, by any name, once nothing does); `zcd apply <plan-id>` runs it. A separate secret is refused while any revision that serves traffic, or the service's template, still reads it: remove the name from `[secrets]` and deploy first |
| `zcd secret snippet <language>` | Prints the loader of bundle mode for `python`, `node`, `typescript`, `go`, `rust`, `ruby`, `php` or `java` |

How it works, in both modes:

- Only the app's own runtime account `zcd-run-<hash>` may read the app's secrets: the secret's IAM policy
  holds exactly that one binding. An app with `[secrets]` runs as that account (`zcd secret set` creates it
  and lets the kill switch act as it). If the app deploys from GitHub Actions, run `zcd ci` again after its
  first secret, so its CI may deploy as that account.
- `zcd deploy` passes the secrets to Cloud Run as environment variables that are read when an instance
  starts, pinned to the version number it found newest, never `latest`. Once the new revision serves, the
  older versions are destroyed. A name with no secret (or, in bundle mode, a name the bundle does not
  hold) makes the deploy refuse before it builds.
- `zcd secret set` destroys the older versions at once, except those the live service still reads: the
  versions its template pins and those of every revision that serves traffic (after a failed deploy the
  old revision keeps serving). They go with the next `zcd deploy` that serves, which moves the service to
  the new value. A new value reaches the service only with that deploy. zcd reads the service again
  right before each version it destroys, so a deploy running at the same time keeps what it pinned. A
  revision that reads a secret as `latest` keeps its newest enabled version; one that refers to it by
  project number (as `gcloud` may write it) keeps every version, since zcd cannot match the number.
- CI never reads Secret Manager. A CI deploy keeps the versions the live service uses, so a new value goes
  live only with a `zcd deploy` from a terminal; a listed name the live service does not use yet makes the
  CI deploy refuse. In bundle mode a person's deploy also sets `ZCD_SECRETS_KEYS` (the key names of the
  pinned bundle, never values), and CI refuses a listed name that is not among them.
- Rolling back by hand to an older revision (for example in the Google Cloud console) fails at instance
  start: the secret versions that revision pins are destroyed. Deploy again instead.
- Values are never mounted as files (a mounted secret is read from Secret Manager on every access, and
  access is billed beyond 10,000 a month).
- Only the production service gets app secrets; a password-protected preview runs as its own account
  without them.
- `zcd down` deletes the app's secrets with the rest of the app.

### Bundle mode: what your app does

zcd never changes your Dockerfile or entrypoint. In bundle mode your app loads `ZCD_SECRETS` itself:

- Copy a loader into the app and call it first thing at startup, before anything reads its configuration:
  [Python](../templates/secrets/zcd_secrets.py), [Node.js](../templates/secrets/zcd-secrets.js),
  [TypeScript](../templates/secrets/zcd-secrets.ts), [Go](../templates/secrets/zcd_secrets.go),
  [Rust](../templates/secrets/zcd_secrets.rs), [Ruby](../templates/secrets/zcd_secrets.rb),
  [PHP](../templates/secrets/zcd_secrets.php), [Java](../templates/secrets/ZcdSecrets.java)
  (`zcd secret snippet <language>` prints the same). Each is a few lines without a dependency. It sets
  every key as an environment variable of the process and removes `ZCD_SECRETS`. A secret replaces a
  variable that is already set, so an `ENV API_KEY=dummy` in the Dockerfile cannot hide it. Rust and
  Java cannot change their environment safely, so their loaders return a map for your configuration;
  `ZCD_SECRETS` then stays in the environment and a child process inherits it (the templates say how to
  drop it). Invalid JSON, or a value that is not a string, stops the app with a message that does not
  contain a value. A key that is not a name zcd accepts for an app secret is skipped, and only its name
  is reported on stderr. `ZCD_SECRETS_KEYS` (key names only) is left alone.
- PHP-FPM with `clear_env = yes` (the default of many images) hides the container's environment from the
  workers, `ZCD_SECRETS` included: set `clear_env = no`, or `env[ZCD_SECRETS] = $ZCD_SECRETS` in the pool.
- The whole JSON must stay below 32 KiB; `zcd secret set` refuses a value that would pass it. Keep large
  values (certificates, key files) in separate mode.
- Values must be text (UTF-8).
- Every value in the bundle is readable by the app's one runtime account; there is no access control per
  value. In separate mode the same account reads every secret too, so this changes nothing for the app.
- Switching modes is not automatic. A `--mode` that disagrees with the app's `zcd.toml` is refused, so run
  these from a directory without it (or point `--dir` there) and pass `--project`:
  1. `zcd secret set <app> <NAME> --mode <new mode> --project <project>` for each value;
  2. change `mode` in `zcd.toml` and run `zcd deploy`;
  3. `zcd secret rm <app> <NAME> --mode <old mode> --project <project>` for each old one.

  `zcd secret set` names an old copy it finds.

> [!IMPORTANT]
> Google gives each billing account 6 active secret versions a month for free; each further one costs
> about 0.06 USD a month. Destroyed versions are free. Preview passwords, database connection strings,
> the GitHub token of scheduled rebuilds and a Neon key kept in Secret Manager share the same 6.
> `zcd secret set` counts the active versions of the zcd projects it can read and refuses a new secret
> (or a first bundle) that goes beyond 6, or when it cannot count, unless you pass `--accept-cost`; in
> separate mode it suggests bundle mode instead. A new value for a secret the live service reads keeps
> that version until the next `zcd deploy`, so it counts as one more active version until then and needs
> the flag at 6; without a live service, a new value for an existing secret, and any key of an existing
> bundle, needs no flag. Projects outside zcd on the same billing account use the same free
> versions and are not counted. `zcd audit` warns (`secret-versions`) when the zcd projects pass 6, and
> checks each app secret (`app-secret`): readable by the app's account only (an error otherwise), one
> active version, a secret, or a key of the bundle, for every name in `[secrets]`, and no secret left over
> from the mode `zcd.toml` no longer uses (a warning: it still holds a billed version).

## Plans and consent

| Command | What it does |
|---|---|
| `zcd apply <plan-id>` | Executes a plan |
| `zcd plan show <plan-id>` | Read-only: summary of a stored plan |

- **Commands that change something only plan.** `init`, `route`, `ci`, `down`, `revive`, `graduate`,
  `downgrade`, `neon link`,
  `firestore init`, `postgres init`, `domain` for a domain not bound yet or with `--apply-dns`, `--cutover`
  or `--rollback`, a first `deploy` and generated files only read and then print a plan with its id.
  `zcd apply <plan-id>` executes it.
- **Plans expire and refuse drift.** A plan expires after 15 minutes, and `zcd apply` refuses it when what
  it was planned against has changed (or, with `--project`, when it targets another project).
- **The plugin's hook asks you.** It makes Claude Code ask you before `zcd apply` and before every command
  that changes something at once (`zcd down --confirm=<name>`, `zcd killswitch test`, `--rotate-password`,
  `--adopt`, `--repair-state`, `zcd ci --set-github-token`, `zcd neon login`, any command line with a
  literal `NEON_API_KEY=` value) and before every `zcd down --delete-data`, and shows the plan's summary in
  that dialog. It also asks before the consent flags of `zcd graduate` and `zcd downgrade` (`--confirm`,
  `--delete-data`, `--abort`, `--accept-hard-stop`, `--accept-downtime`, `--no-maintenance`,
  `--no-maintenance-filter`) and `zcd revive --lift-spend-cap`, although these only plan; a plain stage plan
  is not asked.
  A plain line that only reads (`zcd ls`, `zcd audit`, `zcd doctor`, `zcd killswitch status`,
  `zcd secret ls`, `zcd plan show <id>`, `zcd --version`, with plain arguments and nothing else on the line)
  runs without a question. Everything else goes through Claude Code's usual permission check.
- **Deploys of an existing service run without a plan.**
