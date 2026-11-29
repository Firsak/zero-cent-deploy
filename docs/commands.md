# Commands

What each `zcd` command does, grouped by task. Commands marked read-only change nothing; which of the
others plan first and which act at once is in [Plans and consent](#plans-and-consent).

**On this page:** [Set up and deploy](#set-up-and-deploy) · [Inspect](#inspect) ·
[Remove and recover](#remove-and-recover) · [Databases](#databases) · [Plans and consent](#plans-and-consent)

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
| `zcd revive --project <id>` | Plans bringing a project back after the kill switch tripped: link billing, re-arm, reopen; `--restore-earlier-episodes` also reopens what the kill switch closed in an earlier time it could not write its state |
| `zcd killswitch test --level 50\|100` | Sends a fake budget message; only in projects labelled `zcd-purpose=test` |

More: [Removing things, and seeing the cost](removing-and-cost.md) and
[Kill switch](kill-switch.md#kill-switch-and-traffic-tripwire).

## Databases

| Command | What it does |
|---|---|
| `zcd neon login` | Checks a Neon API key (from `NEON_API_KEY` or a hidden prompt) and stores it in `$XDG_CONFIG_HOME/zcd/neon-api-key` (default `~/.config/zcd/`, mode 0600); run it yourself in a terminal |
| `zcd neon link <neon-project>` | Plans an `api-neon` app's database: its own runtime account (the kill switch may act as it, so it can close the service) and a Secret Manager secret with the connection string that only that account reads. `--branch` picks a branch |
| `zcd neon logout` | Deletes the stored Neon key |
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

## Plans and consent

| Command | What it does |
|---|---|
| `zcd apply <plan-id>` | Executes a plan |
| `zcd plan show <plan-id>` | Read-only: summary of a stored plan |

- **Commands that change something only plan.** `init`, `route`, `ci`, `down`, `revive`, `neon link`,
  `firestore init`, `postgres init`, `domain` for a domain not bound yet or with `--apply-dns`, `--cutover`
  or `--rollback`, a first `deploy` and generated files only read and then print a plan with its id.
  `zcd apply <plan-id>` executes it.
- **Plans expire and refuse drift.** A plan expires after 15 minutes, and `zcd apply` refuses it when what
  it was planned against has changed (or, with `--project`, when it targets another project).
- **The plugin's hook asks you.** It makes Claude Code ask you before `zcd apply` and before every command
  that changes something at once (`zcd down --confirm=<name>`, `zcd killswitch test`, `--rotate-password`,
  `--adopt`, `--repair-state`, `zcd ci --set-github-token`, `zcd neon login`, any command line with a
  literal `NEON_API_KEY=` value) and before every `zcd down --delete-data`, and shows the plan's summary in
  that dialog.
- **Deploys of an existing service run without a plan.**
