# Recipe: api-neon

An API in Cloud Run whose data lives in a [Neon](https://neon.tech) serverless Postgres
database. zcd keeps the database's connection string in Secret Manager and hands it to the
service as an environment variable; Neon itself stays yours: zcd only reads from it and never
creates, changes or deletes anything there. Example: [`examples/api-neon`](../examples/api-neon).

## Cost

- Cloud Run scales to zero; a small API stays inside the free tier, like any other zcd app.
- **The database is outside the budget kill switch's reach.** Neon bills on its own account;
  its free plan has its own limits (compute hours, storage, branches). When a limit is reached,
  Neon decides what happens, not zcd. Keep an eye on the Neon console.
- **Egress from Cloud Run to Neon goes over the internet.** Every query and its answer leave
  Google's network, and Google bills internet egress. Small APIs stay small, but a chatty app
  (large result sets, many queries per request) makes this a cost to watch.
- The connection string takes one Secret Manager secret with exactly one version. A billing
  account gets 6 active secret versions for free; `zcd audit` counts them across your zcd
  projects.
- Requests that go straight to `*.run.app` pay for egress. Route the API under a Hosting site
  (`[route]`) and share that URL.

## Region

Keep the service and the database close: each query crosses the distance twice.

- Neon `aws-us-east-1` or `aws-us-east-2` with Cloud Run `us-central1`;
- Neon `aws-eu-central-1` with Cloud Run `europe-west1`.

The service runs in the zcd project's region (`zcd init --region`, `europe-west1` by default);
`region` in zcd.toml may only repeat it (`zcd audit` and `zcd deploy` refuse another). So create
the Neon project in a region near the zcd project's. An app whose database must sit elsewhere
gets a project of its own in a matching region: `zcd init --isolated <name> --region
us-central1`, with `isolated = true` in zcd.toml. `zcd neon link` notes it when the two are on different continents.

## Cold starts

A Neon compute on the free plan suspends after about 5 minutes without queries. The first query
after that waits until Neon resumes it, so the first request after an idle period is slower;
add the Cloud Run cold start when the service scaled to zero as well. Later requests are fast
again. Design health checks and clients with a generous timeout for that first request.

## Setup

1. **Neon project.** Create one in the Neon console (or use an existing one). Its default branch
   must hold exactly one database (a new project has `neondb`); zcd uses that database and its
   owner role. Note the project ID (project settings, for example `quiet-river-12345678`).
2. **API key.** Create a personal API key in the Neon console (Account settings, API keys), then
   run, **yourself, in your own terminal**:

   ```sh
   zcd neon login
   ```

   It reads `NEON_API_KEY` when that is set, else asks for the key with hidden input (piped
   input is refused: never paste the key into a chat). zcd checks the key with Neon, prints how
   many projects it sees and keeps it for later commands, by default in a local file; `zcd neon
   login --store secret-manager` keeps it in Secret Manager instead (see "The API key" below).
3. **Link.** In the app's repository:

   ```sh
   zcd neon link quiet-river-12345678            # the default branch
   zcd neon link quiet-river-12345678 --branch dev
   ```

   It prints a plan; `zcd apply <plan-id>`:
   - creates the app's own runtime account `zcd-run-<hash>` (see "Its own runtime account"
     below) and lets the kill switch act as it;
   - stores the connection string in the secret `zcd-<name>-database-url`;
   - sets the secret's access policy to one binding: only the app's account may read it (any
     other member, `zcd-run` included, is removed);
   - keeps exactly one version, and that version is always the newest one.

   Running it again prints "0 changes" while Neon hands out the same connection string; after
   a password reset in Neon it plans a new version and destroys the old one.
4. **Deploy.** `zcd deploy` as for any app (the first deploy prints a plan as well), then
   `zcd route` for the Hosting rewrite. A deploy refuses before it builds anything when the
   secret is missing, its newest version is not its only enabled one, or the app's account may
   not read it, with the hint to run `zcd neon link`.
5. **CI** (optional). Run `zcd ci` after `zcd neon link`: it refuses while the app's account is
   missing.

## zcd.toml

```toml
schema = 1
name = "todo-api"                    # Cloud Run service and zcd-project label
recipe = "api-neon"
project = "zcd-home-4f2a1c"          # the project `zcd init` planned; its region is close to Neon's

[run]
port = 8080
command = "python app.py"            # python: required unless a Procfile has `web:`

[route]
domain = "zcd-home-4f2a1c.web.app"
path = "/todo-api"

[db]
kind = "neon"
env = "DATABASE_URL"                 # the default; any upper-case variable name
```

## Route

Firebase Hosting forwards the whole path, prefix included (`/todo-api/items`), and caches any
answer whose `Cache-Control` allows it. An API should therefore accept its route prefix and send
`Cache-Control: no-store` on answers that must not be shared (the example does both).

## Its own runtime account

The production service of an api-neon app runs as its own service account
`zcd-run-<first 22 hex characters of the SHA-256 of the app name>` (display name "zcd runtime of
<name>"), not as the shared `zcd-run`. In a shared project every other app runs as `zcd-run`, and
every app's CI may act as `zcd-run`; a database password readable by `zcd-run` would be readable
by all of them.

- Only this account may read the database secret.
- `zcd ci` lets only this app's production CI act as it and removes the app's earlier grant on
  `zcd-run`, unless the same repository deploys another app that still runs as `zcd-run` (then
  the grant stays and `zcd ci` says so). No other app's CI gets it.
- The kill switch may act as it too: closing a service means changing it, which needs that.
  `zcd init` restores that binding if it goes missing; `zcd deploy` refuses and `zcd audit`
  reports an error while it is missing, since a budget trip could not close the service.
- An account with this ID that zcd did not make (another display name) is refused, never used.
- `zcd audit` reports anyone else who may act as the account (acting as it reads the password).
- `zcd down` deletes it after the app's services.

## Previews

**Previews are not available for api-neon.** zcd's password-protected previews exist only for
the static recipe (they are an nginx overlay); `zcd deploy` refuses `[preview]` for every other
recipe. For a second environment, deploy the same code as a second app (another `name`) linked to
its own Neon branch: `zcd neon link <neon-project-id> --branch <branch>`. Never hand the
production database secret to a preview: previews share one account, `zcd-run-preview`, across
the project.

## How the app gets the connection string

- The service's revision carries the env var `[db].env` (default `DATABASE_URL`) as a reference
  to the secret's `latest` version. Cloud Run reads it when an instance starts; it is never in
  the image, the plan, the workflow or zcd's output.
- After `zcd neon link` stored a new string, every instance that starts from then on uses it,
  without a deploy; running instances keep the one they started with until Cloud Run replaces
  them (or the next deploy).
- Secret Manager resolves `latest` to the version created last, even when that version was
  destroyed. zcd therefore always keeps the newest version: when the newest one is not the one
  holding the connection string, `zcd neon link` stores the string again as a new version.
- The string is Neon's direct connection (not the pooled one) with `sslmode=require`. A Cloud
  Run service of a zcd app runs at most 2 instances, so it opens few connections.
- **The local check before a deploy runs the image without the variable.** `zcd deploy` starts
  the image on your machine and waits for 200 on the route path (or `/`) before it pushes a
  revision. The app must start and answer that path without a database; connect lazily, on the
  first request that needs it (the example does).
- Deploys from CI never read Secret Manager. When the secret is missing there, the new revision
  cannot start and gets no traffic; the serving revision stays. Run `zcd neon link` from your
  machine.

## The API key

- Every command that talks to Neon (`zcd ls`, `zcd dashboard`, `zcd neon link` and `zcd apply` of
  a link plan) uses `NEON_API_KEY` when it is set, else the key file, else the key in Secret
  Manager: of the command's own project first (`zcd neon link`; also when the search for the
  other zcd projects fails), then of every other zcd project. It names the project whose secret
  it used. `zcd ls` and `zcd dashboard` look in Secret Manager for at most 5 seconds. They say
  nothing when no zcd project holds the key, and one line when Secret Manager could not be fully
  searched (the project search failed, `--project`'s secret could not be read, or no answer in
  time); Google Cloud is listed either way.
- **A local file (the default).** `zcd neon login` keeps the key in
  `$XDG_CONFIG_HOME/zcd/neon-api-key`, or `~/.config/zcd/neon-api-key` without
  `XDG_CONFIG_HOME`: directory mode 0700, file mode 0600, written in one step. zcd refuses a key
  file other users can read.
- **Secret Manager (your choice).** `zcd neon login --store secret-manager [--project <id>]`
  keeps the key in the secret `zcd-neon-api-key` of the project (`--project`, else `project` of
  zcd.toml), so zcd finds it on your other machines too. What it does:
  - before it writes, it prints how many of the 6 free active secret versions of the billing
    account the zcd projects use (app secrets need them too; each further one costs about
    0.06 USD a month), and refuses nothing;
  - only in a zcd project (one that `zcd init` made, with the label `zcd-host`); any other
    project is refused before the key is asked for;
  - it keeps one version: the new key is added, then every older version is destroyed (a newer
    one that another login added at the same moment stays). If destroying fails, the key is
    still stored and the message says so;
  - the secret has no IAM binding of its own: only principals with Secret Manager access on the
    whole project can read it. Those are the project's owners, and anyone you granted a Secret
    Manager role (such as Secret Manager Secret Accessor or Admin) on the whole project; zcd does
    not grant such a role and `zcd audit` does not check the project's roles for it. zcd refuses
    to write into a secret of that name that has a binding or lacks zcd's label, and `zcd audit`
    (rule `neon-key-secret`) reports any binding on the secret;
  - it is written by this command of yours, never by a plan. While the kill switch has unlinked
    billing, Secret Manager may not answer; a key file keeps working then.
- Never write the key into a command (`NEON_API_KEY=napi_... zcd ls`): the command ends up in
  shell history and, in Claude Code, in the transcript. The plugin's permission check asks
  before such a command runs and says to revoke that key. A key set beforehand in your own
  shell (`export NEON_API_KEY` in a terminal, not in a chat) is fine.
- `zcd neon logout` deletes the file. A key in Secret Manager stays there:
  `gcloud secrets delete zcd-neon-api-key --project <project>` deletes it. The key stays valid at
  Neon until you revoke it in the Neon console.

## What zcd checks

- `zcd audit`, rule `database-secret`: each app's database secret has exactly one active
  version, its newest version is enabled, the app's own account may read it, and nobody else is
  on its access policy (`zcd-run` included). The fix it prints is `zcd neon link
  <neon-project-id>`, which restores all of that.
- `zcd audit`, rule `runtime-sa`: the production service runs as the app's own account (or
  `zcd-run` for other recipes); any other account is an error.
- `zcd audit`, rule `neon-key-secret`: a Neon key kept in Secret Manager has no IAM binding on
  the secret. Project-wide Secret Manager roles are not checked: review them in the console (IAM
  page of the project) if you granted any.
- `zcd ls` and `zcd dashboard` list the Neon projects the key sees, each with its default branch
  and the zcd apps whose secret names it.

## Remove

`zcd down <name>` deletes the app's services, images, routes and secrets, the database secret
included (its access binding goes with it), and then the app's own runtime account. It never
deletes the Neon project or its data; the plan says so. Delete the Neon project in the Neon
console if nothing needs it.

## Limits of this version

- One database per branch: a branch with several databases is refused.
- Only the direct connection string; no pooled connection and no role other than the database
  owner.
- No previews (see "Previews").
