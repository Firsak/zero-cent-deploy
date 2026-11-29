# Recipe: api-firestore

An API in Cloud Run whose data lives in the project's Firestore `(default)` database (native
mode). zcd creates the database next to the service, gives only the app's own runtime account
access to it, and locks it against browsers with deny-all security rules. The app talks to
Firestore with Google's client libraries; no password or connection string exists. Example:
[`examples/api-firestore`](../examples/api-firestore).

## Cost

- Cloud Run scales to zero; a small API stays inside the free tier, like any other zcd app.
- **Only the `(default)` database gets Firestore's free quota.** The free quota is per project
  and per day (reads, writes, deletes, stored data, outgoing data): see Google's Firestore pricing
  page for the current numbers. Usage above it is billed. zcd never creates another (named)
  database, and `zcd audit` warns about one that exists.
- **The kill switch closes the API, not the database.** At 50 % of the budget it closes the
  service (ingress internal), as for every zcd app; Firestore itself cannot be closed and its
  data stays. Nothing but the service and the people with access to the project reach the data
  (see "Security rules"), so a closed service stops the app's reads and writes.
- Requests that go straight to `*.run.app` pay for egress. Route the API under a Hosting site
  (`[route]`) and share that URL.

## Region and the location that never changes

The database is created in the zcd project's region (`zcd init --region`, `europe-west1` by
default), the region the service runs in. That region must be one Firestore offers (see Google's
Firestore locations page); zcd refuses one it does not know, before it changes anything. **A Firestore database's location can never change
after it is created**: moving the data later means a new project and copying everything. So
`zcd firestore init` refuses to plan the database until you repeat its region:

```sh
zcd firestore init                                # refused: shows the warning and the flag
zcd firestore init --accept-location europe-west1 # plans it
```

A project that already has a `(default)` database elsewhere (another region, or a multi-region
such as `eur3` or `nam5`) is used only with `--accept-location <its location>`: every request
then crosses regions, which is slower, and what Google bills for that traffic has not been
verified by zcd. To keep the data next to the service, give the app a project of its own in the
right region: `zcd init --isolated <name> --region us-central1`, with `isolated = true` in
zcd.toml.

## Apps in one shared project share one database

A project has one `(default)` database. Every api-firestore app in the shared project uses that
same database, and every one of them can read and change the others' data (their own accounts
all hold `roles/datastore.user` on the project). `zcd firestore init` says so when another app
already uses it. **Only an isolated project (`zcd init --isolated <name>`) gives an app a
database of its own.** Keep the collections of different apps apart by name if they share one.

## Setup

1. **Firestore.** In the app's repository:

   ```sh
   zcd firestore init --accept-location europe-west1
   ```

   It prints a plan; `zcd apply <plan-id>`:
   - enables the Firestore and Firebase Rules APIs when they are off (only projects with an
     api-firestore app need them, so `zcd init` leaves them off);
   - creates the app's own runtime account `zcd-run-<hash>` (see "Its own runtime account"
     below) and lets the kill switch act as it;
   - grants that account `roles/datastore.user` on the project;
   - creates the `(default)` database in native mode with delete protection on (an existing one
     without delete protection gets it);
   - releases deny-all security rules when none are released (see "Security rules"); rules
     that are not zcd's are never replaced silently.

   Running it again prints "0 changes" when everything is in place. It also repairs a setup later
   (a removed role, a missing grant). If a database already exists by the time the plan runs,
   zcd uses it only when it is in the accepted location and in native mode, and turns its delete
   protection on.
2. **Deploy.** `zcd deploy` as for any app (the first deploy prints a plan as well), then
   `zcd route` for the Hosting rewrite. A deploy refuses before it builds anything when the
   app's account, its role, the kill switch's grant on it or the database is missing, with the
   hint to run `zcd firestore init`.
3. **CI** (optional). Run `zcd ci` after `zcd firestore init`: it refuses while the app's account
   is missing. CI deploys never create the database and never read the project's IAM policy.

## zcd.toml

```toml
schema = 1
name = "todo-api"                    # Cloud Run service and zcd-project label
recipe = "api-firestore"
project = "zcd-home-4f2a1c"          # the project `zcd init` planned; the database goes to its region

[run]
port = 8080
command = "python app.py"            # python: required unless a Procfile has `web:`

[route]
domain = "zcd-home-4f2a1c.web.app"
path = "/todo-api"
```

`[db]` is optional (`kind = "firestore"`); the app gets no connection string.

## How the app reaches Firestore

- The service runs as the app's own account, which holds `roles/datastore.user` on the project.
  The client libraries take its credentials from Cloud Run's metadata server; no key file and no
  secret exist.
- The revision carries `GOOGLE_CLOUD_PROJECT=<project>` and `FIRESTORE_DATABASE=(default)`.
- **The local check before a deploy runs the image without credentials.** `zcd deploy` starts
  the image on your machine and waits for 200 on the route path (or `/`). The app must start
  and answer that path without Firestore; create the client on the first request that needs it
  (the example does).

## Route

Firebase Hosting forwards the whole path, prefix included (`/todo-api/items`), and caches any
answer whose `Cache-Control` allows it. An API should therefore accept its route prefix and send
`Cache-Control: no-store` on answers that must not be shared (the example does both).

## Security rules

The project has Firebase (its Hosting site), so anyone who has the project's public Firebase web
config could talk to Firestore straight from a browser, if the security rules let them. Those
rules apply to browser and mobile clients only; the service reaches Firestore through IAM, which
the rules never apply to. So `zcd firestore init` releases rules that deny every client:

```
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if false;
    }
  }
}
```

Open rules would let anyone read and write the data and use up the free quota. When rules that
are not zcd's are already released, `zcd firestore init` refuses until you choose: browser or
mobile clients that rely on them would lose access. `--keep-rules` leaves them as they are
(`zcd audit` keeps warning while they are not deny-all); `--replace-rules` replaces them with
deny-all rules.

## Its own runtime account

The production service of an api-firestore app runs as its own service account
`zcd-run-<first 22 hex characters of the SHA-256 of the app name>` (display name "zcd runtime of
<name>"), not as the shared `zcd-run`: every app and every app's CI may act as `zcd-run`, and the
Firestore role would then be every app's.

- Only this account gets `roles/datastore.user` from zcd. Firestore offers no per-database
  access that zcd can rely on for `(default)`, so the role is project-wide (see "Apps in one
  shared project").
- `zcd ci` lets only this app's production CI act as it, as for api-neon.
- The kill switch may act as it: closing a service means changing it. `zcd init` restores that
  binding if it goes missing; `zcd deploy` refuses and `zcd audit` reports an error while it is
  missing.
- An account with this ID that zcd did not make (another display name) is refused, never used.
- `zcd down` removes its Firestore role, then deletes it after the app's services.

## Previews

**Previews are not available for api-firestore.** zcd's password-protected previews exist only
for the static recipe; `zcd deploy` refuses `[preview]` for every other recipe. A second
environment is a second app in a project of its own (`zcd init --isolated`), with its own
database.

## What zcd checks

- `zcd audit`, rule `firestore-database`: the project has no named database (only `(default)`
  is free), `(default)` sits in the project region, and its delete protection is on.
- `zcd audit`, rule `firestore-rules`: the rules released for `(default)` are zcd's deny-all
  rules.
- `zcd audit`, rule `datastore-access`: nothing but zcd's own accounts of apps holds a Firestore
  data role (`roles/datastore.user`, `.owner`, `.viewer`) on the project: not `zcd-run`, not
  another account, not a person. Once the project has a database, it also names service
  accounts (apart from Google's own agents) with a broad role that includes the data
  (`roles/editor`, `roles/firebase.admin`, `roles/datastore.importExportAdmin`).
- `zcd audit`, rule `runtime-sa`: the production service runs as the app's own account.
- `zcd ls` and `zcd dashboard` list each Firestore database with its location and type, and
  the apps whose own account holds a Firestore role.

## Remove

`zcd down <name>` deletes the app's services, images, routes and secrets, removes its account's
Firestore role and deletes the account. **It never deletes the database or its data**; the plan
says so and how to delete them:

```sh
zcd down todo-api --delete-data=todo-api
```

`--delete-data` repeats the app name, like `--confirm`, and the plugin asks before it runs. The
plan then turns off the database's delete protection (a step of its own) and deletes `(default)`
with all its data, after the app's services. **This cannot be undone**, and it deletes
everything in `(default)`, also data of apps removed earlier. Right before the deletion zcd
reads the roles again; when the deletion fails or its outcome is unknown, it turns the protection
on and says which state the database is in. Refused:

- while anyone else may use the database: another app's own account (also a deleted one), or any
  other member with a Firestore data role, apart from people who own the project (the plan also
  names service accounts whose editor or similar role includes the data);
- when the app's own account holds no unconditional Firestore role (nothing shows the database is
  the app's);
- for a database not in native mode.

Pass `--delete-data` in the same `zcd down` that removes the app: once the app's account and role
are gone, zcd can no longer tell that the database is the app's. A conditional role binding of
the account is not removed; the plan names it with the command that removes it.

## Limits of this version

- Native mode only: a `(default)` database in Datastore mode is refused.
- One database per project: apps in a shared project share it.
- The location is the project region, or an existing database's location with consent.
- No previews (see "Previews").
