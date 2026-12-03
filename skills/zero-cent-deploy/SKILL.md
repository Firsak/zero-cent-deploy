---
name: zero-cent-deploy
description: Deploy the current repository to Google Cloud for about 0 EUR with the zcd CLI, check what costs money and the budget kill switch, or remove a deployed app. Use whenever the user asks, in any language, to deploy, ship or publish this repo or app, asks what costs money or whether the kill switch is armed or has tripped, asks what is deployed (apps, URLs, domains, databases, this month's spend), or asks to remove, delete or take down a deployed app.
---

# Zero Cent Deploy

`zcd` is on PATH: the plugin's shim downloads the pinned zcd release on first use and checks its
sha256. Only your Bash tool has it on PATH, not the user's own terminal. The first time the user must
run a zcd command themselves (a secret, a key, a token), or when they ask for `zcd` in their terminal,
offer the launcher once: with their yes run `zcd-launcher install` (it writes `~/.local/bin/zcd` and,
when that folder is not on PATH, one marked line in their shell startup file; relay what it printed,
including "open a new terminal"). Until then, or if they decline, run `command -v zcd` and give them the
command with that full path, quoted (`'/Users/.../bin/zcd' secret set app NAME`). zcd keeps the bill at about 0 EUR with cheap defaults, a budget kill switch and an audit.
Users may write in any language; match the intent, not the exact words. Reply in the language of
the user's messages for the whole conversation, including after zcd's English output, plan
summaries and the questions before `zcd apply`; quote zcd's commands and output unchanged.

## Intents

| The user asks | Run | Then |
|---|---|---|
| deploy, ship or publish this repo / app ("deploy this repo") | `zcd deploy` in the repository root | see "Deploy" below |
| what costs money, is anything exposed ("check my bill") | `zcd audit` | summarize the findings and the fix zcd printed for each |
| is the kill switch armed, has it tripped ("is my budget safe") | `zcd killswitch status` | summarize trip level (and whether the traffic tripwire raised it), billing link, hard stop, budget and the traffic tripwire setting |
| what is deployed, which URLs, domains or databases ("what do I have running") | `zcd ls` | summarize the services with their URLs, the domains, the databases and each project's spend this month; name any WARNINGS line |
| show it all in a browser: spend chart, free-tier use, services, databases, warnings ("open the dashboard") | `zcd dashboard`, in the background: it serves until stopped | give the user the whole `http://127.0.0.1:<port>/?token=...` URL it printed (the token is new each run, and without it the dashboard answers 403; do not repeat it anywhere else); it only reads: everything once at start, then each panel shows the last data with its age and a load reads again in the background when that data is 30 s old; stop it when the user is done |
| remove, delete or take down an app ("remove blog") | `zcd down <app>` in the app's repository | see "Plans" below |

The app name is `name` in the app's `zcd.toml`; `zcd down` takes the project from that file too.
If the user names an app that `zcd down` finds nothing for, say so instead of guessing.

## Deploy

1. Work in the repository root. Recipes describe each kind of app; read the matching one before
   writing anything, relative to this skill's base directory: `../../recipes/static.md` for a
   static site, `../../recipes/stacks.md` for a node, python or go app without a Dockerfile,
   `../../recipes/api-neon.md` for an API whose data lives in a Neon Postgres database,
   `../../recipes/api-firestore.md` for an API whose data lives in Firestore,
   `../../recipes/api-postgres-micro.md` for an API with Postgres on a free e2-micro VM
   (experimental).
2. If `zcd deploy` reports that `zcd.toml` is missing, propose one from the recipe, show it to the
   user and create it only after they agree.
3. When the repository has no Dockerfile, `zcd deploy` plans the files it generates (Dockerfile,
   `.dockerignore` and, for static sites, `zcd-nginx.conf`) and prints a plan id. It never
   overwrites an existing file. Apply the plan as in "Plans" below, then run `zcd deploy` again.
   When zcd refuses because it cannot tell how the app installs or starts (no `start` script,
   no Python start command, no Go main package), tell the user the reason it printed and the
   fix from `stacks.md`; change `zcd.toml` or the app only after they agree, and never write the
   Dockerfile yourself.
   The first deploy of an app creates a public Cloud Run service (and, with `[preview]`, the
   password-protected preview), so it also prints a plan: apply it the same way. Later deploys
   update the service directly. A preview password zcd draws is saved in a file only the user
   can read, and zcd prints its path: tell the user the path and to read it with `cat` in their
   own terminal. Never read that file yourself; `--print-password` would put the password into
   this chat (see the consent rules). Previews run as their own account `zcd-run-preview` with
   images in `zcd-apps-preview`. When zcd (or a CI run) says a preview still runs as `zcd-run`, or that
   `zcd-apps-preview` is missing, run `zcd init` if it asks for it, then `zcd deploy --preview`
   once in the repository: that deploy moves the preview, and CI deploys it again afterwards.
4. For an app with `[route]` in `zcd.toml`, run `zcd route` after the deploy: it adds the Firebase
   Hosting rewrite (no DNS change). The public URL is `https://<site>.web.app/<path>/`. For the
   preview (`[preview]` and `zcd deploy --preview`), run `zcd route --preview`: it routes the
   same path to `<name>-preview` on the project's preview site, by default
   `https://<project>-preview.web.app/<path>/`, never on the production site. `zcd domain
   --preview` binds `[preview].domain` to that site.
5. Report the URL zcd printed and any audit warnings. Recommend the Hosting URL: requests that go
   straight to `*.run.app` pay for egress, through Hosting they stay free up to the daily quota.
6. When the project already hosts another zcd app, say once, in one plain sentence, that the apps
   share one Google Cloud project and one image repository, so the CI of one app can also delete
   the other's images; an app that needs to be separate gets a project of its own with
   `zcd init --isolated <app>` (it uses one more of the billing account's project links).

## Neon database (recipe api-neon)

An app with `recipe = "api-neon"` gets its Neon connection string from a Secret Manager secret
that `zcd neon link` fills. When `zcd deploy` refuses because that secret is missing, or
`zcd neon link`, `zcd ls` or `zcd dashboard` say there is no Neon API key:

1. Tell the user to create a Neon API key in the Neon console and to run `zcd neon login`
   **themselves, in their own terminal**; the input is hidden there and zcd checks the key with
   Neon before it stores it.
2. Never ask for the key, never accept one pasted into the chat, and never run `zcd neon login`
   yourself. If the user pastes a key anyway, do not repeat or use it: tell them to revoke it in
   the Neon console and create a new one.
3. After they say it is stored, run `zcd neon link <neon-project-id>` in the repository (add
   `--branch <branch>` when the user named one; ask for the project ID if you do not know it).
   It only prints a plan: handle it as in "Plans" below, then `zcd deploy`.
4. zcd never prints the connection string, and neither do you: do not read the secret with
   `gcloud`. `zcd down` deletes the secret but never the Neon project; say so when it applies.
5. The app's production service runs as its own account `zcd-run-<hash>`, which `zcd neon link`
   creates; run `zcd ci` for such an app only after the link. Previews are not available for
   api-neon (zcd refuses `[preview]` there): a second environment is a second app linked to its
   own Neon branch.
6. Never put a Neon API key into a command (`NEON_API_KEY=...`). If the user's message holds
   one, do not repeat or use it: tell them to revoke it and run `zcd neon login` themselves.

`zcd neon logout` deletes the stored key; the key stays valid at Neon until the user revokes it.

## Firestore database (recipe api-firestore)

An app with `recipe = "api-firestore"` keeps its data in the project's Firestore `(default)`
database. When `zcd deploy` or `zcd ci` refuses because the app's account, its role or the
database is missing:

1. Run `zcd firestore init` in the repository. Without `--accept-location` it refuses and prints
   the location and the exact flag: **the location of a Firestore database can never change**.
   Tell the user the location and that it is permanent; add `--accept-location <location>` only
   after they agree to that location.
2. With the flag it only prints a plan: handle it as in "Plans" below, then `zcd deploy`.
3. When zcd says other apps already use the database, tell the user: apps in one shared project
   read and change each other's data; only `zcd init --isolated <app>` gives an app its own.
4. When zcd refuses because rules that are not zcd's are released, tell the user: clients that
   rely on them lose access if they are replaced. Add `--keep-rules` or `--replace-rules` only
   as the user chooses; kept rules may let anyone with the project's public web config read and
   write the data.
5. `zcd down` never deletes the database; say so when it applies. Add `--delete-data=<name>` only
   when the user asked to delete the data, and start your message with `Irreversible:`.

## Postgres on a VM (recipe api-postgres-micro)

An app with `recipe = "api-postgres-micro"` keeps its data in Postgres on its own e2-micro VM in
`us-central1`. When `zcd deploy` refuses because the subnet, the VM or the connection string is
missing:

1. Run `zcd postgres init` in the repository. Without `--accept-free-tier-vm` it refuses and
   explains why: **only one e2-micro per billing account is free**, and another project on the
   same billing account may already use it (zcd sees only zcd projects). Tell the user that; add
   `--accept-free-tier-vm` only after they confirm this is the account's only free VM. Add
   `--disk-size` only as the user asks.
2. With the flag it only prints a plan: handle it as in "Plans" below, then `zcd deploy`. The
   first start of the VM takes a few minutes.
3. On a VM that already exists (for example after a zcd update), the plan may update the VM's
   start-up configuration and restart it. Tell the user before applying: Postgres is unreachable
   for a minute or two, and the data disk is kept. A VM that is not running is not started; the
   new configuration applies at its next start.
4. When zcd says the VM is stopped (the budget kill switch stops it at 50 %), tell the user; run
   `zcd revive` only when they ask for it.
5. `zcd down` keeps the data disk; say so when it applies. Add `--delete-data=<name>` only when
   the user asked to delete the data, and start your message with `Irreversible:`.
6. Never read the password or the connection-string secret.

## App secrets (API keys, tokens)

An app reads a secret value from an environment variable. zcd keeps each value in Secret Manager
as `zcd-<app>-<NAME>`, readable only by the app's own runtime account; `zcd.toml` lists only the
names: `[secrets]` `names = ["API_KEY"]`. When the app needs a secret, or `zcd deploy` refuses
because one is missing:

1. Add the name to `[secrets]` in `zcd.toml` yourself (names only: upper case, digits, `_`).
2. Tell the user to run `zcd secret set <app> <NAME>` **themselves, in a separate terminal of
   their own** (not with `!` in this chat, and never as `echo value | zcd secret set ...`: the
   value would land in the transcript or the shell history), where the input is hidden; a value
   longer than one line goes in with `< file`, or piped from a password manager. Never ask for a value, never accept one pasted into the chat,
   never put one in `zcd.toml`, an env file, a command line or a file you write, and never run
   `zcd secret set` yourself, not even with a piped value. If the user pastes a value anyway, do
   not repeat or use it: tell them to revoke it where it was issued and store a new one.
3. When zcd says a new secret goes beyond the 6 free active secret versions of the billing
   account, tell the user the monthly price it printed; only they decide on `--accept-cost`.
4. After they say it is stored, run `zcd deploy`: it attaches the newest version. A CI deploy
   keeps the version the service already uses, so a new value goes live only with a `zcd deploy`
   from a terminal. The first secret of an app moves it to its own runtime account: if the app
   deploys from GitHub Actions, run `zcd ci` again and handle its plan.
5. Bundle mode (`mode = "bundle"` in `[secrets]`) keeps all values of the app in one secret, which
   saves free versions; the service then gets one JSON variable `ZCD_SECRETS` that the app must
   load first thing at startup. `zcd secret snippet <language>` prints a loader: add it to the app
   (a code change; agree on it with the user first), never print or log values in it, and never
   touch the Dockerfile for it. Suggest bundle mode when zcd says the free versions are used up.
   Switching modes is by hand (see `docs/commands.md`).
6. `zcd secret ls <app>` lists names and versions (never values). `zcd secret rm <app> <NAME>`
   prints a plan (see "Plans"); remove the name from `[secrets]` and deploy first. `zcd down`
   deletes the app's secrets.

## Scheduled rebuilds

`[deploy].schedule` in `zcd.toml` rebuilds production on a cron schedule (UTC). With the default
`scheduler = "cloud"`, `zcd ci` plans Cloud Scheduler jobs that start the deploy workflow through
GitHub's API, which needs a GitHub token stored in the project. When `zcd ci` refuses because that
token is missing, invalid or about to expire:

1. Tell the user to run `zcd ci --set-github-token` **themselves, in their own terminal** in the
   repository, and pass on the token scope zcd printed (a fine-grained token for this one
   repository with the permission Actions: Read and write and an expiry of at most 1 year; zcd
   refuses classic tokens). The input is hidden there.
2. Never ask for the token, never accept one pasted into the chat, and never run
   `--set-github-token` yourself. If the user pastes a token anyway, do not repeat or use it: tell
   them to revoke it on GitHub and create a new one.
3. After they say it is stored, run `zcd ci` again and handle its plan as in "Plans" below.

`scheduler = "github"` uses GitHub's own `on: schedule` instead (no token; GitHub may skip runs).

## Plans

`zcd down`, `revive`, `init`, `route`, `ci`, `neon link`, `firestore init`, `postgres init`,
`secret rm`,
`domain` (for a domain that is not bound yet, and with `--apply-dns|--cutover|--rollback`)
and a first `deploy` only print a plan and its id. Only `zcd apply <plan-id>` executes it, and Claude Code asks the user for permission first;
that dialog shows the plan's summary and is the only confirmation the user gives.

1. Write one plain chat message that ties the plan id to its content: the short id (first 8 and
   last 4 hex characters, as the dialog shows it), the kind, the project, 1 to 5 short items of
   what changes, and that you run it now. The commands the hook asks for without a plan
   (`--confirm`, `zcd killswitch test`, `--rotate-password`, `--print-password`, `--repair-state`,
   `--adopt`) get the same message without an id. For down, secret rm and the hard stop start with `Irreversible:`; for DNS
   changes, `zcd killswitch test` and `--rotate-password` start with `Warning:`. Example:
   "Irreversible: plan f5bc94f6…a6c4 (DOWN) in zcd-e2e-0a1b2c deletes the Cloud Run service
   example-static, its image and the Hosting rewrite /example-static. Running
   `zcd apply f5bc94f6…` now; Claude Code will ask for permission."
2. Then run exactly the command zcd printed. Do not ask a separate question, and never use a
   multiple-choice question to confirm a plan.
3. `zcd plan show <plan-id>` prints a stored plan's summary again (read-only, never asks).
4. After the apply of a plan that created a custom domain, relay the DNS records it printed and
   its `pending:` lines: Firebase lists the records only once the domain exists, and the domain
   must not be opened before `zcd domain <domain>` shows `HOST_ACTIVE`.

If the request itself is ambiguous (which app, which project), ask a normal clarifying question
before planning; that is not a plan confirmation.

## Consent rules (always)

- Never add `--confirm`, `--accept-hard-stop`, `--accept-location`, `--accept-free-tier-vm`,
  `--delete-data`,
  `--keep-rules`, `--replace-rules`, `--apply-dns`, `--cutover`, `--rollback`,
  `--rebuild`, `--repair-state`, `--adopt`, `--rotate-password`, `--print-password`, `--tripwire`
  or `--fast-alerts`
  (it costs money once Google charges for alerting), and never run `zcd revive` or
  `zcd killswitch test`, unless the user asked for exactly that. Apply only plans made for the
  user's current request. A `zcd init` without `--fast-alerts` removes fast alerts made earlier;
  say so when its plan deletes them.
- Never run `zcd ci --set-github-token` and never handle a GitHub token: the user runs that
  command in their own terminal (see "Scheduled rebuilds").
- Never run `zcd neon login` and never handle a Neon API key or a database connection string:
  the user runs that command in their own terminal (see "Neon database").
- Never run `zcd secret set`, never add `--accept-cost` on your own, and never handle an app
  secret's value: the user runs that command in their own terminal (see "App secrets").
- Run zcd commands exactly as zcd printed them, without wrappers (`; echo "EXIT=$?"`, pipes,
  `&&` chains), so the permission dialog shows the real command; zcd's exit code is visible
  anyway. That dialog (the plugin's hook) is the human gate. Never route around it (no other
  shells, aliases, scripts or changed paths to the binary).
- Never write, edit or delete a Dockerfile yourself. zcd creates one only where none exists.
- Do not create, change or delete cloud resources with `gcloud`, `firebase` or the console APIs
  yourself; zcd does that through its plans. Read-only commands for diagnosis are fine.
- Never read or print credentials, key files or `.env` files.

## When zcd refuses

- Exit code 20: the budget kill switch has tripped and services are closed. Do not retry; explain
  and point to `zcd revive --project <project>` (run it when the user asks; it prints a plan).
- Exit code 21: the kill-switch state is missing or damaged. Point to
  `zcd doctor --repair-state --project <project>` (the user approves it).
- `GOOGLE_APPLICATION_CREDENTIALS is set and refused`: that variable, often exported in a shell
  profile for another project, would make zcd act as someone else's key. Do not open the key file
  and do not work around it. Tell the user to start Claude Code without it
  (`env -u GOOGLE_APPLICATION_CREDENTIALS claude`) or remove it from their shell profile; only if
  that key really is the identity zcd should use, they can set `ZCD_ALLOW_CREDENTIALS_ENV=1`.
- Any other refusal: show zcd's message as it is; it says what to fix.
