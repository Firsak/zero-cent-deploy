# Growing past 0 €: `zcd graduate` and `zcd downgrade`

Some apps outgrow the free tier: they need a warm instance instead of cold starts, more CPU or memory, or a
bigger database. `zcd graduate` moves one app into a Google Cloud project of its own that pays for those
things, under a monthly **ceiling** you choose. `zcd downgrade` moves it back to its zero-cost project.

This is the paid part of zcd. Read [Money](#money-the-ceiling-and-how-far-it-can-be-passed) before you set a
ceiling: it is a limit zcd works hard to keep, not one Google guarantees.

**On this page:** [When to graduate](#when-to-graduate) · [Before you start](#before-you-start) ·
[`[graduate]` in zcd.toml](#graduate-in-zcdtoml) · [The stages](#the-stages) ·
[Money](#money-the-ceiling-and-how-far-it-can-be-passed) ·
[Maintenance mode](#maintenance-mode-while-the-data-moves) · [Address and redirect](#address-domain-and-redirect) ·
[Taking it back](#taking-it-back) · [Exit codes](#exit-codes-22-and-23) ·
[What zcd leaves to you](#what-zcd-leaves-to-you)

## When to graduate

`zcd audit` adds an INFO finding `ready-to-graduate` when a zero-cost project no longer sits comfortably in
the free tier: over the last 30 days it used more than half of the monthly Cloud Run free tier (requests,
vCPU-seconds or GiB-seconds), or its Hosting traffic in 7 days came close to three free days of 360 MiB. The
free tier is per billing account, so other projects on the account share it. The finding names the list
price of one warm instance in a project of its own (about 9 € a month in europe-west1).
Staying at 0 € is always an option; graduating is a choice you make.

## Before you start

- **Use a second billing account.** Google counts the free tier per billing account. One instance kept
  warm around the clock uses up most of the account's Cloud Run free tier by itself, so your zero-cost
  projects on the same account would start paying, and their 1-unit budget would make their kill switch
  close them. `zcd graduate --billing-account <ID>` takes the full ID of another account.
- **`--share-billing-account`** bills the paid project to the account of your zero-cost projects anyway. zcd
  warns, in the plan and again in the apply, how much of the free tier the minimum instances alone use. Use
  it only if you accept that your other apps may start paying and may be closed by their kill switch.
- **The project quota of the account.** The paid project takes one more project link of the billing account
  (often 5 per account). When the account already has 5 linked projects zcd warns; raising the quota is a
  manual form at Google (see [Manual steps](manual-steps.md#manual-steps)).
- **The hard stop of the zero-cost project stays off.** The kill switch of the paid app lives in the old
  project (see [Money](#money-the-ceiling-and-how-far-it-can-be-passed)); unlinking that project's billing
  would stop it. zcd refuses to graduate while the old project's hard stop is on, and refuses
  `zcd init --accept-hard-stop` there afterwards.
- **The app runs as zcd deployed it.** When its data moves, the old service's account gets access to the
  new database and its secrets. zcd refuses the `data` stage while the old service runs as any account
  other than the app's own zcd account: deploy it with `zcd deploy` first.
- **Neon.** An api-neon app keeps its Neon database by default. A paid Neon plan is set in the Neon console
  with your card; zcd cannot do it and warns when the project is still on Neon's free plan.

## `[graduate]` in zcd.toml

The table marks the app as graduating or graduated. Amounts are in the billing account's currency, with no
more decimal places than that currency has.

```toml
[graduate]
ceiling = 25              # the most the paid project may cost per month
on_ceiling = "stop"       # "alert", "stop" (default) or "unlink"
min_instances = 1         # kept warm, 0 to 10
max_instances = 10
cpu = 1                   # 1, 2, 4 or 8, billed per request
memory = "512Mi"
database = "cloud-sql"    # default: the recipe's database
domain = "app.example.com"            # new address, if the app has no domain of its own
maintenance_allow = ["POST /api/search"]
maintenance_page = "maintenance.html" # own page, else a built-in English one

[graduate.cloud_sql]      # only with database = "cloud-sql"
tier = "db-f1-micro"      # or "db-g1-small"
disk = "hdd"              # or "ssd"; cannot change later
disk_gb = 10
backups = true
deletion_protection = true
```

| Field | Default | Meaning |
|---|---|---|
| `ceiling` | required | The monthly ceiling |
| `on_ceiling` | `"stop"` | `alert` only reports (and sets no spend cap: the app never goes dark, nothing limits the spend but e-mails); `stop` stops the app until `zcd revive`; `unlink` also unlinks billing at 100 %, needs `--accept-hard-stop=<app>` and is refused with a database in the project |
| `cloud_run_cap` | `"auto"` | Google's spend cap for Cloud Run; `auto` is the ceiling minus the fixed costs, the reserve and the cap tail ([Money](#money-the-ceiling-and-how-far-it-can-be-passed)) |
| `min_instances`, `max_instances`, `cpu`, `memory` | 1, 10, 1, `512Mi` | Sizes of the paid service; `[run]` keeps the zero-cost sizes, and its `min_instances` must stay 0 |
| `database` | the recipe's | `none` (static), `neon` (api-neon), `cloud-sql` (api-neon or api-postgres-micro), `firestore` (api-firestore) |
| `firestore_collections` | — | The app's top-level collections; required when the app shares its Firestore database with other apps |
| `domain` | — | The new address when the app has no domain of its own; without it, `<project>.web.app` |
| `maintenance_allow` | `[]` | Requests other than GET, HEAD and OPTIONS that only read and may pass during maintenance mode; one whose raw path holds an encoded `/`, `\` or `.`, a `\`, a `;` or a `.`/`..` segment still gets the maintenance page |
| `maintenance_page` | — | Path of your own HTML maintenance page in the repository (UTF-8, at most 64 KiB) |

To change the ceiling later, edit `ceiling` and plan `zcd graduate --stage create` again. Once the paid project
exists it needs no billing flag: the plan keeps the account the paid project is linked to.

## The stages

```sh
zcd graduate --billing-account <ID>   # plans the next stage; apply it with zcd apply <plan-id>
zcd graduate                          # later stages and later create plans need no billing flag
```

Each run plans one stage (the next unfinished one, or `--stage <stage>`), prints what it changes and what it
costs per month, and stops. `zcd apply <plan-id>` runs it; with the plugin Claude Code asks you first. A
repeated plan of a finished stage shows 0 changes. After an interruption plan the stage again: every plan
starts from its first unfinished step. `--resume`, which zcd's messages name, does exactly the same as a plain
run.

| Stage | What happens | You do |
|---|---|---|
| `create` | The paid project, its billing link, budget, spend cap and kill switch (tested once with a fake alert), the database, copies of the app's image and secrets, the new service (closed to the public), its preview, route and domain | — |
| `ci` | Deploys to the old project stop (exit 22), the old scheduled rebuilds pause, CI for the paid project, `zcd.toml` and the workflow updated in your repository | Commit and push the repository change; zcd waits until the new workflow is on the deploy branch |
| `data` | The old CI loses its deploy rights; [maintenance mode](#maintenance-mode-while-the-data-moves) goes on; the data is copied and compared; the old service reads the new database | Watch the window |
| `switch` | The new service opens, the domain moves, the new address is checked, the old address answers with a temporary redirect (302), maintenance mode goes off | — |
| `cleanup` | Needs `--confirm=<app>`. The old services, images, secrets and CI access go; on the app's own domain the redirect becomes permanent (301) | Then nothing can be taken back with `--abort` |

With Cloud SQL, the job that sets up the database roles runs as an account of its own (`zcd-job-…`):
only it can read the instance admin's password, the app's account never can. The account goes with the
move's jobs in `cleanup` (or with `--abort`).

`zcd ls`, `zcd audit` and the dashboard show the stage, the ceiling, this month's spend and a forecast. Once a
`zcd downgrade` is cleaned up, they no longer list the app as moved.

## Money: the ceiling, and how far it can be passed

**What the ceiling is made of.** The plan prints `ceiling = cap + fixed + reserve + cap tail` and refuses a
ceiling that is too small, with the smallest one that would work:

- **fixed**: what a stop does not remove: a Cloud SQL instance, its disk and backups, Firestore storage.
- **reserve**: spend outside Cloud Run that Google's spend cap does not see (Hosting traffic beyond the
  free daily quota, Firestore reads and writes), at least 1 unit of the currency.
- **cap tail**: what Cloud Run can still spend in the minutes before Google enforces its cap: about 15
  minutes at `max_instances` busy instances.
- **cap**: the rest, for Cloud Run; it must cover the warm instances and the current traffic with room to
  spare.

**Prices are list prices in your account's currency.** zcd reads them from Google's Cloud Billing Catalog
in the currency of the billing account, without the free tier, credits or discounts. Your real bill is
usually lower; the ceiling is checked against the list price, so it errs on the early side. As a rough
guide (europe-west1, EUR, December 2026): one instance with 1 vCPU and 512 MiB kept warm all month costs
about 9 €; Cloud SQL `db-f1-micro` about 7 € plus its disk. An app with one warm instance and Neon needs a
ceiling of about 15 €, with Cloud SQL about 23 €. Google can change prices; the plan always shows the
current ones.

**Two guards.**

1. **Google's spend cap for Cloud Run.** With `stop` and `unlink`, Google itself pauses every Cloud Run
   service and job of the paid project once Cloud Run passes the cap. Verified live: about 8 minutes after
   the cap was passed every service answered **Google's own bare 503 page**, not your app and not a zcd
   page, until the next month or until the cap is lifted (`zcd revive --lift-spend-cap`, about 12
   minutes until the app answered again). zcd sees this state only by reading the budget; `zcd ls`,
   `zcd audit`, the dashboard and `zcd revive` report it.
2. **zcd's kill switch for the paid project.** It runs in the old zero-cost project, on a different
   project (and, with a second account, a different billing account), so Google's pause of the paid
   project's Cloud Run does not stop it. It sees all of the project's spend, including Hosting and
   Firestore, and stops the app (ingress closed, warm instances to 0, Hosting site disabled) **before** the
   spend reaches the ceiling: when the spend so far, plus the fixed costs to the end of the month, plus 14
   hours at the current rate, reaches it. A traffic tripwire stops it sooner when the spend rate passes
   10 % of the ceiling per hour.

**How far it can be passed, honestly.**

- **Billing data is 10–12 hours late** (verified live). Everything above works from that data, so zcd
  plans with a margin of 14 hours.
- Google sends budget messages about every 20 minutes (sometimes 40). A spend rate just under the
  tripwire that starts right after a message is seen only with the next one, so the month can end **up to
  about 10 % above the ceiling** (about 0.1 × ceiling).
- The cap tail is inside the ceiling, but it is an estimate from a live test, not a promise from Google.
- **Neon is outside the ceiling.** A paid Neon plan is billed by Neon; zcd's ceiling covers Google only.
- With `alert` nothing stops: you get e-mails and warnings, and the spend can go past the ceiling.
- With `unlink`, at 100 % billing is unlinked, which stops everything in the paid project; zcd refuses
  `unlink` with a database in the project, whose data that would put at risk.

**Bringing it back.** While the month's spend still meets the stop rule, `zcd revive` refuses: raise
`ceiling`, plan `zcd graduate --stage create`, then `zcd revive`. While the kill switch keeps the project
closed, that create plan only writes the new ceiling (the budget, the spend cap unless Google enforces it, and
the kill switch's settings) and opens nothing; anything else it would do waits, and the plan says so: plan it
again after `zcd revive`. In a new month `zcd revive` re-arms as usual. `zcd revive --raise-budget` is refused in a paid project. `--lift-spend-cap` lifts Google's cap until
the next month; zcd's own kill switch stays.

## Maintenance mode while the data moves

While two services answer and the data moves between two databases (from the start of `data` to the end of
`switch`), zcd keeps the old database read-only so that no write gets lost. Static apps and an api-neon app
that keeps its Neon database have nothing to move and no maintenance mode.

**What users see.** Pages and reads work. Writes (any request but GET, HEAD and OPTIONS, unless listed in
`maintenance_allow`) get a 503 maintenance page with `Retry-After: 300`: HTML for browsers, JSON otherwise
(or your `maintenance_page`). A write that the filter lets through gets the database's read-only error
from your app. The app itself gets `ZCD_MAINTENANCE=1` in its environment during the window and can show a
banner ("saving is paused for a few minutes").

**How long.** The plan prints the window: the copy (by the database's size), plus for Firestore 7–10 minutes
in each direction, plus about 4–6 minutes for the domain to move and a minute of checks. Firestore takes
that long because Google applies the access change gradually: verified live, access flickered between
allowed and denied for minutes. If the domain cannot move the normal way, the fallback costs about 35
minutes of errors and needs `--accept-downtime=<app>`.

**During the window** every deploy of the app is refused with exit 23, from you, from CI and from a
scheduled rebuild. A scheduled rebuild that falls in the window fails with exit 23 and its GitHub Actions
job turns red (GitHub may e-mail you about it); that is expected, nothing is deployed, and the next slot
after `switch` runs as usual.

**The read-only mode has limits.** It protects against the app's ordinary code, not against a deliberate
bypass:

- Postgres (Neon, the VM, Cloud SQL) is made read-only by triggers on every table, set as the app's own
  database role. **Tables created during the window** (a migration running then) are not covered;
  **large objects** (`lo_*`) are not blocked; and the app's role owns its tables, so **code that drops the
  triggers** can write again.
- Firestore is made read-only by swapping the app account's role for a read-only one; that takes 7–10
  minutes to take effect everywhere (see above).

`--no-maintenance-filter` keeps the database read-only but shows no maintenance page (users see the app's
own errors). `--no-maintenance=<app>` skips maintenance mode altogether: writes during the copy may be lost,
the copy is not compared, and `--abort` stops working as soon as the old service uses the new database.

## Address, domain and redirect

- The app's own domain moves to the new project in `switch`: the new site takes the domain while the old one
  still serves it, then zcd writes exactly the DNS records Firebase asks for, through Cloudflare (set
  `CLOUDFLARE_API_TOKEN` in your terminal before `zcd apply`, as for `zcd domain --apply-dns`). Verified live between two projects: no errors, about 4
  minutes. A new `[graduate].domain` gets its certificate in `create`, ahead of time. Still, **a new
  domain can show certificate errors for about 30 minutes** while Google issues and spreads its certificate,
  and the fallback move has them for sure.
- The old address redirects to the new one: `302` (temporary) from `switch`; on the app's own domain `301`
  (permanent) from `cleanup`. **Browsers keep a 301 forever** and it cannot be withdrawn; that is why it waits
  for `cleanup --confirm=<app>`. On `*.web.app` the redirect stays 302. The old Hosting site keeps the
  redirect: Google recommends keeping redirects for at least a year.
- **Search engines:** tell Google about the move yourself in Search Console (the change of address tool);
  zcd does not touch Search Console.

## Taking it back

- `zcd graduate --abort` takes the move back until the new database becomes writable in `switch` (or the
  redirect becomes permanent). The old service returns to the old database and address, and the paid
  project's services, secrets, images, CI access and spend cap go; the paid project with its budget and kill
  switch stays. A Cloud SQL instance holding a copy goes only with `--delete-data=<app>` (exported first);
  otherwise it stays and keeps costing its monthly price, which the plan prints.
- After that point users may have written to the new database, so `--abort` is refused: finish with
  `--resume`, then `zcd downgrade`.
- `zcd downgrade [<app>] [--database neon|firestore]` moves the app back to its zero-cost project in the
  same stages, with the same maintenance mode, checks, `--resume` and `--abort`. Cloud SQL data moves only to
  an **empty** Neon database you linked with `zcd neon link`. The plan lists what you lose:
  the warm start, the larger sizes, Cloud SQL, Google's spend cap and the free tier of the second account.
  Its `cleanup` refuses while the Cloud SQL instance exists; `--delete-data=<app>` exports and deletes it.
  The cleanup counts this month's recorded spend as acknowledged, so the budget of 1 does not close the
  project at once; with no record of this month yet, the first budget message at half the budget closes it
  until `zcd revive`. A 301 already set stays forever.
- `--delete-data=<app>` deletes data that cannot be restored: the app's own documents left in a shared
  Firestore database, or the Cloud SQL instance after an export. Without it zcd never deletes data.

## Exit codes 22 and 23

| Exit code | Meaning | What to do |
|---|---|---|
| 22 | The app moved to its paid project: deploys to the old project are refused | Deploy from the updated `zcd.toml` (commit and push the change of the `ci` stage) |
| 23 | The service is in maintenance mode while its data moves | Wait for the `switch` stage, then deploy again; a red scheduled rebuild in the window is expected |

## What zcd leaves to you

- Search Console's change of address, and the paid Neon plan.
- Deleting the paid project or the old one, and unlinking billing: zcd never does either.
- The old project keeps the site with the redirect, the paid app's kill switch and the old data
  (Firestore documents unless `--delete-data`, the VM's disk of api-postgres-micro; Neon is never touched).
- Not in this version: a load balancer, Cloud CDN, Cloud Armor, always-allocated CPU, graduating in place,
  more than one region.
