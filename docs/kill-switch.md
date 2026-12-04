# Kill switch and traffic tripwire

What closes a zcd project, when, and how to bring it back.

**On this page:** [What it does](#what-it-does) · [Revive](#revive) ·
[Keep the state bucket as zcd made it](#keep-the-state-bucket-as-zcd-made-it) ·
[Traffic tripwire](#traffic-tripwire) · [Fast alerts](#fast-alerts)

## What it does

Google sends a budget message to the kill switch about every 20 minutes. What happens then:

| Spend this month | What the kill switch does |
|---|---|
| 50 % of the budget | Closes every Cloud Run service of the project to internal traffic, disables the Hosting sites zcd serves, stops VMs and sets service-level scaling that keeps instances to none. Visitors get 404. Reversible with `zcd revive`. Measured: all services closed 16 s after the message |
| 100 %, hard stop off (the default) | The same as at 50 %. Billing stays linked |
| 100 %, hard stop on | Also unlinks billing from the project: every service stops, and Google may delete data (Firestore, VM disks) for good. Measured: billing unlinked 11 s after the message |

> [!WARNING]
> **Billing data lags.** In our tests the budget saw spend about 10 to 12 hours after the spend started, so
> the budget alone reacts late. The [traffic tripwire](#traffic-tripwire) narrows that gap for traffic.
>
> Until then, the instance cap holds: each app runs at most 2 Cloud Run instances by default
> (`max_instances` under `[run]` in `zcd.toml`), so a spike or a retry loop slows responses instead of
> adding instances. The cap limits how fast an app spends, the kill switch how much.

- **The budget e-mail is the fallback.** Google also e-mails the billing account's administrators when a
  threshold is crossed; zcd leaves these e-mails on. If the kill switch is broken (`zcd audit` checks that it
  exists, is private and answered within the last 26 hours), act on that e-mail yourself.
- **The budget month** starts at midnight Pacific time, not UTC.
- While the project is closed, `zcd deploy` and `zcd route` refuse with exit code 20.

## Revive

- **`zcd revive --project <id>`** plans the way back: link billing again if the hard stop unlinked it,
  re-arm the kill switch relative to the spend so far, reopen what it closed, and publish new Hosting
  versions so the CDN drops cached 404s. It then closes again once this month's spend grows by another
  half of the budget.
- **`zcd revive --raise-budget <amount>`** raises the budget instead; **a raised budget stays raised until
  the next `zcd init`** sets it back to 1. zcd never lowers it by itself; `zcd audit` (and the audit
  inside `zcd deploy`), `zcd killswitch status`, `zcd ls` and the dashboard remind you of it.
- **A revive that stops halfway** (a lost connection, a closed terminal): `zcd revive --resume` finishes
  it. A site whose earlier Hosting version is gone gets a new version built from the config the kill
  switch recorded; `zcd route --rebuild --site <site>` does that for one site while a revive is
  unfinished. Both seen live.

## Keep the state bucket as zcd made it

The kill switch records every trip in the bucket `zcd-state-<project number>`. `zcd domain` keeps its DNS
backups there too (`dns-backups/`), next to a copy on your machine.

> [!IMPORTANT]
> Do not delete this bucket, change its permissions, or add a retention policy or a hold to it: while the
> kill switch cannot write there, it **does not unlink billing**, even with the hard stop on.

If the kill switch cannot write there:

- It still closes the project at 50 % and 100 %, but keeps the old settings only as labels on each service
  and VM it closes (and in the message of each Hosting release that disables a site). It does not unlink
  billing, even with the hard stop on.
- A VM whose labels it cannot write (on a project set up by an older zcd, until `zcd init` runs again) is
  stopped all the same; its logs name it, and `zcd revive` does not start it.
- As soon as it can write again, it records what it closed and the hard stop applies again.
- It answers the budget message with an error for 30 minutes, so Google retries it, and then stops
  retrying.
- `zcd audit` (rule `state-bucket`), `zcd killswitch status` and the dashboard show such a kill switch as
  degraded, and `zcd deploy`, `zcd route` and `zcd domain` refuse (exit code 21 while only the labels show
  the trip).

To fix it:

1. Remove any retention policy or hold, and run `zcd init --project <id>`: it restores the kill switch's
   permissions, and makes a deleted bucket again.
2. Run `zcd doctor --repair-state --project <id>`: it records what the labels show. If the bucket was
   deleted, the state object is missing until the kill switch's next budget message (about every 20
   minutes) rebuilds it from the labels; run the command after that.
3. Run `zcd revive --project <id>`. It restores only what this episode closed. A service or VM an earlier
   episode closed and the state does not record keeps its labels, and the plan lists it as left closed:
   `zcd revive --project <id> --restore-earlier-episodes` restores those too, each service to the ingress
   its label recorded and each VM started.
   - The plugin asks before that command, since a person may have meant some of them to stay closed.
     Without the flag, nothing is reopened that someone closed by hand. With it, anything that still
     carries the kill switch's labels is reopened, also when someone closed it again since: check the
     plan's list first.
   - `zcd revive` with nothing to revive and `zcd audit` (rule `earlier-episode-items`) list these items
     too. If a revive cannot remove the labels, it says so and prints the command that removes them.

## Traffic tripwire

On every budget message the kill switch also checks the last hour's traffic, so a traffic spike can close
the project before the billing data shows it.

| Aspect | Details |
|---|---|
| **What it reads** | The last hour of the project's Cloud Monitoring metrics: Hosting egress, Cloud Run egress to the internet, instance time and requests |
| **What it estimates** | The spend per hour at list prices minus the free allowances |
| **When it trips** | When the estimate reaches 10 % of the budget per hour (0.1 per hour at a budget of 1; never below 0.05). It closes the project at level 50, as a budget trip would |
| **How fast** | It acts on the next budget message after the last hour's average reaches the threshold. That should take about 20–40 minutes for traffic far above it and up to about an hour and a half for traffic just at it (estimates from the delay of Google's metrics) |
| **Live test** | At 5 %, 320 MiB pulled through Hosting within a minute tripped it at the next budget message, 16 minutes later; it closed the sites and services in about 15 seconds |
| **What it misses** | It sees only these metrics (not VMs, databases or other APIs) and never unlinks billing |
| **Why it runs high** | The estimate counts traffic served through Hosting twice (Google reports Cloud Run's answers to Hosting as internet egress too), so it runs high and can trip early |
| **Cost** | These metric reads are free at this volume |
| **Settings** | `zcd init --tripwire 25` sets another percent, `--tripwire off` turns it off; `zcd killswitch status`, `zcd audit` and the dashboard show the setting and any trip it raised |

## Fast alerts

Fast alerts (`zcd init --fast-alerts`, opt-in) add a Cloud Monitoring alert policy that tells the kill
switch within minutes. Every `zcd init` without the flag removes the policy again.

> [!WARNING]
> **With this option the 0 € promise does not hold:** Google charges for alerting from 2027-09-01 at the
> earliest ($0.35 a month per metric reference, one per condition, plus $0.50 per million points, about
> $0.79 a month for zcd's two conditions; the plan shows the price before you apply it).
