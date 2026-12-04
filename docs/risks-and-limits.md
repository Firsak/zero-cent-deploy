# Risks and known limits

Where zcd can cost you money or fall short, and what it does or does not do about it. Read this before you
put an app on zcd.

**On this page:** [Risks](#risks) · [Accepted risks](#accepted-risks) · [Known limits](#known-limits)

## Risks

| Risk | What it means |
|---|---|
| **Billing data lags 10–12 hours** | Spend can pass the budget before the kill switch hears about it; the tripwire covers traffic only |
| **The hard stop stops everything and may delete data** | Unlinking billing stops every service of the project; Google may delete resources for good, and getting them back is manual and not guaranteed |
| **The instance cap limits speed, not the total** | Each app runs at most 2 Cloud Run instances by default (`max_instances` under `[run]` in `zcd.toml`), so a traffic spike or a retry loop slows responses instead of adding instances. The cap acts at once; the budget hears about spend 10–12 hours late. The cap limits how fast an app spends, the kill switch how much. `zcd audit` warns above 2 instances or when no cap is set (Cloud Run then allows up to 100) |
| **Closing is not stopping** | At 50 % instances that a revision keeps running (minimum instances, CPU always allocated) stay billed; only the unlink at 100 % with the hard stop stops them. zcd deploys neither by default, and `zcd audit` flags both |
| **Neon is outside the kill switch's reach** | A Neon database is billed by Neon, not by Google: the budget and the kill switch neither see nor stop it. On Neon's free plan a database suspends after about 5 minutes without queries, so the first request after that waits for it to wake up |
| **Firestore data outlives a closed service** | The kill switch closes an `api-firestore` app's service, which stops the app's reads and writes, but Firestore itself cannot be closed: stored data above the free quota stays billed, and the hard stop's billing unlink may delete it. `zcd down` never deletes the database unless you pass `--delete-data` |
| **The free e2-micro is one per billing account** | An `api-postgres-micro` VM is free only while no other project on the same billing account runs an e2-micro, and its disks stay within 30 GB of pd-standard (Google's free tier page); zcd counts the zcd projects on the billing account and sees no others. The kill switch stops the VM at 50 %; its data disk stays, and `zcd down` keeps it unless you pass `--delete-data`. Cloud Run holds the zcd subnet for 1-2 h after the app's service is gone, so `zcd down` may leave the subnet and the network for a second `zcd down <name>` later; it says so |
| **The free tier is shared per billing account** | Other projects on the account can use it up; zcd's apps then pay from the first byte |
| **Cloudflare records must stay grey** | A proxied record in front of Firebase Hosting breaks issuing and renewing the certificate |
| **Direct `run.app` traffic pays egress** | Requests straight to `*.run.app` are billed from the first byte (0.09–0.11 € per GiB to Europe in our billed test). Through Hosting, 360 MB a day per project are free (Firebase's pricing page; our billing report counted 360 MiB) and more costs $0.15 per GB there (0.1347 € per GiB in our bill); `zcd audit` warns at 80 % of a day's allowance. Always share the Hosting URL |
| **A raised budget stays raised** | Until `zcd init` returns it to 1; zcd reminds you of it in `zcd audit`, `zcd killswitch status`, `zcd ls`, the dashboard and `zcd deploy` |
| **A broken kill switch** | Leaves only the budget e-mail |

> [!CAUTION]
> **Claude Code's bypass mode removes the consent gate.** With `--dangerously-skip-permissions` the hook's
> question is expected to be skipped, so an agent could apply plans with no human in the loop; this was not
> tested. Do not run zcd in bypass mode.

### Accepted risks

Details in the [threat model](security/threat-model.md).

- One app's CI can push, overwrite or delete the images of another app in the shared repository.
- CI can read the project's billing account ID (the ID alone grants no access).
- Anyone who can push to the deploy or preview branch can deploy it.
- The scheduled-rebuild token can start that repository's workflows until it expires.
- Generated Dockerfiles use official base images by version tag, not by digest.
- The release workflow installs its build tool with `curl | sh` from a versioned release URL.
- The consent hook matches command text and cannot see zcd started from a script file or a renamed copy.
- A preview password and the dashboard URL appear once in your terminal or agent transcript.

## Known limits

- **A refused scheduled rebuild looks like a success in Cloud Scheduler.** A scheduled rebuild that GitHub
  refuses (a revoked or expired token, a missing permission) still shows as a success in Cloud Scheduler.
  `zcd audit` (rule `dispatch-refused`) reads the refusals in the log of `zcd-dispatch` for the last 7 days
  and warns about every app refused after its last accepted rebuild, and about refused requests that name
  no app (a Cloud Scheduler job body that is not zcd's). Its limits:
  - A token stored after an app's latest refusal counts as the fix until the next scheduled run tells.
  - It checks the 5 apps with the newest refusals for a later accepted rebuild and names any others as not
    checked; when the log holds more refusals than one audit reads (300), it says that the older ones were
    not read.
  - A refusal more than 7 days old, such as one of a monthly schedule, is not seen.
  - CI deploys cannot read the log and skip this rule.
  - Verified live: a refusal for a disabled workflow (422) and one for an unusable token version were
    reported, and storing a new token cleared the second. Not seen live: a later accepted rebuild clearing
    a warning, and a log long enough to need a second page.
- **Services that do not run as zcd's accounts stay open.** The kill switch closes only Cloud Run services
  that run as one of zcd's own accounts. A service you deploy into a zcd project some other way, as another
  account (for example the default Compute Engine account), stays open when the budget trips: the kill
  switch logs an ALERT that it could not close it, and `zcd audit` (rule `runtime-sa`) flags it beforehand.
  Seen live.
- **The registry size lags after `zcd down`.** After `zcd down`, the reported size of the image registry
  can lag for up to about 12 hours, so `zcd audit` (rule `ar-total`) may warn falsely for a while.
- **Node and go images: one live deploy each.** Generated node and go images were deployed live once each (a
  minimal server behind Hosting, no CI build); larger apps on these stacks are untested.
