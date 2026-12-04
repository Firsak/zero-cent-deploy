# Manual steps

zcd does everything it can through Google's and GitHub's APIs (it also adds Firebase to the project, with
no console step); this page lists what is left for you.

| # | Step | When |
|---|---|---|
| 1 | [Install and sign in](#1-install-and-sign-in) | Always |
| 2 | [Create a billing account](#2-create-a-billing-account) | Always |
| 3 | [Mind the project-link quota](#3-mind-the-project-link-quota) | When the billing account is near its limit |
| 4 | [Decide on the hard stop](#4-decide-on-the-hard-stop) | Off by default; only if you want it |
| 5 | [Commit the workflow and protect the branches](#5-commit-the-workflow-and-protect-the-branches) | With `zcd ci` |
| 6 | [Store a GitHub token for scheduled rebuilds](#6-store-a-github-token-for-scheduled-rebuilds) | Only with `[deploy].schedule` |
| 7 | [Add DNS records for a custom domain](#7-add-dns-records-for-a-custom-domain) | Optional |

## 1. Install and sign in

Install gcloud and docker with buildx, and run the three `gcloud auth` commands of
[Prerequisites](../README.md#prerequisites). `gh` only for `zcd ci`.

## 2. Create a billing account

Create one with a payment method in the Google Cloud console. If you have several open accounts, pass
`zcd init --billing-account <id>`: the full ID, or its last four characters as zcd prints it (zcd shows
billing account IDs masked, as `…-3C4D`).

## 3. Mind the project-link quota

A billing account can be linked to only a few projects (zcd assumes the default of 5).
`zcd doctor --project <project-id>` shows how many are linked. All apps share one link; each
`zcd init --isolated <app>` uses one more.

At the limit `zcd init` fails with "Cloud billing quota exceeded": unlink a project you no longer need, or
ask Google for more at <https://support.google.com/code/contact/billing_quota_increase> (our request was
granted within an hour).

## 4. Decide on the hard stop

It is off by default. Only `zcd init --accept-hard-stop <project-id>`, naming the project, lets the kill
switch unlink billing (see [Kill switch](kill-switch.md#kill-switch-and-traffic-tripwire)).

## 5. Commit the workflow and protect the branches

`zcd ci` writes `.github/workflows/zcd-deploy.yml`; commit it on the branches its plan names.

> [!IMPORTANT]
> Protect those branches in the repository settings: anyone who can push to the deploy branch can deploy
> production, and anyone who can push to the preview branch can deploy the preview.

## 6. Store a GitHub token for scheduled rebuilds

Only if `zcd.toml` has `[deploy].schedule`. See [Scheduled rebuilds](scheduled-rebuilds.md#scheduled-rebuilds).

## 7. Add DNS records for a custom domain

Optional. Firebase lists the records a custom domain needs only once that domain exists on the Hosting
site. So for a new domain:

1. `zcd domain <domain>` prints a plan that creates it and changes no DNS record.
2. `zcd apply <plan-id>` creates it, re-reads it for up to 30 s until Firebase lists the certificate's
   `_acme-challenge` record (as missing, or as already in DNS, e.g. left by a deleted domain of the same
   name), and prints the records, for any DNS provider, in the order to add them, marking those already in
   DNS. If the list is still incomplete, it says to look again in a minute.
3. After that, `zcd domain <domain>` prints the records still missing and the states.

A site's own `<site>.web.app` (or `<site>.firebaseapp.com`) is refused: there is nothing to bind.

**On Cloudflare**, `zcd domain <domain> --apply-dns` takes two runs: the first plan only creates the custom
domain, the second shows the exact records and writes them. Other records of the zone, such as MX, stay as
they are. It needs `CLOUDFLARE_API_TOKEN`: a custom token with two permissions, Zone: Read and DNS: Edit,
on that one zone. This pair worked live, and Cloudflare answers "Invalid access token" to a valid token
that cannot read the zone.

> [!WARNING]
> Do not open the domain before `zcd domain` shows `HOST_ACTIVE`: a request sent earlier leaves
> "Site Not Found" in the CDN for over an hour. `--apply-dns` waits for `HOST_ACTIVE` and then publishes a
> new Hosting version, which clears it; with records added by hand, zcd does not.

What else to know about custom domains:

- **The certificate can take longer than usual.** Firebase looks up its `_acme-challenge` record as soon
  as the domain is created, before the record exists, and DNS resolvers may remember that the name did
  not exist. For a zone on Cloudflare that is 1800 s (30 minutes); other DNS providers may keep it longer.
  While the certificate is not issued and Firebase has not listed its `_acme-challenge.<domain>` record
  (as missing, or as already in DNS with the value it asks for), `--apply-dns` and `--cutover` write only
  the TXT records and hold the address records back for a later run, with the reason. A record of that
  name that Firebase has not asked for, such as an old value, does not count.
- **How long `HOST_ACTIVE` takes.** `--apply-dns` waits for it about 3 minutes at most; if it is not
  active by then, run `--apply-dns` again once `zcd domain` shows it. In one live check, with the records
  added right after the create, `HOST_ACTIVE` came about 7 minutes later; right after that the
  certificate showed `CERT_VALIDATING`, and later `CERT_PROPAGATING`.
- **A complete domain reports 0 changes.** On a domain that is already complete, `--apply-dns` (and
  `--cutover`) reports 0 changes once it has published that new Hosting version after `HOST_ACTIVE`: zcd
  writes the domain into that release's message and looks for it. Until it finds one, and whenever it
  changes DNS, it plans the new version again. Only a run that changes DNS backs up the records. The
  message also names the DNS backups (`--rollback` takes one too), so a version published before a later
  DNS change made by zcd no longer counts; changes made by hand are not seen.
- **Where the DNS backups are.** Every run that changes DNS first saves the records it may touch, twice
  under the same name: in the project's state bucket (`dns-backups/<domain>/`) and on this machine
  (`$XDG_STATE_HOME/zcd/dns-backups/<domain>/`, by default under `~/.local/state`). For `--apply-dns` and
  `--cutover` both must work before any record is written. The local copy stays because `--rollback` must
  work while the kill switch has unlinked billing and the bucket cannot be read: a rollback then uses the
  backups on this machine and keeps its own backup there only. A rollback waits for the project and the
  bucket for at most 10 seconds, and counts the bucket as unread after that. On another machine,
  `--apply-dns`, `--cutover` and `--rollback` copy the bucket's backups to that machine, into
  `<domain>/from-bucket/` (the rollback plan already does, so its apply works without the bucket), and
  their plans copy backups that only this machine took to the bucket. One name with different contents
  in both places is an error, except for `--rollback`, which takes the local copy and says so.
- **Backups from the bucket are checked.** The kill switch's account can write the state bucket too. A
  backup from the bucket counts only when it is a backup of the domain, its file name matches the time
  inside, and that time is not in the future (5 minutes of clock difference are allowed); any other is
  left out, and the plan says which and why. A rollback plan says where the backup it restores comes
  from, and warns when it came from the bucket rather than from a run on this machine.
- **A domain removed in the console.** A custom domain removed in the Firebase console is kept as deleted
  until Firebase purges it (30 days later in one live check) and serves nothing; `zcd domain <domain>`
  creates it anew.

> [!IMPORTANT]
> Keep the records DNS only ("grey cloud") for good: Firebase renews the certificate through them, and a
> proxied record breaks issuing and renewal.
