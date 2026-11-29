# Scheduled rebuilds

For sites that publish date-gated pages (a post that goes live on Wednesday), `[deploy].schedule` rebuilds
production on a cron schedule, always without the build cache:

```toml
[deploy]
schedule = ["17 2 * * 3"]   # five cron fields, always UTC
```

## Who starts the rebuild

| | `scheduler = "cloud"` (the default) | `scheduler = "github"` |
|---|---|---|
| How it starts | `zcd ci` plans one Cloud Scheduler job per entry. The job calls a small private Cloud Run service, `zcd-dispatch`, which starts the app's workflow through GitHub's `workflow_dispatch` API | GitHub's own `schedule` trigger, with a fallback slot two hours after each entry |
| GitHub token | Needed, see [below](#the-github-token) | None |
| Timing | In a live test the run started 13 s after the slot and the new page was online 81 s after it | UTC only; runs may come late or not at all |
| Watch out for | Cost beyond three jobs, see [below](#cost) | In public repositories GitHub disables them after 60 days without repository activity |

GitHub's own `schedule` trigger is not used by default: GitHub delays or drops scheduled runs at busy
times, and some accounts never get them (we saw none at all, in private and public repositories).

## Cost

Three Cloud Scheduler jobs per billing account are free; each further job costs $0.10 per 31 days ($0.003 a
day; a paused job counts too, Google's Cloud Scheduler pricing page). Jobs of your other projects on the
same account count too. `zcd audit` warns above three.

## The GitHub token

1. Create a fine-grained token for this one repository with the permission Actions: Read and write and an
   expiry of at most one year (zcd refuses classic tokens).
2. Run `zcd ci --set-github-token` **yourself, in your own terminal** (hidden input, never in a chat). zcd
   checks the token with GitHub and stores it only in Secret Manager, where only `zcd-dispatch` reads it;
   it never prints it.

`zcd ci` and `zcd audit` warn 14 days before it expires; after that the rebuilds stop until you store a new
one the same way.

> [!NOTE]
> GitHub starts a dispatched workflow only when the workflow file is also on the repository's default
> branch.
