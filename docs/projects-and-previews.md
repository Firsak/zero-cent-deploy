# Projects, isolation and previews

When apps share one project and when one needs its own, and how password-protected previews work.

## Projects and isolation

By default every app shares one Google Cloud project and one Artifact Registry repository (`zcd-apps`).
This keeps the number of projects linked to the billing account low and lets all apps share the free tier
and one kill switch.

> [!IMPORTANT]
> The trade-off: GitHub Actions of each app may push and delete images in the shared repository, so the CI
> of one app can delete the images of another app in the same project. Artifact Registry has no IAM
> conditions per package, so zcd cannot narrow this.

Every other CI right is per app (its own Cloud Run services, its own Workload Identity provider). An app
that must be separate gets a project of its own: `zcd init --isolated <app>`. Hosting can route only to
services of its own project, so an isolated app gets its own `<project>.web.app` site or domain.

| | Shared project (default) | `zcd init --isolated <app>` |
|---|---|---|
| Billing account links | One for all apps | One more per isolated app |
| Budget and kill switch | One for all apps | The app's own |
| Images | Shared repository `zcd-apps`: one app's CI can delete another app's images | A repository in the app's own project |
| Hosting | A path prefix of the project's Hosting site or of a custom domain | Its own `<project>.web.app` site or domain |

## Previews

`[preview]` in `zcd.toml` adds a password-protected copy of the app, deployed from another branch:

| Command | What it does |
|---|---|
| `zcd deploy --preview` | Deploys `<name>-preview` behind basic auth |
| `zcd route --preview` | Serves it at `https://<project>-preview.web.app/<path>/` |

Details: [recipes/static.md](../recipes/static.md#preview-optional).

### The password

A password zcd draws is saved once in `~/.config/zcd/preview-<project>-<name>.password`
(`$XDG_CONFIG_HOME/zcd/` when set), readable only by you, and zcd prints only that path.
`--print-password` prints the password instead, for scripts, and the plugin asks before such a command runs.

> [!WARNING]
> Inside Claude Code, everything zcd prints lands in the chat transcript. Read the password file with `cat`
> in your own terminal, not through Claude Code, keep the password elsewhere and delete the file
> (`zcd down` deletes it too).

### Caching and search engines

Every preview answer carries `Cache-Control: private, no-store` and `X-Robots-Tag: noindex, nofollow`, so
the CDN never caches it.

### Kept apart from production

Previews run as their own service account `zcd-run-preview`, with images in their own repository
`zcd-apps-preview`, and CI runs of the preview branch get no rights on production's account or images. A
preview deployed by an older zcd moves there the next time you run `zcd deploy --preview` on your machine
(CI refuses to deploy it until then).
