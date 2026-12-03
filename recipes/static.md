# Recipe: static

A site of prebuilt files (HTML, CSS, JS, images) served by nginx in Cloud Run, with Firebase
Hosting in front as the router. Each app lives under its own path prefix of a Hosting site, so
several sites share one domain, or takes a whole domain with `path = "/"` on a Hosting site of its
own (`zcd route --site <name>`, then `zcd domain <domain> --site <name>`). Example:
[`examples/static`](../examples/static).

## Cost

- Cloud Run scales to zero; a small site stays inside the free tier.
- Hosting serves the pages: proxied bytes count against its free egress of 360 MiB a day per
  project, more is billed. `zcd audit` warns when a day gets close.
- Requests that go straight to `*.run.app` pay for egress. Always share the Hosting URL.
- Pages are cached by the Hosting CDN, so most requests never reach Cloud Run.

## zcd.toml

```toml
schema = 1
name = "my-site"              # Cloud Run service and zcd-project label
recipe = "static"
project = "zcd-home-4f2a1c"   # the project `zcd init` planned

[run]
port = 80                     # nginx in the generated image listens on 80

[route]
domain = "zcd-home-4f2a1c.web.app"   # the Hosting site: <project>.web.app or your own domain
path = "/my-site"             # prefix of every page
```

## What zcd generates

Only when the repository has no Dockerfile, and only the files that are missing (it never
overwrites a file). They are a plan you approve with `zcd apply <plan-id>`:

| File | What it does |
|---|---|
| `Dockerfile` | `nginx:1.29-alpine`, copies the site directory, `ARG ZCD_BUILD_DATE` as the image date |
| `zcd-nginx.conf` | prefix handling, redirects, cache headers, gzip, `/healthz` |
| `.dockerignore` | keeps `.git`, `.env*`, keys and credentials out of the image (and off the site) |

The site directory is the first of `.`, `public`, `dist`, `build`, `out`, `_site`, `site`, `www`,
`docs` that has an `index.html`. A repository with `package.json`, `go.mod`, `pyproject.toml`,
`requirements.txt`, `Pipfile` or `setup.py` is not treated as static.

`zcd deploy` builds the image from the working directory as it is, uncommitted files included (minus
what `.dockerignore` keeps out); a deploy from CI builds only what is committed. A site that needs a build step (Astro, Hugo, Vite and so on)
needs its own Dockerfile that builds it; zcd has no build template for that yet.

## Path prefix

Firebase Hosting forwards the whole path, prefix included, to Cloud Run. The generated nginx
config strips it with one line:

```nginx
rewrite ^/my-site(?:/(.*))?$ /$1 last;
```

- The prefix appears in up to three places: `[route].path`, that rewrite line and your site
  generator's base path setting (if any). `zcd audit` reports a mismatch as an error.
- `/my-site` redirects to `/my-site/`, and a directory without its trailing slash redirects to
  the same directory with it, inside the prefix. Redirects are relative.
- Use relative links (`about/`, `../style.css`) or the generator's base path, so pages work under
  the prefix.
- With your own Dockerfile and nginx config, add the rewrite line above to its `server` block
  yourself. It also works behind proxies that already strip the prefix.
- With `path = "/"` there is no prefix: the generated config has no rewrite line.

## Caching

- Pages and other files: `Cache-Control: public, max-age=300`. A new deploy is visible within
  5 minutes; zcd never purges the CDN.
- Content-hashed build output under `/_astro/`, `/_next/static/` and `/_app/immutable/`: one year,
  `immutable`.
- Errors (404 and others): `Cache-Control: no-store`. Without a cache header Firebase Hosting
  would keep a 404 for 10 minutes, and a page published later (a scheduled post) would stay
  missing that long. With your own nginx config, send `no-store` on errors yourself
  (`add_header ... always`).

## Preview (optional)

A password-protected copy of the site, deployed from another branch:

```toml
[preview]
branch = "preview"               # pushes to this branch deploy the preview
domain = "preview.example.com"   # optional; without it the preview site is <project>-preview
```

- `zcd deploy --preview` deploys the Cloud Run service `<name>-preview` behind basic auth (user
  `preview`; zcd keeps only the password's hash). A password zcd draws (first deploy,
  `--rotate-password`) is saved once in `~/.config/zcd/preview-<project>-<name>.password`,
  readable only by you, and zcd prints only that path; read it in your own terminal, not through
  Claude Code. `--print-password` prints the password instead.
- `zcd route --preview` routes `[route].path` to that service on a second Hosting site of the
  same project, the preview site: the site of `[preview].domain`, else `<project>-preview`,
  which the apply creates. The path is the same as in production, so the nginx prefix rewrite
  stays as it is. The preview never goes onto the production site.
- The preview answers at `https://<project>-preview.web.app/<path>/`. Every response, the 401
  included, carries `Cache-Control: private, no-store` and `X-Robots-Tag: noindex, nofollow`, so
  the Hosting CDN never caches it.
- `zcd domain --preview` binds `[preview].domain` to the preview site, with the same flags as
  `zcd domain`.
- `zcd route --remove --preview` removes only the preview's rewrite. `zcd down <name>` removes
  the rewrites of both services and keeps both sites.
- A Hosting site ID has at most 30 characters and is unique across all of Firebase. With a
  project ID longer than 22 characters, or when another project already holds
  `<project>-preview`, pass `--site <id>` with an ID of your own.

## Scheduled rebuilds (optional)

For pages that go live at a date (a site generator that publishes a post only once its date has
passed), rebuild production on a cron schedule:

```toml
[deploy]
schedule = ["17 2 * * 3"]        # five cron fields, always UTC
```

`zcd ci` plans one Cloud Scheduler job per entry; the build runs without the layer cache. It needs a
GitHub token that you store yourself with `zcd ci --set-github-token`. Cost, token and the
`scheduler = "github"` alternative: [Scheduled rebuilds](../docs/scheduled-rebuilds.md).

## Steps

1. `zcd deploy` in the repository root; approve the plan of generated files with
   `zcd apply <plan-id>`, then run `zcd deploy` again. The first deploy prints one more plan (it
   creates a public service); approve it with `zcd apply <plan-id>`. It prints the service URL.
2. `zcd route`: adds the Hosting rewrite for `[route].path`.
3. Open `https://<site>.web.app/<path>/`.
4. `zcd audit`: no findings expected.
5. With `[preview]`: `zcd deploy --preview`, then `zcd route --preview`, and open
   `https://<project>-preview.web.app/<path>/` with the password from the file zcd named
   (`cat ~/.config/zcd/preview-<project>-<name>.password`, in your own terminal).
6. Optional, deploys on push: `zcd ci`, approve its plan, then commit
   `.github/workflows/zcd-deploy.yml` on the branches it names.
7. To remove the app: `zcd down <name>` (you approve the plan).
