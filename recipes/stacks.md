# Stacks: node, python, go

What `zcd deploy` does in a repository without a Dockerfile that holds a server app rather than
a static site (that one is [`static.md`](static.md)). zcd writes a Dockerfile and a
`.dockerignore` once, as a plan you approve with `zcd apply <plan-id>`, and never overwrites a
file. After that the Dockerfile is yours: zcd builds it as it is.

zcd never guesses how an app installs or starts. When something is not explicit it refuses and
says what to add; adding your own Dockerfile always works.

## Detection

zcd looks at the root of the build context (`[build].context`, default `.`):

| Marker | Stack |
|---|---|
| `go.mod` | go |
| `package.json` | node |
| `pyproject.toml`, `requirements.txt`, `Pipfile` or `setup.py` | python |
| none of these, and an `index.html` | static |

Markers of two stacks (for example `go.mod` next to `package.json`) are refused: add a
Dockerfile.

## What every generated image does

- Listens on `$PORT`. Cloud Run sets it to the service port; the image defaults it to 8080,
  which is also the default `[run].port` of the `api-*` recipes. Keep `[run].port = 8080`:
  `zcd deploy` checks the image locally on that port before it deploys.
- Runs as an unprivileged user, never root.
- Copies the build context except what `.dockerignore` excludes: `.git`, `.env*`, keys,
  credential files, `node_modules`, `.venv` and similar. Pass secrets at run time, never in the
  image.
- Takes `ARG ZCD_BUILD_DATE` (zcd passes the build time) as the image's creation date label.

## zcd.toml

```toml
schema = 1
name = "my-api"
recipe = "api-firestore"      # an api-* recipe; [db] is optional
project = "zcd-home-4f2a1c"   # the project `zcd init` planned

[run]
port = 8080                   # the generated image listens here unless $PORT says otherwise
command = "gunicorn --bind :$PORT app:app"   # python: required unless a Procfile has `web:`

[build]
main_package = "./cmd/server" # go: only when the main package is not the module root
```

- `[run].command` is one line run by the image's shell (`bash -c` for python, `sh -c` on
  Alpine), so `$PORT` works in it. The shell replaces itself with the last command, so the app
  receives the stop signal Cloud Run sends.
- Both keys only shape the Dockerfile zcd generates. With an existing Dockerfile they do
  nothing: edit its `CMD` or build line instead.

## Node

Image: `node:24-alpine`, two stages; the runtime stage keeps `/app` with production
dependencies only.

- The lockfile picks the package manager:
  - `package-lock.json` or `npm-shrinkwrap.json`: `npm ci`;
  - `pnpm-lock.yaml`: `pnpm install --frozen-lockfile` (pnpm through corepack; a
    `pnpm-workspace.yaml` without `packages:` is copied for its settings);
  - `yarn.lock`: Yarn 1, `yarn install --frozen-lockfile` (through corepack);
  - no lockfile: `npm install`, with a note that versions are not pinned.
- The `build` script runs when package.json has one; then devDependencies are removed
  (`npm prune --omit=dev`, `pnpm prune --prod`, or a production-only Yarn install), so the
  start command must not need them.
- Start: `[run].command`, else `npm start` when package.json has a `start` script. `npm start`
  works for all three package managers because the runtime image has npm.
- `NODE_ENV=production` at run time.

A site generator (Astro, Vite, Hugo through npm and so on) counts as a node app here. Its
`start` script usually runs a development server that does not listen on `$PORT`, so the local
check before the deploy fails. Give such a site its own Dockerfile that builds it and serves the
output with nginx.

## Python

Image: `python:3.12-slim`, one stage.

- Dependencies: `pip install -r requirements.txt` when it exists, else `pip install .` for a
  `pyproject.toml` with `[project]` or `[build-system]`, or a `setup.py`. Installing from
  `pyproject.toml`, pip ignores `uv.lock`, `poetry.lock` and `pdm.lock`; zcd notes that
  versions may then differ from the lockfile. The image has no C compiler: dependencies must
  come as wheels.
- Start: `[run].command`, else the `web:` line of a `Procfile` (as on Heroku). With both,
  `[run].command` wins and zcd says so.
- `PYTHONUNBUFFERED=1`, so logs reach Cloud Logging at once.

## Go

Images: `golang:1.27-alpine` builds, `alpine:3.24` runs.

- `go mod download`, then `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w"`: a static
  binary, installed as `app`.
- Package: `[build].main_package`, else the module root when its `main.go` says
  `package main`.
- Start: `app`, or `[run].command` (the binary is on `PATH` as `app`).
- The runtime image has CA certificates but no time zone data: add
  `RUN apk add --no-cache tzdata` if the app loads time zones.

## Refusals

| Stack | zcd refuses when | Fix |
|---|---|---|
| any | markers of two stacks | add a Dockerfile |
| node | no `start` script and no `[run].command` | add `"start"` or `[run].command` |
| node | package.json has `workspaces`, or `pnpm-workspace.yaml` lists `packages:` (a monorepo) | add a Dockerfile |
| node | lockfiles of two package managers | keep one |
| node | `packageManager` disagrees with the lockfile, or names pnpm or Yarn without its lockfile | make them agree, commit the lockfile |
| node | Yarn 2 or later (`.yarnrc.yml`, `packageManager: yarn@2+`), bun, or another manager | add a Dockerfile |
| python | no `[run].command` and no Procfile `web:` line | add one of them |
| python | a Procfile with two `web:` lines, or an empty one | fix the Procfile |
| python | only a `Pipfile` | `pipenv requirements > requirements.txt` |
| python | `pyproject.toml` without `[project]` or `[build-system]`, and no `requirements.txt` | add `requirements.txt` |
| go | no `main.go` with `package main` at the module root, and no `[build].main_package` | set `[build].main_package` |

## Image sizes

The test apps (a plain HTTP server each) build to about 172 MB (node), 128 MB (python),
14 MB (go) and 62 MB (static), uncompressed. Artifact Registry keeps two images per app.

## Checking the templates locally

`e2e/smoke-stacks.sh` writes the generated files into a copy of each test app under
`crates/zcd-core/tests/fixtures/stacks/`, builds the image with docker, runs it with
`PORT=8080`, waits for `GET /` to answer 200, prints the build time and the image size, and
removes the container and the image. It needs Docker Hub and never talks to Google Cloud, so CI
does not run it.
