# Example: static

A two-page site in `public/`, served under the path prefix `/example-static` of a Firebase
Hosting site (recipe: [`recipes/static.md`](../../recipes/static.md)). Links are relative, so the
same files work under any prefix.

There is no Dockerfile on purpose: the first `zcd deploy` plans a `Dockerfile`,
`zcd-nginx.conf` and `.dockerignore` from the static templates.

Copy it out of the checkout and work in the copy, so the deployed files are yours:

```sh
git clone https://github.com/Firsak/zero-cent-deploy.git
cp -r zero-cent-deploy/examples/static my-example && cd my-example
git init && git add -A && git commit -m "example"   # optional, see below
```

`zcd deploy` and `zcd route` do not need a git repository; with one, the deployed revision is labelled
with the commit. `zcd ci` needs a git repository and its GitHub repository: the `origin` remote, or
`--github-repo OWNER/REPO` without one.

Set two things in `zcd.toml` first:

- `project`: the id `zcd init` printed (`zcd-home-<6 hex digits>`; `zcd ls` lists it later). Uncomment
  the line. `zcd init` does not write it into `zcd.toml`. Without it, `zcd deploy` and `zcd route` stop
  with a "no ... project" error unless you pass `--project <id>` each time.
- `[route].domain`: `<project>.web.app`, the project's Hosting site (or your own domain).

```sh
zcd deploy        # plans the generated files: zcd apply <plan-id>
zcd deploy        # first deploy: plans the public service: zcd apply <plan-id>
zcd route         # Hosting rewrite for /example-static: zcd apply <plan-id>
zcd audit
zcd down example-static
```

`e2e/run.sh static --project <test-project>` runs exactly this against a test project, from a
temporary copy of this directory.
