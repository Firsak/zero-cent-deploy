# Example: api-postgres-micro

A small JSON API over one Postgres table on the app's own e2-micro database VM, served under the
path prefix `/example-api-postgres-micro` of a Firebase Hosting site (recipe:
[`recipes/api-postgres-micro.md`](../../recipes/api-postgres-micro.md)). `app.py` uses the Python
standard library and psycopg 3; it creates the table `items` when it is missing.

| Request | Answer |
|---|---|
| `GET /example-api-postgres-micro/` | 200, without touching the database |
| `GET /example-api-postgres-micro/health` | `SELECT 1`: 200, or 503 while the database cannot be reached |
| `GET /example-api-postgres-micro/items` | the newest 100 items |
| `POST /example-api-postgres-micro/items` with `{"name": "milk"}` | 201 and the new item |
| `GET /example-api-postgres-micro/items/<id>` | the item, or 404 |
| `DELETE /example-api-postgres-micro/items/<id>` | 204, or 404 |

Every answer carries `Cache-Control: no-store`, so Firebase Hosting caches none of them. The app
connects on the first request that needs the database, so it starts and answers `/` without
one: the local check of `zcd deploy` runs the image without `DATABASE_URL`, and the VM is
reachable only from the zcd subnet anyway.

There is no Dockerfile on purpose: the first `zcd deploy` plans a `Dockerfile` and
`.dockerignore` from the python template.

```sh
# Set [route].domain in zcd.toml to your Hosting site first.
zcd postgres init                         # refuses and explains the free e2-micro first
zcd postgres init --accept-free-tier-vm   # plans the network, the VM and the secrets: zcd apply <plan-id>
zcd deploy        # plans the generated files: zcd apply <plan-id>
zcd deploy        # first deploy: plans the public service in us-central1: zcd apply <plan-id>
zcd route         # Hosting rewrite for /example-api-postgres-micro: zcd apply <plan-id>
curl https://<site>.web.app/example-api-postgres-micro/health
zcd audit
zcd down example-api-postgres-micro       # the data disk stays; --delete-data=example-api-postgres-micro deletes it
zcd down example-api-postgres-micro       # 1-2 h later, if the first down left the subnet waiting
```

The first start of the VM formats the data disk and starts Postgres, which takes a few minutes:
`/health` answers 503 until then.

`e2e/run.sh api-postgres-micro --project <test-project> --timeout 600` runs exactly this against a
test project, from a temporary copy of this directory, and deletes the data disk at the end.
