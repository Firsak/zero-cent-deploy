# Example: api-neon

A small JSON API over one Postgres table in [Neon](https://neon.tech), served under the path
prefix `/example-api-neon` of a Firebase Hosting site (recipe:
[`recipes/api-neon.md`](../../recipes/api-neon.md)). `app.py` uses the Python standard library
and psycopg 3; it creates the table `items` when it is missing.

| Request | Answer |
|---|---|
| `GET /example-api-neon/` | 200, without touching the database |
| `GET /example-api-neon/health` | `SELECT 1`: 200, or 503 while the database cannot be reached |
| `GET /example-api-neon/items` | the newest 100 items |
| `POST /example-api-neon/items` with `{"name": "milk"}` | 201 and the new item |
| `GET /example-api-neon/items/<id>` | the item, or 404 |
| `DELETE /example-api-neon/items/<id>` | 204, or 404 |

Every answer carries `Cache-Control: no-store`, so Firebase Hosting caches none of them. The app
connects on the first request that needs the database, so it starts and answers `/` without
one: the local check of `zcd deploy` runs the image without `DATABASE_URL`.

There is no Dockerfile on purpose: the first `zcd deploy` plans a `Dockerfile` and
`.dockerignore` from the python template.

```sh
# Set [route].domain in zcd.toml to your Hosting site first.
zcd neon login                        # yourself, in your own terminal: stores the Neon API key
zcd neon link <neon-project-id>       # plans the database secret: zcd apply <plan-id>
zcd deploy        # plans the generated files: zcd apply <plan-id>
zcd deploy        # first deploy: plans the public service: zcd apply <plan-id>
zcd route         # Hosting rewrite for /example-api-neon: zcd apply <plan-id>
curl https://<site>.web.app/example-api-neon/health
zcd audit
zcd down example-api-neon             # the Neon project and its data stay
```

`e2e/run.sh api-neon --project <test-project> --neon-project <neon-project-id>` runs exactly
this against a test project, from a temporary copy of this directory.
