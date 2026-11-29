# Example: api-firestore

A small JSON API over one Firestore collection, served under the path prefix
`/example-api-firestore` of a Firebase Hosting site (recipe:
[`recipes/api-firestore.md`](../../recipes/api-firestore.md)). `app.py` uses the Python standard
library and Google's `google-cloud-firestore` client; the documents live in the collection
`items` of the project's `(default)` database.

| Request | Answer |
|---|---|
| `GET /example-api-firestore/` | 200, without touching Firestore |
| `GET /example-api-firestore/health` | a query for at most one document: 200, or 503 while Firestore cannot be reached |
| `GET /example-api-firestore/items` | the newest 100 items |
| `POST /example-api-firestore/items` with `{"name": "milk"}` | 201 and the new item, with the id Firestore picked |
| `GET /example-api-firestore/items/<id>` | the item, or 404 |
| `DELETE /example-api-firestore/items/<id>` | 204, or 404 |

Every answer carries `Cache-Control: no-store`, so Firebase Hosting caches none of them. There is
no key and no connection string: the service runs as the app's own account, which holds
`roles/datastore.user`, and the client takes its credentials from Cloud Run. The client is
created on the first request that needs Firestore, so the app starts and answers `/` without
credentials: the local check of `zcd deploy` runs the image without any.

There is no Dockerfile on purpose: the first `zcd deploy` plans a `Dockerfile` and
`.dockerignore` from the python template.

```sh
# Set [route].domain in zcd.toml to your Hosting site first.
zcd firestore init                                # refused: names the location and the flag
zcd firestore init --accept-location europe-west1 # the location never changes: zcd apply <plan-id>
zcd deploy        # plans the generated files: zcd apply <plan-id>
zcd deploy        # first deploy: plans the public service: zcd apply <plan-id>
zcd route         # Hosting rewrite for /example-api-firestore: zcd apply <plan-id>
curl https://<site>.web.app/example-api-firestore/health
zcd audit
zcd down example-api-firestore                    # the database and its data stay
```

`e2e/run.sh api-firestore --project <test-project>` runs exactly this against a test project,
from a temporary copy of this directory.
