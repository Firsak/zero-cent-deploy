"""Example of the api-firestore recipe: a small JSON API over one Firestore collection.

Endpoints (each also under the route prefix, which Firebase Hosting forwards unchanged):

    GET    /             200 without touching Firestore
    GET    /health       a query for at most one document: 200, or 503 while Firestore cannot
                         be reached
    GET    /items        the newest 100 items
    POST   /items        {"name": "..."} -> 201 with the new item (Firestore picks its id)
    GET    /items/<id>   one item, 404 if there is none
    DELETE /items/<id>   204, 404 if there is none

The service runs as the app's own account, which `zcd firestore init` gives the role
roles/datastore.user; the client library takes its credentials from Cloud Run, so there is no
key and no secret. `zcd deploy` sets GOOGLE_CLOUD_PROJECT and FIRESTORE_DATABASE. The client is
created on the first request that needs Firestore, so the app also starts without credentials:
zcd's local check before a deploy runs the image without any and expects 200 on the route path.
Every answer carries `Cache-Control: no-store`, so Firebase Hosting caches none of them.
Standard library plus google-cloud-firestore; Cloud Run sets $PORT.
"""

import datetime
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from google.api_core import exceptions as api_exceptions
from google.api_core.retry import Retry
from google.auth import exceptions as auth_exceptions
from google.cloud import firestore

# [route].path of zcd.toml: Firebase Hosting forwards /example-api-firestore/items as it is.
PREFIX = "/example-api-firestore"
COLLECTION = "items"
MAX_BODY_BYTES = 16 * 1024
MAX_NAME_CHARS = 200
# Firestore's own document ids are 20 letters and digits; anything else is 404 without a read.
MAX_ID_CHARS = 64
# Seconds per Firestore call, retries included: the client's default retries keep a request
# waiting for minutes while Firestore cannot be reached.
TIMEOUT = 10
RETRY = Retry(timeout=TIMEOUT)
# What a failed Firestore call raises: an API error, missing credentials or an unset project.
FIRESTORE_ERRORS = (
    api_exceptions.GoogleAPIError,
    auth_exceptions.GoogleAuthError,
    RuntimeError,
)


class Store:
    """One Firestore client shared by the request threads, created on first use."""

    def __init__(self):
        self._lock = threading.Lock()
        self._client = None

    def items(self):
        with self._lock:
            if self._client is None:
                project = os.environ.get("GOOGLE_CLOUD_PROJECT")
                if not project:
                    raise RuntimeError("GOOGLE_CLOUD_PROJECT is not set")
                self._client = firestore.Client(
                    project=project,
                    database=os.environ.get("FIRESTORE_DATABASE", "(default)"),
                )
            return self._client.collection(COLLECTION)


STORE = Store()


def item(snapshot):
    data = snapshot.to_dict() or {}
    created = data.get("created_at")
    return {
        "id": snapshot.id,
        "name": data.get("name"),
        "created_at": created.isoformat() if created else None,
    }


class Api(BaseHTTPRequestHandler):
    server_version = "example-api-firestore"

    def _path(self):
        path = self.path.split("?", 1)[0]
        if path == PREFIX or path.startswith(PREFIX + "/"):
            path = path[len(PREFIX):]
        return path.rstrip("/") or "/"

    def _send(self, status, payload=None):
        body = b"" if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        if payload is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _item_id(self, path):
        """The id in /items/<id>; None (404) unless it looks like a document id."""
        if not path.startswith("/items/"):
            return None
        rest = path[len("/items/"):]
        if not (rest.isascii() and rest.isalnum()) or len(rest) > MAX_ID_CHARS:
            return None
        return rest

    def _firestore_failed(self, err):
        # The type only: an error message may name the project or the account.
        print(f"firestore error: {type(err).__name__}", file=sys.stderr, flush=True)
        self._send(503, {"error": "the database is not reachable right now"})

    def do_GET(self):
        path = self._path()
        if path == "/":
            self._send(200, {"app": "example-api-firestore", "endpoints": ["/health", "/items"]})
            return
        item_id = self._item_id(path)
        try:
            if path == "/health":
                STORE.items().limit(1).get(retry=RETRY, timeout=TIMEOUT)
                self._send(200, {"ok": True})
            elif path == "/items":
                query = STORE.items().order_by(
                    "created_at", direction=firestore.Query.DESCENDING
                ).limit(100)
                docs = query.get(retry=RETRY, timeout=TIMEOUT)
                self._send(200, [item(doc) for doc in docs])
            elif item_id is not None:
                snapshot = STORE.items().document(item_id).get(retry=RETRY, timeout=TIMEOUT)
                if snapshot.exists:
                    self._send(200, item(snapshot))
                else:
                    self._send(404, {"error": "no such item"})
            else:
                self._send(404, {"error": "not found"})
        except FIRESTORE_ERRORS as err:
            self._firestore_failed(err)

    def do_POST(self):
        if self._path() != "/items":
            self._send(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not 0 < length <= MAX_BODY_BYTES:
            self._send(400, {"error": f"send a JSON body of at most {MAX_BODY_BYTES} bytes"})
            return
        try:
            name = json.loads(self.rfile.read(length)).get("name")
        except (ValueError, AttributeError):
            name = None
        if not isinstance(name, str) or not 0 < len(name.strip()) <= MAX_NAME_CHARS:
            self._send(400, {"error": f'send {{"name": "..."}} with 1-{MAX_NAME_CHARS} characters'})
            return
        data = {
            "name": name.strip(),
            "created_at": datetime.datetime.now(datetime.timezone.utc),
        }
        try:
            document = STORE.items().document()
            document.set(data, retry=RETRY, timeout=TIMEOUT)
        except FIRESTORE_ERRORS as err:
            self._firestore_failed(err)
            return
        self._send(
            201,
            {"id": document.id, "name": data["name"], "created_at": data["created_at"].isoformat()},
        )

    def do_DELETE(self):
        item_id = self._item_id(self._path())
        if item_id is None:
            self._send(404, {"error": "not found"})
            return
        try:
            document = STORE.items().document(item_id)
            # Firestore deletes a missing document without an error: read it first for the 404.
            if not document.get(retry=RETRY, timeout=TIMEOUT).exists:
                self._send(404, {"error": "no such item"})
                return
            document.delete(retry=RETRY, timeout=TIMEOUT)
            self._send(204)
        except FIRESTORE_ERRORS as err:
            self._firestore_failed(err)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    print(f"listening on {port}", flush=True)
    ThreadingHTTPServer(("", port), Api).serve_forever()
