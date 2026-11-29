"""Example of the api-postgres-micro recipe: a small JSON API over one Postgres table on the
app's own e2-micro database VM.

Endpoints (each also under the route prefix, which Firebase Hosting forwards unchanged):

    GET    /             200 without touching the database
    GET    /health       runs SELECT 1: 200, or 503 while the database cannot be reached
    GET    /items        every item, newest first
    POST   /items        {"name": "..."} -> 201 with the new item
    GET    /items/<id>   one item, 404 if there is none
    DELETE /items/<id>   204, 404 if there is none

The connection string comes from the environment variable DATABASE_URL, which `zcd deploy`
fills from the secret `zcd postgres init` stored; the service reaches the VM's internal address
through Direct VPC egress. The app connects on the first request that needs the database, so it
also starts without it: zcd's local check before a deploy runs the image
without DATABASE_URL and expects 200 on the route path. The table is created if it is missing.
Every answer carries `Cache-Control: no-store`, so Firebase Hosting caches none of them.
Standard library plus psycopg 3; Cloud Run sets $PORT.
"""

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg

# [route].path of zcd.toml: Firebase Hosting forwards /example-api-postgres-micro/items as it is.
PREFIX = "/example-api-postgres-micro"
MAX_BODY_BYTES = 16 * 1024
MAX_NAME_CHARS = 200
# Largest value of a Postgres bigint: a larger id cannot exist (404, never a database error).
MAX_ITEM_ID = 2**63 - 1
SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    id bigserial PRIMARY KEY,
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
)
"""


class Database:
    """One connection shared by the request threads, opened on first use and reopened after a
    failure (the VM restarts after maintenance, and the budget kill switch stops it until
    `zcd revive`)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._conn = None

    def _connection(self):
        if self._conn is None or self._conn.closed:
            url = os.environ.get("DATABASE_URL")
            if not url:
                raise RuntimeError("DATABASE_URL is not set")
            self._conn = psycopg.connect(url, autocommit=True, connect_timeout=15)
            self._conn.execute(SCHEMA)
        return self._conn

    def _close(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except psycopg.Error:
                pass
        self._conn = None

    def query(self, sql, params=()):
        """Rows of `sql` (an empty list for a statement without rows); one retry on a lost
        connection."""
        with self._lock:
            for attempt in (1, 2):
                try:
                    cursor = self._connection().execute(sql, params)
                    return cursor.fetchall() if cursor.description else []
                except psycopg.OperationalError:
                    self._close()
                    if attempt == 2:
                        raise
        return []


DB = Database()


def item(row):
    return {"id": row[0], "name": row[1], "created_at": row[2].isoformat()}


class Api(BaseHTTPRequestHandler):
    server_version = "example-api-postgres-micro"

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
        """The id in /items/<id>; None (404) unless it fits the bigserial column."""
        rest = path[len("/items/"):]
        if not (rest.isascii() and rest.isdigit()) or len(rest) > 19:
            return None
        value = int(rest)
        return value if 0 < value <= MAX_ITEM_ID else None

    def _database_failed(self, err):
        # The type only: a driver message may name the host, never print the connection string.
        print(f"database error: {type(err).__name__}", file=sys.stderr, flush=True)
        self._send(503, {"error": "the database is not reachable right now"})

    def do_GET(self):
        path = self._path()
        if path == "/":
            self._send(
                200, {"app": "example-api-postgres-micro", "endpoints": ["/health", "/items"]}
            )
            return
        try:
            if path == "/health":
                DB.query("SELECT 1")
                self._send(200, {"ok": True})
            elif path == "/items":
                rows = DB.query("SELECT id, name, created_at FROM items ORDER BY id DESC LIMIT 100")
                self._send(200, [item(row) for row in rows])
            elif path.startswith("/items/") and self._item_id(path) is not None:
                rows = DB.query(
                    "SELECT id, name, created_at FROM items WHERE id = %s", (self._item_id(path),)
                )
                if rows:
                    self._send(200, item(rows[0]))
                else:
                    self._send(404, {"error": "no such item"})
            else:
                self._send(404, {"error": "not found"})
        except (psycopg.Error, RuntimeError) as err:
            self._database_failed(err)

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
        try:
            rows = DB.query(
                "INSERT INTO items (name) VALUES (%s) RETURNING id, name, created_at",
                (name.strip(),),
            )
            self._send(201, item(rows[0]))
        except (psycopg.Error, RuntimeError) as err:
            self._database_failed(err)

    def do_DELETE(self):
        path = self._path()
        item_id = self._item_id(path) if path.startswith("/items/") else None
        if item_id is None:
            self._send(404, {"error": "not found"})
            return
        try:
            rows = DB.query("DELETE FROM items WHERE id = %s RETURNING id", (item_id,))
            if rows:
                self._send(204)
            else:
                self._send(404, {"error": "no such item"})
        except (psycopg.Error, RuntimeError) as err:
            self._database_failed(err)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    print(f"listening on {port}", flush=True)
    ThreadingHTTPServer(("", port), Api).serve_forever()
