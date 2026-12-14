#!/usr/bin/env bash
# Local check of the maintenance filter image, the nginx zcd puts in front of an app while it
# moves the app's data. Never run by CI or scripts/check.sh: it pulls public images from Docker
# Hub. It never talks to Google Cloud or GitHub.
#
# The image is built from templates/nginx (the files zcd embeds and builds itself). A toy app
# (python, standard library only) shares the filter's network namespace, as the containers of one
# Cloud Run instance do. Covered:
#   - GET, HEAD and OPTIONS reach the app; POST, PUT, PATCH and DELETE get 503 with
#     Retry-After: 300 and Cache-Control: no-store, an HTML page for browsers and JSON otherwise;
#   - maintenance_allow entries: an exact path, a prefix, dots in a prefix taken literally, the
#     normalized path (//), and a 20 MB body through an allowed request; an allowed write whose
#     raw path has an encoded slash, backslash or dot, a ';' or a dot segment is refused;
#   - headers with underscores, a 30 KB request header, a 40 KB response header;
#   - server-sent events arrive unbuffered, a websocket upgrades and echoes;
#   - the app's own 500 passes as it is; nginx's own 502 (app down) and 504 (timeout, with the
#     timeouts of a copy of the config cut to 2 s) carry Cache-Control: no-store;
#   - an own page mounted at /zcd/page replaces the built-in one;
#   - a bad allow entry or port stops the container; the rendered config keeps $uri and $host;
#     one nginx worker.
#
# Usage:
#   e2e/maintenance-filter.sh [--app-image python:3.12-alpine]
# Needs bash, docker, curl and python3. Prints PASS or FAIL per check and exits non-zero when any
# failed.

set -euo pipefail

APP_IMAGE=python:3.12-alpine
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
TEMPLATES="$REPO_ROOT/templates/nginx"
TAG="zcd-maintenance-filter-e2e:$$"
PREFIX="zcd-maint-e2e-$$"
APP_PORT=3000
FILTER_PORT=8080
WORKDIR=""
FAILED=0
CONTAINERS=()

usage() {
    sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
    --app-image)
        APP_IMAGE="$2"
        shift 2
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    *)
        echo "unknown argument: $1" >&2
        usage >&2
        exit 2
        ;;
    esac
done

cleanup() {
    for container in "${CONTAINERS[@]}"; do
        docker rm -f "$container" >/dev/null 2>&1 || true
    done
    docker image rm "$TAG" >/dev/null 2>&1 || true
    if [ -n "$WORKDIR" ]; then
        rm -rf "$WORKDIR"
    fi
}
trap cleanup EXIT

WORKDIR="$(mktemp -d)"

pass() { printf 'PASS  %s\n' "$1"; }
fail() {
    printf 'FAIL  %s\n' "$1"
    FAILED=1
}
check() {
    local name="$1"
    shift
    if "$@"; then pass "$name"; else fail "$name"; fi
}

# --- the image, exactly as zcd builds it ---
mkdir -p "$WORKDIR/context"
cp "$TEMPLATES/zcd-maintenance.Dockerfile" "$WORKDIR/context/Dockerfile"
cp "$TEMPLATES/zcd-maintenance.conf" "$TEMPLATES/41-zcd-maintenance.sh" \
    "$TEMPLATES/zcd-maintenance.html" "$WORKDIR/context/"
docker build -q -t "$TAG" "$WORKDIR/context" >/dev/null

# --- the toy app ---
cat >"$WORKDIR/app.py" <<'PY'
import base64, hashlib, os, socket, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class App(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self, status, body, headers=()):
        data = body.encode()
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def body_length(self):
        length = int(self.headers.get("Content-Length") or 0)
        left = length
        while left:
            left -= len(self.rfile.read(min(left, 1 << 16)))
        return length

    def do_GET(self):
        path = self.path
        if path == "/headers":
            names = ",".join(sorted(k.lower() for k in self.headers.keys()))
            return self.answer(200, names)
        if path == "/big-response-header":
            return self.answer(200, "big", [("Set-Cookie", "c=" + "x" * 40000)])
        if path == "/own-500":
            return self.answer(500, "app 500", [("Cache-Control", "max-age=60")])
        if path == "/slow":
            time.sleep(5)
            return self.answer(200, "slow")
        if path == "/sse":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            for n in range(3):
                self.wfile.write(f"data: {n}\n\n".encode())
                self.wfile.flush()
                time.sleep(1.5)
            self.close_connection = True
            return
        if path == "/ws":
            key = self.headers.get("Sec-WebSocket-Key", "")
            accept = base64.b64encode(hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.wfile.flush()
            frame = self.request.recv(1024)
            self.request.sendall(frame)
            self.close_connection = True
            return
        return self.answer(200, f"app GET {path}")

    def do_HEAD(self):
        return self.answer(200, "")

    def do_OPTIONS(self):
        return self.answer(200, "app OPTIONS")

    def write(self):
        length = self.body_length()
        return self.answer(200, f"app {self.command} {self.path} {length}")

    do_POST = do_PUT = do_PATCH = do_DELETE = write

    def log_message(self, *args):
        pass

ThreadingHTTPServer(("127.0.0.1", int(os.environ["PORT"])), App).serve_forever()
PY

wait_http() {
    local url="$1"
    for _ in $(seq 1 50); do
        # -f: nginx answers 502 until the app listens.
        if curl -sf -o /dev/null --max-time 1 "$url"; then return 0; fi
        sleep 0.2
    done
    echo "timed out waiting for $url" >&2
    return 1
}

host_port() {
    docker port "$1" "$FILTER_PORT/tcp" | head -1 | sed 's/.*://'
}

# Starts a filter (with extra docker arguments) and the app in its network namespace; sets URL.
start_pair() {
    local name="$1"
    shift
    docker run -d --name "$name" -p "127.0.0.1::$FILTER_PORT" \
        -e "ZCD_FILTER_PORT=$FILTER_PORT" -e "ZCD_APP_PORT=$APP_PORT" "$@" "$TAG" >/dev/null
    CONTAINERS+=("$name")
    docker run -d --name "$name-app" --network "container:$name" -e "PORT=$APP_PORT" \
        -v "$WORKDIR/app.py:/app.py:ro" "$APP_IMAGE" python /app.py >/dev/null
    CONTAINERS+=("$name-app")
    URL="http://127.0.0.1:$(host_port "$name")"
    wait_http "$URL/"
}

# status_of METHOD PATH [curl args...]: prints the status code.
status_of() {
    local method="$1" path="$2"
    shift 2
    curl -s -o /dev/null -w '%{http_code}' -X "$method" "$@" "$URL$path"
}

headers_of() {
    local method="$1" path="$2"
    shift 2
    curl -s -D - -o /dev/null -X "$method" "$@" "$URL$path" | tr -d '\r'
}

body_of() {
    local method="$1" path="$2"
    shift 2
    curl -s -X "$method" "$@" "$URL$path"
}

has_header() { grep -qix "$2" <<<"$1"; }

# --- main pair ---
ALLOW="POST /api/search,POST /api/query/*,PUT /v1.0/*"
start_pair "$PREFIX-main" -e "ZCD_MAINTENANCE_ALLOW=$ALLOW"

for method in GET HEAD OPTIONS; do
    check "$method / reaches the app" [ "$(status_of "$method" / -m 5)" = 200 ]
done
check "GET body comes from the app" [ "$(body_of GET /page?a=1)" = "app GET /page?a=1" ]

maint_ok() {
    local method="$1" accept="$2" type="$3" headers
    headers=$(headers_of "$method" /api/save -H "Accept: $accept" -d 'x=1')
    grep -q '^HTTP/1.1 503' <<<"$headers" &&
        has_header "$headers" 'Retry-After: 300' &&
        has_header "$headers" 'Cache-Control: no-store' &&
        grep -qi "^Content-Type: $type" <<<"$headers"
}
for method in POST PUT PATCH DELETE; do
    check "$method gets 503, Retry-After, no-store (HTML)" maint_ok "$method" 'text/html,*/*' 'text/html'
    check "$method gets 503, Retry-After, no-store (JSON)" maint_ok "$method" 'application/json' 'application/json'
done
check "HTML page is the built-in one" \
    grep -q 'Maintenance in progress' <<<"$(body_of POST /x -H 'Accept: text/html')"
check "JSON body without Accept" [ "$(body_of POST /x)" = '{"error":"maintenance"}' ]

check "allow: exact path" [ "$(body_of POST /api/search -d q=1)" = "app POST /api/search 3" ]
check "allow: exact path only" [ "$(status_of POST /api/search/more -d q=1)" = 503 ]
check "allow: prefix" [ "$(status_of POST /api/query/a/b -d q=1)" = 200 ]
check "allow: prefix needs its slash" [ "$(status_of POST /api/query -d q=1)" = 503 ]
check "allow: dot in a prefix is literal" [ "$(status_of PUT /v1x0/a -d q=1)" = 503 ]
check "allow: prefix with a dot" [ "$(status_of PUT /v1.0/a -d q=1)" = 200 ]
check "allow: compared with the normalized path" [ "$(status_of POST //api//search -d q=1)" = 200 ]
check "allow: other method on an allowed path" [ "$(status_of DELETE /api/search)" = 503 ]
# nginx normalizes $uri (decoding %2F, resolving ..) but the app gets the raw path: an allowed
# write must not reach another path that way.
check "allow: encoded slash and dot segment refused" \
    [ "$(status_of POST '/admin/..%2Fapi/x' --path-as-is -d q=1)" = 503 ]
check "allow: encoded slash into an exact entry refused" \
    [ "$(status_of POST '/admin/..%2Fapi/search' --path-as-is -d q=1)" = 503 ]
check "allow: dot segment refused" \
    [ "$(status_of POST '/admin/../api/search' --path-as-is -d q=1)" = 503 ]
check "allow: encoded dot refused" \
    [ "$(status_of POST '/admin/%2E%2E/api/search' --path-as-is -d q=1)" = 503 ]
check "allow: backslash refused" \
    [ "$(status_of POST '/api/query/..%5Cadmin' --path-as-is -d q=1)" = 503 ]
check "allow: semicolon refused" [ "$(status_of POST '/api/query/..;/admin' --path-as-is -d q=1)" = 503 ]
check "allow: dots in the query string do not count" \
    [ "$(status_of POST '/api/search?next=/../x' -d q=1)" = 200 ]
check "GET with an encoded slash still reaches the app" \
    [ "$(status_of GET '/admin/..%2Fapi/x' --path-as-is)" = 200 ]
head -c 20000000 /dev/zero >"$WORKDIR/body"
check "allow: 20 MB body passes" \
    [ "$(body_of POST /api/query/upload --data-binary "@$WORKDIR/body")" = "app POST /api/query/upload 20000000" ]

check "header with underscores reaches the app" \
    grep -q 'x_zcd_test' <<<"$(body_of GET /headers -H 'X_Zcd_Test: yes')"
check "30 KB request header" \
    [ "$(status_of GET / -H "Cookie: big=$(head -c 30000 /dev/zero | tr '\0' x)")" = 200 ]
check "40 KB response header" [ "$(status_of GET /big-response-header)" = 200 ]

sse_first_event_fast() {
    local first
    first=$(curl -s -N --max-time 1 "$URL/sse" || true)
    grep -q '^data: 0' <<<"$first"
}
check "server-sent events are not buffered" sse_first_event_fast

websocket_echo() {
    python3 - "$(host_port "$PREFIX-main")" <<'PY'
import base64, os, socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
key = base64.b64encode(os.urandom(16)).decode()
s.sendall((f"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
head = b""
while b"\r\n\r\n" not in head:
    head += s.recv(1024)
head, rest = head.split(b"\r\n\r\n", 1)
assert head.startswith(b"HTTP/1.1 101"), head
frame = b"\x81\x05hello"
s.sendall(frame)
echo = rest
while len(echo) < len(frame):
    echo += s.recv(1024)
assert echo == frame, echo
PY
}
check "websocket upgrades and echoes" websocket_echo

own_500_as_is() {
    local headers
    headers=$(headers_of GET /own-500)
    grep -q '^HTTP/1.1 500' <<<"$headers" && has_header "$headers" 'Cache-Control: max-age=60' &&
        [ "$(body_of GET /own-500)" = "app 500" ]
}
check "the app's own 500 passes as it is" own_500_as_is

# The single quotes are meant: these are nginx variables, not shell ones.
# shellcheck disable=SC2016
rendered_keeps_nginx_variables() {
    local conf
    conf=$(docker exec "$PREFIX-main" cat /tmp/zcd/nginx.conf)
    grep -q 'listen 8080;' <<<"$conf" && grep -q 'proxy_pass http://127.0.0.1:3000;' <<<"$conf" &&
        grep -q 'map "$request_method $uri" $zcd_allowed' <<<"$conf" &&
        grep -q 'map "$request_uri " $zcd_raw_plain' <<<"$conf" &&
        grep -q 'proxy_set_header Host $host;' <<<"$conf" && ! grep -q '[$]{ZCD_' <<<"$conf"
}
check "rendered config keeps \$uri and \$host" rendered_keeps_nginx_variables
check "allow.map as written" [ "$(docker exec "$PREFIX-main" cat /tmp/zcd/allow.map)" = "$(printf '%s\n' \
    '"POST /api/search" 1;' '"~^POST /api/query/" 1;' '"~^PUT /v1\.0/" 1;')" ]
check "one nginx worker" \
    [ "$(docker exec "$PREFIX-main" ps -o args | grep -c '^nginx: worker process')" = 1 ]

no_store_502() {
    local headers
    docker stop -t 1 "$PREFIX-main-app" >/dev/null
    headers=$(headers_of GET /)
    grep -q '^HTTP/1.1 502' <<<"$headers" && has_header "$headers" 'Cache-Control: no-store'
}
check "nginx's 502 (app down) is no-store" no_store_502

# --- 504: a copy of the config with 2 s timeouts ---
sed 's/proxy_read_timeout 3600s;/proxy_read_timeout 2s;/' "$TEMPLATES/zcd-maintenance.conf" \
    >"$WORKDIR/short-timeout.conf"
start_pair "$PREFIX-timeout" -v "$WORKDIR/short-timeout.conf:/etc/zcd/zcd-maintenance.conf:ro"
no_store_504() {
    local headers
    headers=$(headers_of GET /slow)
    grep -q '^HTTP/1.1 504' <<<"$headers" && has_header "$headers" 'Cache-Control: no-store'
}
check "nginx's 504 (timeout) is no-store" no_store_504

# --- an own page, mounted as the secret volume is ---
mkdir -p "$WORKDIR/page"
printf '<h1>Back soon, says the app</h1>\n' >"$WORKDIR/page/page.html"
chmod 0444 "$WORKDIR/page/page.html"
start_pair "$PREFIX-page" -v "$WORKDIR/page:/zcd/page:ro"
check "own page replaces the built-in one" \
    grep -q 'Back soon, says the app' <<<"$(body_of POST /x -H 'Accept: text/html')"
check "own page keeps 503" [ "$(status_of POST /x -H 'Accept: text/html')" = 503 ]

# --- refusals at start ---
refused_start() {
    local name="$1" expect="$2"
    shift 2
    local status=0 log
    log=$(docker run --name "$name" -e "ZCD_FILTER_PORT=$FILTER_PORT" "$@" "$TAG" 2>&1) || status=$?
    CONTAINERS+=("$name")
    [ "$status" -ne 0 ] && grep -q "$expect" <<<"$log"
}
check "bad allow entry stops the start" refused_start "$PREFIX-bad-allow" "is not a method and a path" \
    -e "ZCD_APP_PORT=$APP_PORT" -e 'ZCD_MAINTENANCE_ALLOW=POST /a;b'
# shellcheck disable=SC2016
check "allow entry with a dollar stops the start" refused_start "$PREFIX-dollar" "is not a method and a path" \
    -e "ZCD_APP_PORT=$APP_PORT" -e 'ZCD_MAINTENANCE_ALLOW=POST /$host'
check "missing app port stops the start" refused_start "$PREFIX-no-port" "ZCD_APP_PORT must be a port number"

if [ "$FAILED" -ne 0 ]; then
    echo "maintenance filter: some checks FAILED"
    exit 1
fi
echo "maintenance filter: all checks passed"
