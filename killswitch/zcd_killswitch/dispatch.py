"""HTTP entry point of zcd-dispatch: functions-framework target `dispatch`.

Scheduled rebuilds: Cloud Scheduler posts `{"app": "<name>"}` to the internal Cloud Run service
`zcd-dispatch` (same image as the kill switch, started with `FUNCTION_TARGET=dispatch`) with an
OIDC token of `zcd-scheduler@`. The service is private (no `allUsers` invoker, ingress internal),
so Cloud Run verifies the token before the request arrives; the code does not.

For each request it reads the Secret Manager secret `zcd-<app>-github-dispatch` of its own
project (project id from the metadata server): the annotations name the repository
(`zcd-github-repo`), the workflow file (`zcd-workflow`), the branch (`zcd-ref`) and the secret
version that holds the fine-grained GitHub token of that repository (`zcd-token-version`; one
repository, Actions: read and write). Secrets written before that annotation existed are read
at `latest`. Reading the version the annotations name keeps the repository and its token
together while `zcd ci --set-github-token` replaces both. Then it
calls `POST https://api.github.com/repos/<repo>/actions/workflows/<workflow>/dispatches` with
`{"ref": <ref>, "inputs": {"trigger": "schedule"}}`, which the workflow deploys like a
scheduled run.

The HTTP status is the whole contract with Cloud Scheduler, which retries every answer outside
200-299 (and a missing answer) according to the job's retry config:

- 200 `dispatched`: GitHub accepted the dispatch (204, or 200 with run details);
- 200 `refused`: a refusal for good (GitHub 3xx, 401/403/404/422 or another 4xx, no token
  secret, Secret Manager refusing the read with 403 or 400 (no access, a disabled or destroyed
  version), a secret without the annotations, a malformed request). Retrying would only repeat
  it, so it is acknowledged and logged as ERROR with the fix; the job stays green, the log is
  the signal;
- 405: not a POST (Cloud Scheduler never sends one);
- 503 `retry`: transient (GitHub 5xx or 429 or its rate limit, a timeout or connection error,
  Secret Manager 5xx or 429, the metadata server failing, too little of the time budget left
  for GitHub): Cloud Scheduler retries. A dispatch that timed out may have reached GitHub, so a
  retry can start a second run; the workflow queues it behind the first, and a second rebuild
  is harmless;
- 500: an unexpected error.

Time budget: Cloud Scheduler waits 60 s for an answer (the job's attempt deadline), and an
answer it never gets counts as a failure. The handler plans for 55 s (the rest is the cold start
and the answer): Secret Manager reads, two tries each, end within 35 s of the start, and GitHub
is called only while 20 s are left (5 s to connect, 15 s to answer); otherwise 503.

The token is never logged, never put into an error message and never sent anywhere but in the
`Authorization` header to api.github.com; GitHub is called with a plain session that carries no
Google credentials. Nothing is read at import time: the container always boots.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import functions_framework
import requests

from zcd_killswitch import actions
from zcd_killswitch.ports import JsonLogger, Logger, PortError

SECRET_API = "https://secretmanager.googleapis.com/v1/"
GITHUB_API = "https://api.github.com/"
GITHUB_API_VERSION = "2022-11-28"
SECRET_SUFFIX = "-github-dispatch"
ANNOTATION_REPO = "zcd-github-repo"
ANNOTATION_WORKFLOW = "zcd-workflow"
ANNOTATION_REF = "zcd-ref"
ANNOTATION_VERSION = "zcd-token-version"
# What the workflow's `trigger` input must say for a scheduled rebuild.
DISPATCH_INPUTS = {"trigger": "schedule"}
GITHUB_TIMEOUT = (5.0, 15.0)  # (connect, read) seconds; the job's attempt deadline is 60 s
# The handler's share of the job's 60 s attempt deadline (cold start and answer take the rest).
REQUEST_BUDGET_S = 55.0
# Secret Manager reads end this long after the request started.
SECRET_BUDGET_S = 35.0
SECRET_TRIES = 2
SECRET_TIMEOUT = (3.0, 10.0)  # (connect, read) seconds per try, never past the budget
SECRET_BACKOFF_S = 0.5
# An attempt with less time than this is not started.
MIN_ATTEMPT_S = 1.0
# GitHub is called only with this much of the request budget left (GITHUB_TIMEOUT in full).
GITHUB_RESERVE_S = sum(GITHUB_TIMEOUT)
MAX_BODY = 4096
MAX_MESSAGE_CHARS = 200

_APP_RE = re.compile(r"[a-z][a-z0-9-]{0,38}")
_PROJECT_RE = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
_REPO_PART = r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}"
_REPO_RE = re.compile(rf"{_REPO_PART}/{_REPO_PART}")
_WORKFLOW_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}\.ya?ml")
_REF_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._/-]{0,199}")
_TOKEN_RE = re.compile(r"[\x21-\x7e]{1,512}")
_VERSION_RE = re.compile(r"[1-9][0-9]{0,18}")


class Refused(Exception):
    """A refusal for good: acknowledged (200 `refused`), logged as ERROR."""

    def __init__(self, reason: str, hint: str, **fields: object) -> None:
        super().__init__(reason)
        self.reason = reason
        self.hint = hint
        self.fields = fields


class Transient(Exception):
    """A failure Cloud Scheduler should retry (503)."""

    def __init__(self, reason: str, **fields: object) -> None:
        super().__init__(reason)
        self.reason = reason
        self.fields = fields


@dataclass(frozen=True)
class Target:
    """Where to dispatch, and with which token. `repr` never shows the token."""

    repo: str
    workflow: str
    ref: str
    token: str = field(repr=False)


def _short(text: str, token: str | None = None) -> str:
    if token:
        text = text.replace(token, "<redacted>")
    return text if len(text) <= MAX_MESSAGE_CHARS else text[:MAX_MESSAGE_CHARS] + "..."


def parse_request(body: bytes) -> str:
    """The app name of a `{"app": "<name>"}` body."""
    if len(body) > MAX_BODY:
        raise Refused("request-too-large", "the Cloud Scheduler job body is not zcd's; run `zcd ci`")
    try:
        value = json.loads(body.decode("utf-8")) if body else None
    except (UnicodeDecodeError, ValueError):
        value = None
    app = value.get("app") if isinstance(value, dict) else None
    if not isinstance(app, str) or _APP_RE.fullmatch(app) is None:
        raise Refused("malformed-request",
                      "the Cloud Scheduler job body must be {\"app\": \"<zcd app name>\"}; run "
                      "`zcd ci` in the app's repository to rewrite the job")
    return app


class SecretReader:
    """Reads `zcd-<app>-github-dispatch` of `project` through Secret Manager v1, every read
    within a deadline: at most `SECRET_TRIES` tries, each with a timeout that ends by then."""

    def __init__(self, session: actions.HttpSession, project: str, *,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if _PROJECT_RE.fullmatch(project) is None:
            raise PortError(f"refusing malformed project id: {project!r}")
        self.session = session
        self.project = project
        self._sleep = sleep
        self._clock = clock

    def _get(self, url: str, app: str, what: str, deadline: float) -> dict[str, Any]:
        secret = f"zcd-{app}{SECRET_SUFFIX}"
        error: Transient | None = None
        for attempt in range(1, SECRET_TRIES + 1):
            remaining = deadline - self._clock()
            if remaining < MIN_ATTEMPT_S:
                break
            timeout = (min(SECRET_TIMEOUT[0], remaining), min(SECRET_TIMEOUT[1], remaining))
            http = actions.HttpClient(self.session, get_timeout=timeout, tries=1,
                                      sleep=self._sleep)
            try:
                return http.json("GET", url)
            except actions.ApiError as exc:
                _refuse_secret_error(exc, app, secret)
                error = Transient(f"{what}: HTTP {exc.status}", http_status=exc.status)
            except PortError as exc:
                error = Transient(f"{what}: {exc}")
            if attempt < SECRET_TRIES:
                self._sleep(SECRET_BACKOFF_S)
        if error is None:
            error = Transient(f"{what}: the {SECRET_BUDGET_S:.0f} s for Secret Manager are used up")
        raise error

    def read(self, app: str, deadline: float | None = None) -> Target:
        """The target of `app`; Secret Manager reads end by `deadline` (monotonic seconds,
        default `SECRET_BUDGET_S` from now)."""
        if deadline is None:
            deadline = self._clock() + SECRET_BUDGET_S
        secret = f"zcd-{app}{SECRET_SUFFIX}"
        base = f"{SECRET_API}projects/{self.project}/secrets/{quote(secret, safe='')}"
        meta = self._get(base, app, "reading the token secret", deadline)
        annotations = meta.get("annotations")
        annotations = annotations if isinstance(annotations, dict) else {}
        repo = _annotation(annotations, ANNOTATION_REPO, _REPO_RE)
        workflow = _annotation(annotations, ANNOTATION_WORKFLOW, _WORKFLOW_RE)
        ref = _annotation(annotations, ANNOTATION_REF, _REF_RE)
        pinned = annotations.get(ANNOTATION_VERSION, "latest")
        if repo is None or workflow is None or ref is None or ".." in ref \
                or ref.endswith(("/", ".")) \
                or not (pinned == "latest" or (isinstance(pinned, str)
                                               and _VERSION_RE.fullmatch(pinned))):
            raise Refused("bad-annotations",
                          f"run `zcd ci --set-github-token` in the repository of {app} to "
                          "rewrite the secret", secret=secret)
        version = self._get(f"{base}/versions/{pinned}:access", app, "reading the token",
                            deadline)
        payload = version.get("payload")
        data = payload.get("data") if isinstance(payload, dict) else None
        try:
            token = base64.b64decode(data, validate=True).decode("ascii").strip() \
                if isinstance(data, str) else ""
        except (binascii.Error, UnicodeDecodeError):
            token = ""
        if _TOKEN_RE.fullmatch(token) is None:
            raise Refused("bad-token-secret",
                          f"run `zcd ci --set-github-token` in the repository of {app}",
                          secret=secret)
        return Target(repo, workflow, ref, token)


def _refuse_secret_error(exc: actions.ApiError, app: str, secret: str) -> None:
    """Raises `Refused` for a Secret Manager answer that a retry would only repeat; returns for
    429 and 5xx (transient)."""
    status = exc.status if exc.status is not None else 0
    if status == 429 or status >= 500:
        return
    fields: dict[str, object] = {"secret": secret, "http_status": status,
                                 "google_reason": exc.reasons[0] if exc.reasons else None}
    if status == 404:
        raise Refused("no-token-secret", f"run `zcd ci --set-github-token` in the repository of "
                      f"{app} (in your own terminal)", **fields) from exc
    if status == 403:
        raise Refused("secret-access-denied",
                      f"zcd-dispatch may not read the token secret: run `zcd ci` in the "
                      f"repository of {app} (it grants that access)", **fields) from exc
    if status == 400:
        raise Refused("secret-version-unusable",
                      f"the stored token version is disabled or destroyed: run `zcd ci "
                      f"--set-github-token` in the repository of {app}, then `zcd ci`",
                      **fields) from exc
    raise Refused("secret-refused", f"Secret Manager refused the read: run `zcd ci` in the "
                  f"repository of {app}", **fields) from exc


def _annotation(annotations: dict[str, Any], key: str, pattern: re.Pattern[str]) -> str | None:
    value = annotations.get(key)
    return value if isinstance(value, str) and pattern.fullmatch(value) is not None else None


class GitHub:
    """`workflow_dispatch` through the GitHub REST API, over a session without Google
    credentials. One attempt per request: a POST that timed out may have taken effect, and
    Cloud Scheduler retries anyway."""

    def __init__(self, session: actions.HttpSession) -> None:
        self.session = session

    def dispatch(self, target: Target) -> int:
        url = (f"{GITHUB_API}repos/{target.repo}/actions/workflows/"
               f"{quote(target.workflow, safe='')}/dispatches")
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "Authorization": f"Bearer {target.token}",
            "User-Agent": "zcd-dispatch",
        }
        try:
            resp = self.session.request("POST", url, json={"ref": target.ref,
                                                           "inputs": dict(DISPATCH_INPUTS)},
                                        headers=headers, timeout=GITHUB_TIMEOUT,
                                        allow_redirects=False)
        except requests.exceptions.RequestException as exc:
            # The exception names the URL, never the headers.
            raise Transient(f"GitHub: {type(exc).__name__}") from exc
        status = int(resp.status_code)
        if status in (200, 204):
            return status
        message = _github_message(resp, target.token)
        remaining = _header(resp, "x-ratelimit-remaining")
        rate_limited = status == 429 or (status == 403 and (
            remaining == "0" or _header(resp, "retry-after") is not None))
        if status >= 500 or rate_limited:
            raise Transient(f"GitHub answered {status}", http_status=status,
                            github_message=message)
        if 300 <= status < 400:
            raise Refused("repository-moved",
                          "repository renamed or moved: update the remote and run "
                          "`zcd ci --set-github-token`", http_status=status,
                          location=_short(_header(resp, "location") or "", target.token))
        hints = {
            401: "the token is wrong, expired or revoked: create a new one and run "
                 "`zcd ci --set-github-token`",
            403: "the token lacks Actions: read and write on this repository: fix its "
                 "permissions on GitHub or store a new one with `zcd ci --set-github-token`",
            404: "GitHub does not show the repository or the workflow to this token: give the "
                 "token access to the repository, and commit the workflow on the default branch",
            422: "GitHub refused the dispatch: the workflow must be enabled (the repository's "
                 "Actions tab), the branch must exist and its workflow must have the `trigger` "
                 "input (run `zcd ci`, then commit the workflow); see github_message",
        }
        raise Refused("github-refused",
                      hints.get(status, "GitHub refused the dispatch; see github_message"),
                      http_status=status, github_message=message)


def _header(resp: Any, name: str) -> str | None:
    headers = getattr(resp, "headers", None)
    value = headers.get(name) if headers is not None else None
    return value if isinstance(value, str) else None


def _github_message(resp: Any, token: str) -> str:
    try:
        body = json.loads(bytes(resp.content or b"").decode("utf-8", errors="replace"))
    except ValueError:
        return ""
    message = body.get("message") if isinstance(body, dict) else None
    return _short(message, token) if isinstance(message, str) else ""


Clients = tuple[SecretReader, GitHub]


class Dispatcher:
    """Maps one HTTP request to one dispatch. The clients are built on the first request and
    rebuilt after a failure to build them."""

    def __init__(self, factory: Callable[[], Clients], logger: Logger, *,
                 monotonic: Callable[[], float] = time.monotonic) -> None:
        self._factory = factory
        self._logger = logger
        self._monotonic = monotonic
        self._clients: Clients | None = None
        self._lock = threading.Lock()

    def _get_clients(self) -> Clients:
        with self._lock:
            if self._clients is None:
                self._clients = self._factory()
            return self._clients

    def respond(self, method: str, body: bytes) -> tuple[int, dict[str, Any]]:
        started = self._monotonic()
        if method != "POST":
            return self._done(405, "method-not-allowed", started, severity="WARNING",
                              method=method)
        app: str | None = None
        target: Target | None = None
        try:
            app = parse_request(body)
            try:
                secrets, github = self._get_clients()
            except Exception as exc:  # noqa: BLE001 - metadata server, credentials: retry
                raise Transient(f"startup: {type(exc).__name__}: {_short(str(exc))}") from exc
            target = secrets.read(app, started + SECRET_BUDGET_S)
            left = started + REQUEST_BUDGET_S - self._monotonic()
            if left < GITHUB_RESERVE_S:
                raise Transient(f"only {max(left, 0.0):.0f} s of the attempt deadline left, "
                                f"GitHub needs {GITHUB_RESERVE_S:.0f} s: not called")
            status = github.dispatch(target)
        except Refused as exc:
            return self._done(200, "refused", started, severity="ERROR", app=app,
                              reason=exc.reason, hint=exc.hint, **self._where(target),
                              **exc.fields)
        except Transient as exc:
            return self._done(503, "retry", started, severity="WARNING", app=app,
                              reason=exc.reason, **self._where(target), **exc.fields)
        except Exception as exc:  # noqa: BLE001 - answer 500, never crash
            return self._done(500, "error", started, severity="ERROR", app=app,
                              error=type(exc).__name__)
        return self._done(200, "dispatched", started, app=app, github_status=status,
                          **self._where(target))

    @staticmethod
    def _where(target: Target | None) -> dict[str, object]:
        if target is None:
            return {}
        return {"repo": target.repo, "workflow": target.workflow, "ref": target.ref}

    def _done(self, status: int, result: str, started: float, *, severity: str = "INFO",
              **fields: object) -> tuple[int, dict[str, Any]]:
        latency_ms = int((self._monotonic() - started) * 1000)
        try:
            self._logger.event("dispatch", result, severity=severity, http_status_out=status,
                               latency_ms=latency_ms,
                               **{k: v for k, v in fields.items() if v is not None})
        except Exception:  # noqa: BLE001, S110 - logging must never break the answer
            pass
        return status, {"result": result}


def build_clients(*, fetch_metadata: Callable[[str], str] | None = None,
                  google_session: Callable[[], actions.HttpSession] | None = None,
                  github_session: Callable[[], actions.HttpSession] | None = None,
                  sleep: Callable[[float], None] = time.sleep) -> Clients:
    """Secret Manager with the runtime service account's credentials, GitHub without any."""
    project = (fetch_metadata or actions.metadata_fetcher())("project/project-id")
    google = (google_session or actions.authorized_session)()
    plain = (github_session or requests.Session)()
    return SecretReader(google, project, sleep=sleep), GitHub(plain)


_LOGGER = JsonLogger()
_DISPATCHER = Dispatcher(build_clients, _LOGGER)


@functions_framework.http
def dispatch(request: Any) -> tuple[str, int, dict[str, str]]:
    """Cloud Scheduler endpoint."""
    status, payload = _DISPATCHER.respond(str(request.method), request.get_data(cache=False))
    return json.dumps(payload), status, {"Content-Type": "application/json"}
