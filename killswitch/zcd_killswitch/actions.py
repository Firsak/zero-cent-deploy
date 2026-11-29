"""Google Cloud REST adapters for the kill switch ports.

Every class implements one protocol of `ports.py` over plain REST, through an injectable
`requests`-style session: `google.auth.transport.requests.AuthorizedSession` in production, a
scripted fake in tests (no sockets). No Google client library other than google-auth.

Rules shared by every call (`HttpClient`):
- a (connect, read) timeout on every request; reads (GET) wait at most 15 s, writes 30 s, so a
  degraded API cannot eat the per-message deadline of the reconciler;
- bounded retries (3 tries, jittered exponential backoff): 429 for any method (the request was
  refused, not processed); 5xx and connection errors only for idempotent calls (GET, PUT, PATCH,
  and GCS writes guarded by `ifGenerationMatch`). A POST is never repeated after a 5xx or a
  timeout (it may already have happened); the next budget message retries it;
- every resource name that ends up in a URL is checked against a strict pattern and must belong
  to the configured project (the kill switch never touches another project). This also
  keeps server-provided names from steering requests elsewhere.

Waiting for Cloud Run patches (the ingress LRO takes ~3–5 s and creates no revision; nor does
a service-level scaling patch): the adapter polls `services.get` (the kill switch role has
`run.services.get`, not `run.operations.get`) until the service is no longer reconciling and shows
the new ingress or scaling, for at most `LRO_TIMEOUT_S` = 30 s, or less when the reconciler
passes the rest of its per-message deadline as `timeout`. The reconciler patches up to 16
services in parallel, each needing at most three patches (ingress first, then service-level
scaling when it keeps instances, then the mirror labels), so 10 services finish in ~15 s, well
inside the 60 s allowed for closing every service. Waiting makes a failed patch visible: the
reconciler then answers 500 and Pub/Sub redelivers, instead of acking a close that never happened.
"""

from __future__ import annotations

import copy
import json
import random
import re
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any, Protocol
from urllib.parse import quote, urlsplit

import requests
from google.auth import exceptions as auth_exceptions

from . import state as st
from .ports import (
    RELEASE_SITE_DISABLE,
    BillingInfo,
    Clock,
    Instance,
    Logger,
    PortError,
    PreconditionFailed,
    Release,
    Service,
    StoredObject,
    SystemClock,
    TrafficSample,
)
from .reconcile import Ports

# Endpoints. Paths below are appended to these fixed bases only.
RUN_API = "https://run.googleapis.com/v2/"
HOSTING_API = "https://firebasehosting.googleapis.com/v1beta1/"
COMPUTE_API = "https://compute.googleapis.com/compute/v1/"
BILLING_API = "https://cloudbilling.googleapis.com/v1/"
CRM_API = "https://cloudresourcemanager.googleapis.com/v3/"
GCS_API = "https://storage.googleapis.com/storage/v1/"
GCS_UPLOAD_API = "https://storage.googleapis.com/upload/storage/v1/"
MONITORING_API = "https://monitoring.googleapis.com/v3/"
METADATA_URL = "http://metadata.google.internal/computeMetadata/v1/"
SCOPES = ("https://www.googleapis.com/auth/cloud-platform",)

TIMEOUT = (5.0, 30.0)  # (connect, read) seconds, every non-GET call
GET_TIMEOUT = (5.0, 15.0)  # reads answer fast or not at all
TRIES = 3
BACKOFF_S = 0.5
MAX_BACKOFF_S = 4.0
PAGE_SIZE = 100
MAX_PAGES = 50
# Releases read per page while looking for the version a disabled site served before: it is
# usually the one right below the `SITE_DISABLE` release.
PRIOR_RELEASES_PAGE = 10
LRO_TIMEOUT_S = 30.0
LRO_POLL_S = 1.0
MAX_ERROR_CHARS = 300
HTTP_POOL_SIZE = 32  # ≥ 2 × reconcile.MAX_WORKERS parallel calls

_IDEMPOTENT_METHODS = frozenset({"GET", "PUT", "PATCH", "DELETE"})
_RETRY_5XX = frozenset({500, 502, 503, 504})
_SERVICE_DISABLED_REASONS = frozenset({"SERVICE_DISABLED", "accessNotConfigured"})

# Resource name patterns. A segment never contains `/`, `?`, `#`, `%` or starts with a dot.
_SEGMENT = r"[a-z0-9](?:[a-z0-9._:-]*[a-z0-9])?"
_SEGMENT_RE = re.compile(_SEGMENT)
_SERVICE_RE = re.compile(rf"projects/({_SEGMENT})/locations/({_SEGMENT})/services/({_SEGMENT})")
_INSTANCE_RE = re.compile(rf"projects/({_SEGMENT})/zones/({_SEGMENT})/instances/({_SEGMENT})")
_VERSION_RE = re.compile(rf"sites/({_SEGMENT})/versions/({_SEGMENT})")
_BUCKET_RE = re.compile(r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]")


def _checked(pattern: re.Pattern[str], value: object, what: str) -> re.Match[str]:
    match = pattern.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise PortError(f"refusing malformed {what}: {value!r}")
    return match


def _short(text: str) -> str:
    return text if len(text) <= MAX_ERROR_CHARS else text[:MAX_ERROR_CHARS] + "..."


def _bearer(session: Any) -> str | None:
    """The session's current access token (`AuthorizedSession.credentials.token`), if any."""
    token = getattr(getattr(session, "credentials", None), "token", None)
    return token if isinstance(token, str) and token else None


def _scrub(text: str, secret: str | None) -> str:
    """`text` without `secret`: an error answer or a transport error may echo the request's
    `Authorization` header, and error texts end up in the logs."""
    return text.replace(secret, "<redacted>") if secret else text


class _Notes:
    """Adapter-level log records (the reconciler logs everything else, with its trip_key)."""

    def __init__(self, logger: Logger | None) -> None:
        self._logger = logger
        self._seen: set[str] = set()
        self._lock = threading.Lock()

    def emit(self, action: str, result: str, *, severity: str = "WARNING",
             **fields: object) -> None:
        if self._logger is None:
            return
        try:
            self._logger.event(action, result, severity=severity, **fields)
        except Exception:  # noqa: BLE001, S110 - logging must never break an action
            pass

    def once(self, key: str, action: str, result: str, *, severity: str = "WARNING",
             **fields: object) -> None:
        with self._lock:
            if key in self._seen:
                return
            self._seen.add(key)
        self.emit(action, result, severity=severity, **fields)


# ---------------------------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------------------------


class HttpSession(Protocol):
    """The subset of `requests.Session` the adapters use."""

    def request(self, method: str, url: str, **kwargs: Any) -> Any: ...


class ApiError(PortError):
    """A Google API answered with a non-2xx status. `reasons` holds `ErrorInfo.reason`,
    `errors[].reason` and the canonical `status`, in that order."""

    def __init__(self, method: str, url: str, status: int, message: str,
                 reasons: tuple[str, ...]) -> None:
        reason = f" {reasons[0]}" if reasons else ""
        super().__init__(f"{method} {urlsplit(url).path} -> HTTP {status}{reason}: {message}",
                         status=status)
        self.reasons = reasons

    @property
    def service_disabled(self) -> bool:
        """403 because the API is not enabled in the project."""
        return self.status == 403 and not _SERVICE_DISABLED_REASONS.isdisjoint(self.reasons)


def _error_details(resp: Any, secret: str | None = None) -> tuple[str, tuple[str, ...]]:
    text = _scrub(bytes(resp.content or b"").decode("utf-8", errors="replace"), secret)
    try:
        body = json.loads(text) if text else None
    except ValueError:
        body = None
    err = body.get("error") if isinstance(body, dict) else None
    if not isinstance(err, dict):
        return _short(text.strip()) or "no error body", ()
    reasons: list[str] = []
    for key in ("details", "errors"):
        items = err.get(key)
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict) and isinstance(item.get("reason"), str):
                reasons.append(item["reason"])
    if isinstance(err.get("status"), str):
        reasons.append(err["status"])
    return _short(str(err.get("message") or "")), tuple(reasons)


def _retry_after(resp: Any) -> float | None:
    value = resp.headers.get("Retry-After") if resp.headers is not None else None
    try:
        return float(value) if value is not None else None
    except ValueError:
        return None


class HttpClient:
    """Timeouts, bounded retries and error mapping on top of an (authorized) session."""

    def __init__(self, session: HttpSession, *, timeout: tuple[float, float] = TIMEOUT,
                 get_timeout: tuple[float, float] = GET_TIMEOUT,
                 tries: int = TRIES, sleep: Callable[[float], None] = time.sleep) -> None:
        self.session = session
        self.timeout = timeout
        self.get_timeout = get_timeout
        self.tries = max(1, tries)
        self._sleep = sleep

    def request(self, method: str, url: str, *, idempotent: bool | None = None,
                **kwargs: Any) -> Any:
        """Returns the 2xx response or raises `ApiError` / `PortError`."""
        safe = method in _IDEMPOTENT_METHODS if idempotent is None else idempotent
        path = urlsplit(url).path
        timeout = self.get_timeout if method == "GET" else self.timeout
        for attempt in range(1, self.tries + 1):
            hint: float | None = None
            try:
                resp = self.session.request(method, url, timeout=timeout, **kwargs)
            except requests.exceptions.ConnectTimeout as exc:
                # Never reached the server: safe to repeat for any method.
                text = _scrub(str(exc), _bearer(self.session))
                error, retry = PortError(f"{method} {path}: connect timeout: {text}"), True
            except requests.exceptions.RequestException as exc:
                text = _short(_scrub(str(exc), _bearer(self.session)))
                error = PortError(f"{method} {path}: {type(exc).__name__}: {text}")
                retry = safe
            except (auth_exceptions.TransportError, auth_exceptions.RefreshError) as exc:
                # The token refresh failed before the request was sent.
                text = _short(_scrub(str(exc), _bearer(self.session)))
                error, retry = PortError(f"{method} {path}: credentials: {text}"), True
            except auth_exceptions.GoogleAuthError as exc:
                text = _short(_scrub(str(exc), _bearer(self.session)))
                error, retry = PortError(f"{method} {path}: credentials: {text}"), False
            else:
                status = int(resp.status_code)
                if status < 300:
                    return resp
                message, reasons = _error_details(resp, _bearer(self.session))
                error = ApiError(method, url, status, message, reasons)
                retry = status == 429 or (status in _RETRY_5XX and safe)
                hint = _retry_after(resp)
            if not retry or attempt >= self.tries:
                raise error
            self._sleep(self._delay(attempt, hint))
        raise PortError(f"{method} {path}: no attempt made")  # pragma: no cover - tries >= 1

    @staticmethod
    def _delay(attempt: int, hint: float | None) -> float:
        if hint is not None and hint >= 0:
            return min(hint, MAX_BACKOFF_S)
        base = min(BACKOFF_S * (2 ** (attempt - 1)), MAX_BACKOFF_S)
        return base * (0.5 + random.random() / 2)  # jitter, not crypto

    def json(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        resp = self.request(method, url, **kwargs)
        return _json_object(resp, method, url, _bearer(self.session))

    def pages(self, url: str, params: Mapping[str, str]) -> Iterator[dict[str, Any]]:
        """GET every page of a list call (`pageToken` / `nextPageToken`)."""
        token: str | None = None
        for _ in range(MAX_PAGES):
            query = dict(params)
            if token:
                query["pageToken"] = token
            page = self.json("GET", url, params=query)
            yield page
            next_token = page.get("nextPageToken")
            if not isinstance(next_token, str) or not next_token:
                return
            token = next_token
        raise PortError(f"GET {urlsplit(url).path}: more than {MAX_PAGES} pages")


def _json_object(resp: Any, method: str, url: str, secret: str | None = None) -> dict[str, Any]:
    content = bytes(resp.content or b"")
    if not content:
        return {}
    # A 2xx answer may echo the token too: an operation's `error.message` and the names of
    # resources end up in error texts and logs.
    if secret:
        content = content.replace(secret.encode(), b"<redacted>")
    try:
        value = json.loads(content)
    except ValueError as exc:
        raise PortError(f"{method} {urlsplit(url).path}: response is not JSON") from exc
    if not isinstance(value, dict):
        raise PortError(f"{method} {urlsplit(url).path}: response is not a JSON object")
    return value


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


# ---------------------------------------------------------------------------------------------
# Object store: GCS JSON API
# ---------------------------------------------------------------------------------------------


def _content_type(name: str) -> str:
    if name.endswith(".jsonl"):
        return "application/x-ndjson"
    if name.endswith(".json"):
        return "application/json"
    return "application/octet-stream"


class GcsStore:
    """`ObjectStore` over the GCS JSON API. A read returns the bytes and the generation from the
    same response (`alt=media` + `x-goog-generation`), so the CAS token always matches the data.
    Every write is a media upload with `ifGenerationMatch` (0 = create only)."""

    def __init__(self, http: HttpClient, bucket: str) -> None:
        self.http = http
        self.bucket = _checked(_BUCKET_RE, bucket, "bucket name").group(0)

    def read(self, name: str) -> StoredObject | None:
        url = f"{GCS_API}b/{self.bucket}/o/{quote(name, safe='')}"
        try:
            resp = self.http.request("GET", url, params={"alt": "media"})
        except ApiError as exc:
            if exc.status == 404:
                return None
            raise
        generation = resp.headers.get("x-goog-generation") if resp.headers is not None else None
        if not isinstance(generation, str) or not generation.isdigit():
            raise PortError(f"GET {name}: response has no x-goog-generation")
        # Redacted like every other answer: a state error may quote the object's text.
        content = bytes(resp.content or b"")
        secret = _bearer(self.http.session)
        if secret:
            content = content.replace(secret.encode(), b"<redacted>")
        return StoredObject(content, int(generation))

    def write(self, name: str, data: bytes, *, if_generation_match: int) -> int:
        url = f"{GCS_UPLOAD_API}b/{self.bucket}/o"
        params = {"uploadType": "media", "name": name,
                  "ifGenerationMatch": str(int(if_generation_match))}
        try:
            # Conditional writes are idempotent: a repeat after a lost response gets 412, and
            # the reconciler then re-reads and recomputes (it never re-applies a stale decision).
            resp = self.http.request("POST", url, params=params, data=data,
                                     headers={"Content-Type": _content_type(name)},
                                     idempotent=True)
        except ApiError as exc:
            if exc.status == 412:
                raise PreconditionFailed(str(exc)) from exc
            raise
        meta = _json_object(resp, "POST", url, _bearer(self.http.session))
        generation = meta.get("generation")
        if not isinstance(generation, (str, int)) or not str(generation).isdigit():
            raise PortError(f"POST {name}: response has no generation")
        return int(generation)


# ---------------------------------------------------------------------------------------------
# Cloud Run (v2)
# ---------------------------------------------------------------------------------------------


def _count(value: object) -> int | None:
    """An int32 count of the Cloud Run JSON (a number; tolerated as a decimal string)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= st.INT32_MAX else None
    if isinstance(value, str) and value.isascii() and value.isdigit():
        return _count(int(value))
    return None


def _scaling(raw: object) -> st.PriorScaling:
    """`Service.scaling` (field names from the Cloud Run v2 discovery document). proto3 JSON
    leaves out zeros and the unspecified mode: both read as automatic, nothing kept. A mode the
    kill switch does not know counts as manual (fail closed: it is set to keep no instance)."""
    body = _dict(raw)
    mode = body.get("scalingMode")
    known = mode in (None, "", "SCALING_MODE_UNSPECIFIED", st.SCALING_AUTOMATIC)
    return st.PriorScaling(
        scaling_mode=st.SCALING_AUTOMATIC if known else st.SCALING_MANUAL,
        min_instance_count=_count(body.get("minInstanceCount")) or 0,
        max_instance_count=_count(body.get("maxInstanceCount")) or None,
        manual_instance_count=_count(body.get("manualInstanceCount")),
    )


def _scaling_wire(scaling: st.PriorScaling) -> dict[str, Any]:
    """`Service.scaling` as sent with `updateMask=scaling`: the mode, the minimum (in manual mode
    only when above 0, like the manual body verified live) and the counts that are set."""
    body: dict[str, Any] = {"scalingMode": scaling.scaling_mode}
    if scaling.scaling_mode != st.SCALING_MANUAL or scaling.min_instance_count > 0:
        body["minInstanceCount"] = scaling.min_instance_count
    if scaling.max_instance_count is not None:
        body["maxInstanceCount"] = scaling.max_instance_count
    if scaling.manual_instance_count is not None:
        body["manualInstanceCount"] = scaling.manual_instance_count
    return body


def _service(raw: Mapping[str, Any]) -> Service:
    name = raw.get("name")
    if not isinstance(name, str) or not name:
        raise PortError("Cloud Run returned a service without a name")
    ingress = raw.get("ingress")
    if not isinstance(ingress, str) or ingress in ("", "INGRESS_TRAFFIC_UNSPECIFIED"):
        # Unspecified means the Cloud Run default, which is open: treat it as open (fail closed).
        ingress = st.INGRESS_ALL
    labels = {str(k): str(v) for k, v in _dict(raw.get("labels")).items()}
    template = _dict(raw.get("template"))
    account = template.get("serviceAccount")
    # Cloud Run v2 discovery document, `ResourceRequirements.cpuIdle`: "true by default. However,
    # if ResourceRequirements is set, the caller must explicitly set this field to true to
    # preserve the default behavior." So resources without `cpuIdle: true` mean CPU always
    # allocated.
    cpu_always = any(isinstance(_dict(c).get("resources"), dict)
                     and _dict(c)["resources"].get("cpuIdle") is not True
                     for c in _list(template.get("containers")))
    return Service(name, ingress, labels,
                   account if isinstance(account, str) and account else None,
                   scaling=_scaling(raw.get("scaling")),
                   template_min_instances=_count(
                       _dict(template.get("scaling")).get("minInstanceCount")) or 0,
                   cpu_always_allocated=cpu_always)


def _generation(raw: Mapping[str, Any], key: str) -> int:
    value = raw.get(key)
    try:
        return int(value) if value is not None else 0
    except (TypeError, ValueError):
        return 0


class CloudRun:
    """`RunPort`. Lists every region at once (`locations/-`). Patches send only the field of
    their `updateMask` (`labels` replaces the whole map, so callers pass a merged map; the
    etag is not enforced, so none is sent) and then wait as described in the module docstring."""

    def __init__(self, http: HttpClient, project: str, *, lro_timeout: float = LRO_TIMEOUT_S,
                 poll_interval: float = LRO_POLL_S, sleep: Callable[[float], None] = time.sleep,
                 monotonic: Callable[[], float] = time.monotonic,
                 logger: Logger | None = None) -> None:
        self.http = http
        self.project = _checked(_SEGMENT_RE, project, "project id").group(0)
        self.lro_timeout = lro_timeout
        self.poll_interval = poll_interval
        self._sleep = sleep
        self._monotonic = monotonic
        self._notes = _Notes(logger)

    def _url(self, name: str) -> str:
        match = _checked(_SERVICE_RE, name, "Cloud Run service name")
        if match.group(1) != self.project:
            raise PortError(f"refusing service outside project {self.project}: {name}")
        return RUN_API + name

    def list_services(self) -> list[Service]:
        url = f"{RUN_API}projects/{self.project}/locations/-/services"
        services: list[Service] = []
        unreachable: list[str] = []
        for page in self.http.pages(url, {"pageSize": str(PAGE_SIZE)}):
            services.extend(_service(_dict(raw)) for raw in _list(page.get("services")))
            unreachable.extend(str(region) for region in _list(page.get("unreachable")))
        # Google lists regions the project cannot use as unreachable on every call; ask each
        # one directly to tell "closed to this project" (no service can exist) from a real gap.
        for region in dict.fromkeys(unreachable):
            services.extend(self._list_region(region))
        return services

    def _list_region(self, region: str) -> list[Service]:
        """Services of one region that the all-locations listing could not reach. A region the
        project may not use is one WARNING note (zcd never deploys there, but a service created
        before a location policy would stay open); any other failure is an ERROR note and the run
        goes on with what it sees, including pages already read (fail closed on what is visible;
        the next message lists again). Only enforcement and rebuild list services, not every
        budget message, so this is not repeated every few minutes."""
        found: list[Service] = []
        try:
            _checked(_SEGMENT_RE, region, "region")
            url = f"{RUN_API}projects/{self.project}/locations/{region}/services"
            for page in self.http.pages(url, {"pageSize": str(PAGE_SIZE)}):
                found.extend(_service(_dict(raw)) for raw in _list(page.get("services")))
            return found
        except ApiError as exc:
            if exc.status == 403 and "LOCATION_POLICY_VIOLATED" in exc.reasons:
                self._notes.emit("list-services", "region not open to this project",
                                 severity="WARNING", target=region)
                return found
            error = str(exc)
        except PortError as exc:
            error = str(exc)
        self._notes.emit("list-services", "unreachable", severity="ERROR", target=region,
                         error=_short(error))
        return found

    def _get_raw(self, name: str) -> dict[str, Any]:
        return self.http.json("GET", self._url(name))

    def get_service(self, name: str) -> Service:
        return _service(self._get_raw(name))

    def set_ingress(self, name: str, ingress: str, *, timeout: float | None = None) -> None:
        url = self._url(name)
        operation = self.http.json("PATCH", url, params={"updateMask": "ingress"},
                                   json={"ingress": ingress})

        def check(raw: Mapping[str, Any]) -> str | None:
            current = raw.get("ingress")
            return None if current == ingress else f"ingress is {current!r}, want {ingress!r}"

        self._finish(name, operation, check, timeout)

    def set_labels(self, name: str, labels: Mapping[str, str], *,
                   timeout: float | None = None) -> None:
        url = self._url(name)
        operation = self.http.json("PATCH", url, params={"updateMask": "labels"},
                                   json={"labels": dict(labels)})
        self._finish(name, operation, None, timeout)

    def set_scaling(self, name: str, scaling: st.PriorScaling, *,
                    timeout: float | None = None) -> None:
        url = self._url(name)
        operation = self.http.json("PATCH", url, params={"updateMask": "scaling"},
                                   json={"scaling": _scaling_wire(scaling)})

        def check(raw: Mapping[str, Any]) -> str | None:
            current = _scaling(raw.get("scaling"))
            if current.scaling_mode == scaling.scaling_mode and \
                    current.always_on() == scaling.always_on():
                return None
            return f"scaling is {current}, want {scaling}"

        self._finish(name, operation, check, timeout)

    def _finish(self, name: str, operation: Mapping[str, Any],
                check: Callable[[Mapping[str, Any]], str | None] | None,
                timeout: float | None) -> None:
        if operation.get("done"):
            error = _dict(operation.get("error"))
            if error:
                raise PortError(f"patch {name}: operation failed: "
                                f"{_short(str(error.get('message') or error))}")
            return
        # The caller's remaining deadline caps the wait.
        wait = self.lro_timeout if timeout is None else max(0.0, min(self.lro_timeout, timeout))
        deadline = self._monotonic() + wait
        while True:
            self._sleep(self.poll_interval)
            raw = self._get_raw(name)
            if raw.get("reconciling") or \
                    _generation(raw, "observedGeneration") < _generation(raw, "generation"):
                problem: str | None = "still reconciling"
            else:
                problem = check(raw) if check is not None else None
                if problem is None:
                    return
            if self._monotonic() >= deadline:
                raise PortError(f"patch {name}: {problem} after {wait:g} s")


# ---------------------------------------------------------------------------------------------
# Firebase Hosting (v1beta1)
# ---------------------------------------------------------------------------------------------


class FirebaseHosting:
    """`HostingPort`. A zcd host project belongs to zcd, so every Hosting site of the project is
    a zcd site: zcd does not label sites, and closing a site is always the safe direction.

    The current release is the newest release of the `live` channel (preview channels never
    count). Its embedded version config is cached, so `version_config` usually needs no call."""

    def __init__(self, http: HttpClient, project: str, *, logger: Logger | None = None) -> None:
        self.http = http
        self.project = _checked(_SEGMENT_RE, project, "project id").group(0)
        self._configs: dict[str, dict[str, Any]] = {}
        self._notes = _Notes(logger)

    def list_zcd_sites(self) -> list[str]:
        url = f"{HOSTING_API}projects/{self.project}/sites"
        sites: list[str] = []
        try:
            for page in self.http.pages(url, {"pageSize": str(PAGE_SIZE)}):
                for raw in _list(page.get("sites")):
                    name = _dict(raw).get("name")
                    site = name.rsplit("/sites/", 1)[-1] if isinstance(name, str) else None
                    sites.append(_checked(_SEGMENT_RE, site, "Hosting site").group(0))
        except ApiError as exc:
            if exc.service_disabled or exc.status == 404:
                # No Hosting API (or no Firebase) in the project: there is no site to close.
                self._notes.once("hosting-unavailable", "list-sites", "no-hosting",
                                 error=str(exc))
                return []
            raise
        return sorted(set(sites))

    def current_release(self, site: str) -> Release | None:
        _checked(_SEGMENT_RE, site, "Hosting site")
        url = f"{HOSTING_API}sites/{site}/channels/live/releases"
        releases = _list(self.http.json("GET", url, params={"pageSize": "1"}).get("releases"))
        if not releases:
            return None
        raw = _dict(releases[0])
        kind = raw.get("type")
        kind = kind if isinstance(kind, str) and kind else "TYPE_UNSPECIFIED"
        message = raw.get("message")
        message = message if isinstance(message, str) and message else None
        if kind == RELEASE_SITE_DISABLE:
            return Release(kind, None, message)
        version = _dict(raw.get("version"))
        name = version.get("name")
        if not isinstance(name, str) or not name:
            return Release(kind, None, message)
        config = version.get("config")
        if isinstance(config, dict):
            self._configs[name] = copy.deepcopy(config)
        return Release(kind, name, message)

    def version_config(self, version: str) -> dict[str, object]:
        _checked(_VERSION_RE, version, "Hosting version")
        cached = self._configs.get(version)
        if cached is None:
            cached = _dict(self.http.json("GET", HOSTING_API + version).get("config"))
            self._configs[version] = cached
        return copy.deepcopy(cached)

    def prior_version(self, site: str) -> str | None:
        """Walks the live channel's releases, newest first (the order `current_release` relies
        on), and stops at the first one that names a version of this site. Needs
        `firebasehosting.sites.get`, like `current_release`."""
        _checked(_SEGMENT_RE, site, "Hosting site")
        url = f"{HOSTING_API}sites/{site}/channels/live/releases"
        for page in self.http.pages(url, {"pageSize": str(PRIOR_RELEASES_PAGE)}):
            for raw in _list(page.get("releases")):
                release = _dict(raw)
                if release.get("type") == RELEASE_SITE_DISABLE:
                    continue
                version = _dict(release.get("version"))
                name = version.get("name")
                match = _VERSION_RE.fullmatch(name) if isinstance(name, str) else None
                if match is None or match.group(1) != site:
                    continue
                config = version.get("config")
                if isinstance(config, dict):
                    self._configs[name] = copy.deepcopy(config)
                return name
        return None

    def disable_site(self, site: str, message: str | None = None) -> None:
        _checked(_SEGMENT_RE, site, "Hosting site")
        # No versionName, body {"type": "SITE_DISABLE"}. POST: never repeated on 5xx.
        body: dict[str, object] = {"type": RELEASE_SITE_DISABLE}
        if message is not None:
            body["message"] = message
        self.http.json("POST", f"{HOSTING_API}sites/{site}/releases", json=body)


# ---------------------------------------------------------------------------------------------
# Compute Engine (v1)
# ---------------------------------------------------------------------------------------------


class ComputeEngine:
    """`ComputePort`. A project without the Compute API has no VMs: that 403 is logged once and
    read as an empty list. `stop` is not awaited (stopping takes up to 90 s); a VM that is still
    RUNNING at the next message is stopped again. `setLabels` is awaited: its zonal operation is
    polled (`zoneOperations.get`) for at most `LRO_TIMEOUT_S`, or the caller's remaining deadline,
    so a label that did not land is an error before the VM is stopped."""

    def __init__(self, http: HttpClient, project: str, *, lro_timeout: float = LRO_TIMEOUT_S,
                 poll_interval: float = LRO_POLL_S, sleep: Callable[[float], None] = time.sleep,
                 monotonic: Callable[[], float] = time.monotonic,
                 logger: Logger | None = None) -> None:
        self.http = http
        self.project = _checked(_SEGMENT_RE, project, "project id").group(0)
        self.lro_timeout = lro_timeout
        self.poll_interval = poll_interval
        self._sleep = sleep
        self._monotonic = monotonic
        self._notes = _Notes(logger)

    def list_running_instances(self) -> list[str]:
        return sorted({inst.name for inst in self._instances('status = "RUNNING"')
                       if inst.status == "RUNNING"})

    def list_tagged_instances(self) -> list[Instance]:
        # Filtered here, not by the API: every instance is listed once anyway.
        return sorted((inst for inst in self._instances(None)
                       if st.LABEL_KS_DEGRADED in inst.labels), key=lambda inst: inst.name)

    def _instances(self, status_filter: str | None) -> list[Instance]:
        url = f"{COMPUTE_API}projects/{self.project}/aggregated/instances"
        params = {"maxResults": "500", "returnPartialSuccess": "true"}
        if status_filter is not None:
            params["filter"] = status_filter
        found: list[Instance] = []
        try:
            for page in self.http.pages(url, params):
                for scope, entry in _dict(page.get("items")).items():
                    zone = str(scope).removeprefix("zones/")
                    for raw in _list(_dict(entry).get("instances")):
                        inst = _dict(raw)
                        name = f"projects/{self.project}/zones/{zone}/instances/{inst.get('name')}"
                        found.append(self._instance(
                            _checked(_INSTANCE_RE, name, "instance name").group(0), inst))
                unreachable = _list(page.get("unreachables"))
                if unreachable:
                    self._notes.emit("list-instances", "unreachable", severity="ERROR",
                                     target=",".join(map(str, unreachable)))
        except ApiError as exc:
            if exc.service_disabled:
                self._notes.once("compute-disabled", "list-instances", "compute-api-disabled",
                                 error=str(exc))
                return []
            raise
        return found

    @staticmethod
    def _instance(name: str, raw: dict[str, Any]) -> Instance:
        labels = {str(k): str(v) for k, v in _dict(raw.get("labels")).items()}
        fingerprint = raw.get("labelFingerprint")
        return Instance(name, str(raw.get("status") or ""), labels,
                        fingerprint if isinstance(fingerprint, str) else None)

    def _own(self, name: str) -> str:
        match = _checked(_INSTANCE_RE, name, "instance name")
        if match.group(1) != self.project:
            raise PortError(f"refusing instance outside project {self.project}: {name}")
        return match.group(0)

    def get_instance(self, name: str) -> Instance:
        full = self._own(name)
        return self._instance(full, self.http.json("GET", f"{COMPUTE_API}{full}"))

    def set_instance_labels(self, name: str, labels: dict[str, str],
                            fingerprint: str | None, *, timeout: float | None = None) -> None:
        full = self._own(name)
        body: dict[str, object] = {"labels": dict(labels)}
        if fingerprint is not None:
            body["labelFingerprint"] = fingerprint
        try:
            operation = self.http.json("POST", f"{COMPUTE_API}{full}/setLabels", json=body)
        except ApiError as exc:
            # The reference names no error for a stale label fingerprint; for other fingerprints
            # it documents 412 (conditionNotMet) and 400. Both mean "read it again".
            if exc.status == 400 and ("conditionNotMet" in exc.reasons
                                      or "fingerprint" in str(exc).lower()):
                raise PortError(str(exc), status=412) from exc
            raise
        self._wait_zone_operation(full, operation, timeout)

    def _wait_zone_operation(self, full: str, operation: Mapping[str, Any],
                             timeout: float | None) -> None:
        """Polls the zonal operation of `full` until DONE. A failed operation raises with its
        HTTP status (412 for a label change in between); one still running when the wait ends
        raises too: the caller cannot tell whether it will land."""
        zone = _checked(_INSTANCE_RE, full, "instance name").group(2)
        wait = self.lro_timeout if timeout is None else max(0.0, min(self.lro_timeout, timeout))
        deadline = self._monotonic() + wait
        while True:
            if operation.get("status") == "DONE":
                errors = _list(_dict(operation.get("error")).get("errors"))
                if not errors:
                    return
                first = _dict(errors[0])
                status = operation.get("httpErrorStatusCode")
                raise PortError(f"{full}: operation failed: {first.get('code')}: "
                                f"{_short(str(first.get('message') or ''))}",
                                status=status if isinstance(status, int) else None)
            if self._monotonic() >= deadline:
                raise PortError(f"{full}: operation still {operation.get('status')!s} after "
                                f"{wait:g} s")
            self._sleep(self.poll_interval)
            op = _checked(_SEGMENT_RE, operation.get("name"), "operation name").group(0)
            operation = self.http.json(
                "GET", f"{COMPUTE_API}projects/{self.project}/zones/{zone}/operations/{op}")

    def stop_instance(self, name: str) -> None:
        self.http.json("POST", f"{COMPUTE_API}{self._own(name)}/stop")


# ---------------------------------------------------------------------------------------------
# Cloud Billing (v1)
# ---------------------------------------------------------------------------------------------


class CloudBilling:
    """`BillingPort`: `projects.getBillingInfo` and `updateBillingInfo` with an empty account."""

    def __init__(self, http: HttpClient, project: str) -> None:
        self.http = http
        self.project = _checked(_SEGMENT_RE, project, "project id").group(0)

    def _url(self) -> str:
        return f"{BILLING_API}projects/{self.project}/billingInfo"

    def get_billing_info(self) -> BillingInfo:
        info = self.http.json("GET", self._url())
        account = info.get("billingAccountName")
        return BillingInfo(account if isinstance(account, str) and account else None,
                           info.get("billingEnabled") is True)

    def unlink(self) -> None:
        info = self.http.json("PUT", self._url(), json={"billingAccountName": ""})
        if info.get("billingEnabled") is True:
            raise PortError("updateBillingInfo answered billingEnabled=true after unlink")


# ---------------------------------------------------------------------------------------------
# Mirrors: `zcd-ks-level` on the own service, `zcd-hard-stop` on the project
# ---------------------------------------------------------------------------------------------


class LabelMirror:
    """`MirrorPort`. The own service's labels are read-modify-written (the map is replaced)."""

    def __init__(self, http: HttpClient, run: CloudRun, project: str, own_service: str) -> None:
        self.http = http
        self.run = run
        self.project = _checked(_SEGMENT_RE, project, "project id").group(0)
        self.own_service = own_service

    def get_ks_level(self) -> str | None:
        return self.run.get_service(self.own_service).labels.get(st.LABEL_KS_LEVEL)

    def set_ks_level(self, level: int, *, timeout: float | None = None) -> None:
        labels = dict(self.run.get_service(self.own_service).labels)
        labels[st.LABEL_KS_LEVEL] = str(level)
        self.run.set_labels(self.own_service, labels, timeout=timeout)

    def get_ks_labels(self) -> tuple[str | None, str | None]:
        labels = self.run.get_service(self.own_service).labels
        return labels.get(st.LABEL_KS_LEVEL), labels.get(st.LABEL_KS_DEGRADED)

    def set_degraded(self, level: int, since: str, *, timeout: float | None = None) -> None:
        labels = dict(self.run.get_service(self.own_service).labels)
        labels[st.LABEL_KS_LEVEL] = str(level)
        labels[st.LABEL_KS_DEGRADED] = since
        self.run.set_labels(self.own_service, labels, timeout=timeout)

    def clear_degraded(self, since: str, *, timeout: float | None = None) -> None:
        # Read-modify-write without an etag (Cloud Run does not check one on a label patch): a
        # label change of the own service between the read and the patch can be lost. This fails
        # closed: the lost change is a `zcd-ks-level` mirror or `zcd-ks-degraded` itself, and the
        # next message sets the mirror again from the state (`_sync_mirror`) and writes a new
        # `zcd-ks-degraded` if writes are refused again.
        labels = dict(self.run.get_service(self.own_service).labels)
        if labels.get(st.LABEL_KS_DEGRADED) != since:
            return
        del labels[st.LABEL_KS_DEGRADED]
        self.run.set_labels(self.own_service, labels, timeout=timeout)

    def _project_label(self, *keys: str) -> tuple[str | None, ...]:
        project = self.http.json("GET", f"{CRM_API}projects/{self.project}")
        labels = _dict(project.get("labels"))
        return tuple(labels[k] if isinstance(labels.get(k), str) else None for k in keys)

    def get_hard_stop(self) -> str | None:
        return self._project_label(st.LABEL_HARD_STOP)[0]

    def get_tripwire_labels(self) -> tuple[str | None, str | None]:
        tripwire, fast = self._project_label(st.LABEL_TRIPWIRE, st.LABEL_FAST_ALERTS)
        return tripwire, fast


# ---------------------------------------------------------------------------------------------
# Cloud Monitoring (v3): the traffic tripwire's reading
# ---------------------------------------------------------------------------------------------

# Metric filters of one reading (names and labels: `tripwire.py`). Each query is reduced to one
# series (`REDUCE_SUM` without grouping): Cloud Monitoring bills reads by series returned.
TRAFFIC_FILTERS = {
    "hosting_bytes": 'metric.type = "firebasehosting.googleapis.com/network/sent_bytes_count"',
    "run_internet_bytes": 'metric.type = "run.googleapis.com/container/network/sent_bytes_count"'
                          ' AND resource.type = "cloud_run_revision"'
                          ' AND metric.labels.kind = "internet"',
    "run_vcpu_seconds": 'metric.type = "run.googleapis.com/container/cpu/allocation_time"'
                        ' AND resource.type = "cloud_run_revision"',
    "run_gib_seconds": 'metric.type = "run.googleapis.com/container/memory/allocation_time"'
                       ' AND resource.type = "cloud_run_revision"',
    "run_requests": 'metric.type = "run.googleapis.com/request_count"'
                    ' AND resource.type = "cloud_run_revision"',
}
MONITORING_TIMEOUT = (3.0, 10.0)  # (connect, read) seconds per query
MONITORING_TRIES = 2


def _point_value(raw: object) -> Decimal:
    """`TypedValue` of a point: `int64Value` (a string in proto3 JSON) or `doubleValue`."""
    value = _dict(_dict(raw).get("value"))
    for key in ("int64Value", "doubleValue"):
        if key in value:
            try:
                number = Decimal(str(value[key]))
            except ArithmeticError:
                break
            if number.is_finite() and number >= 0:
                return number
            break
    raise PortError(f"a metric point has no usable value: {_short(str(value))}")


class CloudMonitoring:
    """`MetricsPort` over `projects.timeSeries.list`: one query per metric, in parallel, each
    `ALIGN_SUM` over one alignment period as long as the window and `REDUCE_SUM` across every
    series; the adapter sums every point it gets back. A missing series means no traffic (0).
    Any failed query fails the whole reading: half a reading could hide the costly part."""

    def __init__(self, session: HttpSession, project: str, *,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.session = session
        self.project = _checked(_SEGMENT_RE, project, "project id").group(0)
        self._sleep = sleep

    def _sum(self, http: HttpClient, metric_filter: str, start: datetime,
             end: datetime) -> Decimal:
        url = f"{MONITORING_API}projects/{self.project}/timeSeries"
        params = {
            "filter": metric_filter,
            "interval.startTime": st.format_ts(start),
            "interval.endTime": st.format_ts(end),
            "aggregation.alignmentPeriod": f"{int((end - start).total_seconds())}s",
            "aggregation.perSeriesAligner": "ALIGN_SUM",
            "aggregation.crossSeriesReducer": "REDUCE_SUM",
            "view": "FULL",
        }
        total = Decimal(0)
        for page in http.pages(url, params):
            for series in _list(page.get("timeSeries")):
                for point in _list(_dict(series).get("points")):
                    total += _point_value(point)
        return total

    def traffic(self, start: datetime, end: datetime, *,
                timeout: float | None = None) -> TrafficSample:
        if end - start < timedelta(minutes=1):
            raise PortError("a metric window must be at least 60 s")
        # Two tries of one query must fit `timeout`.
        share = None if timeout is None else max(1.0, timeout / MONITORING_TRIES)
        limit = MONITORING_TIMEOUT if share is None else \
            (min(MONITORING_TIMEOUT[0], share), min(MONITORING_TIMEOUT[1], share))
        http = HttpClient(self.session, get_timeout=limit, tries=MONITORING_TRIES,
                          sleep=self._sleep)

        def read(item: tuple[str, str]) -> tuple[str, Decimal]:
            key, metric_filter = item
            return key, self._sum(http, metric_filter, start, end)

        # Every query has its own (connect, read) timeout, capped by `timeout`.
        with ThreadPoolExecutor(max_workers=len(TRAFFIC_FILTERS)) as pool:
            values = dict(pool.map(read, TRAFFIC_FILTERS.items()))
        return TrafficSample(
            hosting_bytes=int(values["hosting_bytes"]),
            run_internet_bytes=int(values["run_internet_bytes"]),
            run_vcpu_seconds=values["run_vcpu_seconds"],
            run_gib_seconds=values["run_gib_seconds"],
            run_requests=int(values["run_requests"]),
        )


# ---------------------------------------------------------------------------------------------
# Identity and wiring
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Identity:
    """Who the kill switch is. `own_service` is the full name it excludes from enforcement:
    a service with the same id in another region is NOT us and gets closed."""

    project_id: str
    region: str
    service: str

    @property
    def own_service(self) -> str:
        return f"projects/{self.project_id}/locations/{self.region}/services/{self.service}"


def metadata_fetcher(session: HttpSession | None = None, *, tries: int = 3,
                     timeout: tuple[float, float] = (1.0, 2.0),
                     sleep: Callable[[float], None] = time.sleep) -> Callable[[str], str]:
    """`fetch(path)` for the Cloud Run metadata server (`Metadata-Flavor: Google`)."""
    http = session if session is not None else requests.Session()

    def fetch(path: str) -> str:
        last = "no attempt"
        for attempt in range(1, tries + 1):
            try:
                resp = http.request("GET", METADATA_URL + path,
                                    headers={"Metadata-Flavor": "Google"}, timeout=timeout)
                if int(resp.status_code) == 200:
                    return bytes(resp.content or b"").decode("utf-8", errors="replace").strip()
                last = f"HTTP {resp.status_code}"
            except requests.exceptions.RequestException as exc:
                last = type(exc).__name__
            if attempt < tries:
                sleep(0.2 * attempt)
        raise PortError(f"metadata server {path}: {last}")

    return fetch


def resolve_identity(env: Mapping[str, str], fetch: Callable[[str], str]) -> Identity:
    """Project id and region from the metadata server, service id from `K_SERVICE`."""
    service = _checked(_SEGMENT_RE, env.get("K_SERVICE", ""), "K_SERVICE").group(0)
    project = _checked(_SEGMENT_RE, fetch("project/project-id"), "project id").group(0)
    # `projects/<number>/regions/<region>`
    region_raw = fetch("instance/region")
    region = _checked(_SEGMENT_RE, region_raw.rsplit("/", 1)[-1], "region").group(0)
    return Identity(project, region, service)


def authorized_session(pool_size: int = HTTP_POOL_SIZE) -> Any:
    """Session with the runtime service account's credentials (ADC: the metadata server on
    Cloud Run). The connection pool fits the reconciler's parallel calls."""
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    credentials, _ = google.auth.default(scopes=list(SCOPES))
    session = AuthorizedSession(credentials)
    session.mount("https://", requests.adapters.HTTPAdapter(pool_connections=8,
                                                            pool_maxsize=pool_size))
    return session


def build_ports(identity: Identity, bucket: str, session: HttpSession, logger: Logger, *,
                clock: Clock | None = None,
                sleep: Callable[[float], None] = time.sleep) -> Ports:
    """Every port over one shared `HttpClient`."""
    http = HttpClient(session, sleep=sleep)
    run = CloudRun(http, identity.project_id, sleep=sleep, logger=logger)
    return Ports(
        store=GcsStore(http, bucket),
        run=run,
        hosting=FirebaseHosting(http, identity.project_id, logger=logger),
        compute=ComputeEngine(http, identity.project_id, sleep=sleep, logger=logger),
        billing=CloudBilling(http, identity.project_id),
        mirror=LabelMirror(http, run, identity.project_id, identity.own_service),
        clock=clock if clock is not None else SystemClock(),
        logger=logger,
        metrics=CloudMonitoring(session, identity.project_id, sleep=sleep),
    )
