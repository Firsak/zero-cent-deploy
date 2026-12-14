"""Firestore write probe, run as a Cloud Run job under an app's runtime service account.

Maintenance mode of a Firestore app swaps the role of that account (`datastore.user` for
`datastore.viewer` and back). Google applies such a change gradually and it flickers, so zcd
judges from a series of write probes when it has arrived. The job runs in the project of the
account and its database, from the kill switch image with the arguments
`python -m zcd_killswitch.probe` (the image has no entrypoint, so the arguments replace the
HTTP server's command).

Each probe writes the document `_zcd_probe/<run-id>` and deletes it again, and prints one JSON
line (Cloud Logging structured logging):

    {"action": "probe", "result": "written", "probe": 1, "at": "...", "database": "(default)",
     "document": "_zcd_probe/<run-id>", "deleted": true, ...}

`result` is `written` (the write was accepted; `deleted` says whether the delete was too),
`denied` (`PERMISSION_DENIED`: what a read-only database answers) or `failed` (anything else,
with `error`). A last line, action `probe-done`, counts them. The exit code is 0 when every
probe wrote and 1 otherwise, including a configuration error; a caller that waits for refusals
reads the lines, not the code.

Environment: `ZCD_PROBE_DATABASE` (default `(default)`), `ZCD_PROBE_COUNT` (probes, default 1,
at most `MAX_COUNT`), `ZCD_PROBE_INTERVAL_S` (seconds from the start of one probe to the next,
default 15), `ZCD_PROBE_RUN_ID` (else `CLOUD_RUN_EXECUTION`, which Cloud Run jobs set, else a
random one). The project is the metadata server's; `ZCD_TARGET_PROJECT` overrides it. Calls go
without `x-goog-user-project`, like every kill switch call (`actions.authorized_session`).
"""

from __future__ import annotations

import os
import re
import secrets
import time
from collections.abc import Callable, Mapping

from . import actions
from . import state as st
from .ports import Clock, JsonLogger, Logger, PortError, SystemClock

FIRESTORE_API = "https://firestore.googleapis.com/v1/"
COLLECTION = "_zcd_probe"
DEFAULT_DATABASE = "(default)"
DEFAULT_INTERVAL_S = 15.0
MAX_COUNT = 120  # 30 minutes at the default interval; zcd stops waiting after 15
MAX_INTERVAL_S = 300.0

DATABASE_ENV = "ZCD_PROBE_DATABASE"
COUNT_ENV = "ZCD_PROBE_COUNT"
INTERVAL_ENV = "ZCD_PROBE_INTERVAL_S"
RUN_ID_ENV = "ZCD_PROBE_RUN_ID"
EXECUTION_ENV = "CLOUD_RUN_EXECUTION"

WRITTEN = "written"
DENIED = "denied"
FAILED = "failed"

# Firestore database IDs: `(default)`, or 4-63 characters of lower-case letters, digits and
# hyphens, starting with a letter and not ending with a hyphen.
_DATABASE_RE = re.compile(r"\(default\)|[a-z][a-z0-9-]{2,61}[a-z0-9]")
_RUN_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,100}")
_PROJECT_RE = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")


class ProbeConfigError(Exception):
    """The environment does not describe a probe."""


def _setting(env: Mapping[str, str], key: str, pattern: re.Pattern[str],
             default: str | None) -> str:
    value = env.get(key) or default
    if value is None or not pattern.fullmatch(value):
        raise ProbeConfigError(f"{key} is not valid: {value!r}")
    return value


def _number(env: Mapping[str, str], key: str, default: float, low: float, high: float) -> float:
    raw = env.get(key)
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ProbeConfigError(f"{key} is not a number: {raw!r}") from exc
    if not low <= value <= high:
        raise ProbeConfigError(f"{key} must be between {low:g} and {high:g}, got {raw!r}")
    return value


class FirestoreProbe:
    """Writes and deletes one document over the Firestore REST API (v1)."""

    def __init__(self, http: actions.HttpClient, project: str, database: str,
                 run_id: str) -> None:
        self.http = http
        self.document = f"{COLLECTION}/{run_id}"
        self.url = f"{FIRESTORE_API}projects/{project}/databases/{database}/documents/" \
            f"{self.document}"

    def write(self, at: str) -> None:
        """Creates or replaces the document (`PATCH` without a mask); `PortError` if refused."""
        self.http.json("PATCH", self.url, json={"fields": {
            "at": {"timestampValue": at},
            "probe": {"stringValue": self.document},
        }})

    def delete(self) -> None:
        self.http.request("DELETE", self.url)


def classify(exc: PortError) -> str:
    """`denied` for `PERMISSION_DENIED` (a read-only database), `failed` for anything else,
    including a disabled API (which also answers 403)."""
    if isinstance(exc, actions.ApiError) and exc.status == 403 \
            and "PERMISSION_DENIED" in exc.reasons and not exc.service_disabled:
        return DENIED
    return FAILED


def run(env: Mapping[str, str], logger: Logger, *,
        fetch_metadata: Callable[[str], str] | None = None,
        session_factory: Callable[[], actions.HttpSession] | None = None,
        clock: Clock | None = None,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic) -> int:
    """Runs the probes; the exit code (0 when every probe wrote)."""
    clock = clock if clock is not None else SystemClock()
    try:
        database = _setting(env, DATABASE_ENV, _DATABASE_RE, DEFAULT_DATABASE)
        count = int(_number(env, COUNT_ENV, 1, 1, MAX_COUNT))
        interval = _number(env, INTERVAL_ENV, DEFAULT_INTERVAL_S, 0, MAX_INTERVAL_S)
        run_id = _setting(env, RUN_ID_ENV, _RUN_ID_RE,
                          env.get(EXECUTION_ENV) or secrets.token_hex(8))
        target = env.get(actions.TARGET_PROJECT_ENV)
        if not target:
            target = (fetch_metadata or actions.metadata_fetcher())("project/project-id")
        project = _setting({"project": target}, "project", _PROJECT_RE, None)
        session = (session_factory or actions.authorized_session)()
    except (ProbeConfigError, PortError) as exc:
        logger.event("probe-setup", "error", severity="ERROR", error=str(exc))
        return 1
    except Exception as exc:  # noqa: BLE001 - no credentials: report it, never a traceback
        logger.event("probe-setup", "error", severity="ERROR", error=repr(exc)[:500])
        return 1
    probe = FirestoreProbe(actions.HttpClient(session, sleep=sleep), project, database, run_id)
    counts = {WRITTEN: 0, DENIED: 0, FAILED: 0}
    left = False  # the document of a write whose delete failed may still exist
    for n in range(1, count + 1):
        started = monotonic()
        at = st.format_ts(clock.now())
        fields: dict[str, object] = {"probe": n, "at": at, "database": database,
                                     "document": probe.document}
        try:
            probe.write(at)
        except PortError as exc:
            result = classify(exc)
            fields["error"] = str(exc)
        else:
            result = WRITTEN
            try:
                probe.delete()
                left = False
            except PortError as exc:
                left = True
                fields["delete_error"] = str(exc)
            fields["deleted"] = not left
        counts[result] += 1
        logger.event("probe", result, severity="WARNING" if result == FAILED else "INFO",
                     **fields)
        if n < count:
            sleep(max(0.0, interval - (monotonic() - started)))
    if left:
        try:
            probe.delete()
            logger.event("probe-cleanup", "deleted", document=probe.document)
        except PortError as exc:
            logger.event("probe-cleanup", "error", severity="WARNING", document=probe.document,
                         error=str(exc))
    ok = counts[WRITTEN] == count
    logger.event("probe-done", "ok" if ok else "not-written",
                 severity="INFO" if ok else "WARNING", count=count, **counts)
    return 0 if ok else 1


def main() -> int:
    return run(os.environ, JsonLogger())


if __name__ == "__main__":  # pragma: no cover - the job's entry point
    raise SystemExit(main())
