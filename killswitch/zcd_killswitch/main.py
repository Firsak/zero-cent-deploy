"""HTTP entry point of the kill switch: functions-framework target `handle`.

The image runs `functions-framework` with `FUNCTION_TARGET=handle` and
`FUNCTION_SOURCE=zcd_killswitch/main.py` from its environment; the dispatch service of scheduled
rebuilds runs the same image with `FUNCTION_TARGET=dispatch` (`zcd_killswitch/dispatch.py`,
re-exported here because functions-framework looks the target up in this file). The file
lives inside the package because `zcd init` builds the image only from the sources embedded in
the zcd binary (`crates/zcd-core/build.rs`: `Dockerfile`, `requirements.txt`,
`zcd_killswitch/*.py`). functions-framework loads it as a top-level module, so every import here is
absolute (`PYTHONPATH=/app` in the image).

Pub/Sub pushes each budget notification here with an OIDC token from `zcd-ks-push@`, and with
`zcd init --fast-alerts` also the incident notifications of zcd's alert policy (same topic; told
apart by payload, `reconcile.parse_push`). The service is private (no `allUsers` invoker), so
Cloud Run verifies the token before the request arrives; the code does not. The HTTP status is
the whole contract with Pub/Sub:

- 200: `ok`; `refused` (some closing action was refused for good: the resource is gone, or a
  service runs as a runtime SA that is not zcd's, so the kill switch may not act as it; or a
  listing has been refused with 400/403/404 for 30 min in a row; ALERT logs name each one,
  redelivery would not change the answer); or `rejected` (malformed message, logged and sampled
  to `rejected/`) → ack;
- 405: not a POST (Pub/Sub never sends one);
- 500: `partial` (an action, listing, mirror or unlink failed transiently, including a 400/403
  that is not a refusal for good, e.g. actAs on `zcd-run@` not effective yet, and a refused
  listing during its first 30 min) or an unexpected error → redelivery;
- 503: state unreadable or not writable, CAS attempts exhausted, the per-message deadline passed,
  or the runtime could not be built (no bucket configured, no metadata server, no credentials) →
  redelivery.

Configuration: `ZCD_STATE_BUCKET` (`STATE_BUCKET` is accepted too) and `K_SERVICE` (set by Cloud
Run); project id and region come from the metadata server. The guard of a graduated app runs in
another project and sets `ZCD_TARGET_PROJECT` to the paid project it guards (and
`ZCD_STATE_BUCKET` to that project's bucket): every port acts there, the identity it excludes
itself by stays its own. Nothing is read at import time, so the container always boots; the
runtime is built on the first request and rebuilt after a failure.

The same image runs the Firestore write probe as a Cloud Run job (`zcd_killswitch/probe.py`).
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

import functions_framework

from zcd_killswitch import actions
from zcd_killswitch.dispatch import dispatch  # noqa: F401 - target of zcd-dispatch
from zcd_killswitch.ports import Clock, JsonLogger, Logger
from zcd_killswitch.reconcile import Config, Reconciler, message_severity

BUCKET_ENV_VARS = ("ZCD_STATE_BUCKET", "STATE_BUCKET")
_STATUSES = (200, 500, 503)


class ConfigError(Exception):
    """The environment does not describe a usable kill switch."""


def build_reconciler(env: Mapping[str, str], logger: Logger, *,
                     fetch_metadata: Callable[[str], str] | None = None,
                     session_factory: Callable[[], actions.HttpSession] | None = None,
                     clock: Clock | None = None,
                     sleep: Callable[[float], None] = time.sleep) -> Reconciler:
    """Ports from the environment, the metadata server and the runtime credentials."""
    bucket = next((env[k] for k in BUCKET_ENV_VARS if env.get(k)), None)
    if bucket is None:
        raise ConfigError(f"{BUCKET_ENV_VARS[0]} is not set")
    identity = actions.resolve_identity(env, fetch_metadata or actions.metadata_fetcher())
    session = (session_factory or actions.authorized_session)()
    ports = actions.build_ports(identity, bucket, session, logger, clock=clock, sleep=sleep)
    return Reconciler(ports, Config(identity.target, identity.own_service))


class App:
    """Maps one HTTP request to one reconcile. Requests are serialized (the service runs with
    max-instances 1 and concurrency 1 anyway); the reconciler is kept between requests because
    it remembers the hour of the last `rejected/` sample."""

    def __init__(self, factory: Callable[[], Reconciler], logger: Logger, *,
                 monotonic: Callable[[], float] = time.monotonic) -> None:
        self._factory = factory
        self._logger = logger
        self._monotonic = monotonic
        self._reconciler: Reconciler | None = None
        self._lock = threading.Lock()

    def respond(self, method: str, body: bytes) -> tuple[int, dict[str, Any]]:
        started = self._monotonic()
        if method != "POST":
            return self._done(405, "method-not-allowed", started, severity="WARNING",
                              method=method)
        with self._lock:
            if self._reconciler is None:
                try:
                    self._reconciler = self._factory()
                except Exception as exc:  # noqa: BLE001 - answer 503, never crash
                    return self._done(503, "unavailable", started, severity="ERROR",
                                      error=f"startup: {exc!r}"[:500])
            try:
                outcome = self._reconciler.handle(body)
            except Exception as exc:  # noqa: BLE001 - handle() never raises; belt and braces
                return self._done(500, "error", started, severity="ERROR", error=repr(exc))
        status = outcome.status if outcome.status in _STATUSES else 500
        return self._done(status, outcome.result, started,
                          severity=message_severity(status, outcome.result),
                          message_id=outcome.message_id, trip_level=outcome.trip_level)

    def _done(self, status: int, result: str, started: float, *, severity: str = "INFO",
              **fields: object) -> tuple[int, dict[str, Any]]:
        latency_ms = int((self._monotonic() - started) * 1000)
        try:
            self._logger.event("http", result, severity=severity, http_status=status,
                               latency_ms=latency_ms,
                               **{k: v for k, v in fields.items() if v is not None})
        except Exception:  # noqa: BLE001, S110 - logging must never break the answer
            pass
        return status, {"result": result}


_LOGGER = JsonLogger()
_APP = App(lambda: build_reconciler(os.environ, _LOGGER), _LOGGER)


@functions_framework.http
def handle(request: Any) -> tuple[str, int, dict[str, str]]:
    """Pub/Sub push endpoint."""
    status, payload = _APP.respond(str(request.method), request.get_data(cache=False))
    return json.dumps(payload), status, {"Content-Type": "application/json"}
