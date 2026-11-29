"""The access token of the kill switch never reaches its logs.

The production session (`google.auth.transport.requests.AuthorizedSession`) adds the bearer
token; beneath it, an in-memory Google (`FakeGoogle`) answers, except where a scenario makes the
answer echo the request's `Authorization` header back (a proxy page, a misbehaving server, a
transport error that quotes the request). The kill switch then handles a budget message at 100 %
through the real HTTP entry point, the real reconciler and the real REST adapters, and the JSON
log lines it writes must not contain the token. No sockets (`--disable-socket`)."""

from __future__ import annotations

import io
import json
import logging
import re
from collections.abc import Callable
from typing import Any

import pytest
import requests
from google.auth.transport.requests import AuthorizedSession
from google.oauth2.credentials import Credentials

from zcd_killswitch import actions
from zcd_killswitch import main as ks_main
from zcd_killswitch.ports import JsonLogger
from zcd_killswitch.reconcile import Reconciler

from .fakes import FakeClock, push, ts
from .rest_fakes import FakeGoogle, FakeResponse, api_error, resp
from .test_runtime import ENV, METADATA, google_world

TOKEN = "ya29.LEAKMARKER-kill-switch-access-token"

# (method, path regex) of the calls that answer with an echo, or None for every call.
Target = tuple[str, str] | None


class _Intercept(requests.Session):
    """Sits between `AuthorizedSession` and `requests.Session` in the MRO: receives each request
    with the headers the credentials added, and answers it without a socket."""

    google: FakeGoogle
    answer: Callable[[str, str, dict[str, str]], FakeResponse | None]
    authorizations: list[str]

    def request(self, method: str, url: str, **kw: Any) -> Any:  # type: ignore[override]
        headers = dict(kw.get("headers") or {})
        authorization = next((v for k, v in headers.items() if k.lower() == "authorization"), "")
        self.authorizations.append(authorization)
        fake = self.answer(method, url, headers)
        if fake is None:
            fake = self.google.request(method, url, **kw)
        real = requests.Response()
        real.status_code = fake.status_code
        real._content = fake.content
        real.headers.update(fake.headers)
        real.url = url
        return real


class LeakSession(AuthorizedSession, _Intercept):
    pass


def session(google: FakeGoogle,
            answer: Callable[[str, str, dict[str, str]], FakeResponse | None]) -> LeakSession:
    s = LeakSession(Credentials(token=TOKEN))
    s.google, s.answer, s.authorizations = google, answer, []
    return s


def echo_json(status: int) -> Callable[[str], FakeResponse]:
    return lambda auth: api_error(status, f"request had `{auth}`", reason=f"X{auth}")


def echo_page(status: int) -> Callable[[str], FakeResponse]:
    return lambda auth: resp(status, content=f"<pre>Authorization: {auth}</pre>".encode())


def echo_operation(auth: str) -> FakeResponse:
    # A 2xx answer: a finished long-running operation whose error quotes the header.
    return resp(200, {"name": f"projects/p/locations/r/operations/{auth}", "done": True,
                      "error": {"code": 7, "message": f"denied for `{auth}`"}})


def echo_service_name(auth: str) -> FakeResponse:
    # A 2xx listing whose service name is malformed: the refusal quotes the name.
    return resp(200, {"services": [{"name": f"projects/p/locations/r/services/{auth}",
                                    "ingress": "INGRESS_TRAFFIC_ALL"}]})


def echo_state(auth: str) -> FakeResponse:
    # A 2xx media download of the state object whose text quotes the header: the state is
    # rejected, and the rejection may quote what it read.
    return resp(200, content=f'{{"schema": "{auth}"}}'.encode(),
                headers={"x-goog-generation": "7"})


def echo_raise(auth: str) -> FakeResponse:
    raise requests.exceptions.ConnectionError(f"proxy refused a request with {auth}")


def answer_on(target: Target, make: Callable[[str], FakeResponse]) \
        -> Callable[[str, str, dict[str, str]], FakeResponse | None]:
    def answer(method: str, url: str, headers: dict[str, str]) -> FakeResponse | None:
        if target is not None:
            want_method, path = target
            if method != want_method or not re.search(path, url):
                return None
        auth = next((v for k, v in headers.items() if k.lower() == "authorization"), "")
        return make(auth)
    return answer


SCENARIOS: list[tuple[str, Target, Callable[[str], FakeResponse]]] = [
    ("state read, JSON 500", ("GET", r"/storage/v1/b/"), echo_json(500)),
    ("state read, proxy page 502", ("GET", r"/storage/v1/b/"), echo_page(502)),
    ("state write, JSON 403", ("POST", r"/upload/storage/"), echo_json(403)),
    ("service list, JSON 403", ("GET", r"/locations/-/services"), echo_json(403)),
    ("service list, proxy page 503", ("GET", r"/locations/-/services"), echo_page(503)),
    ("ingress patch, JSON 400", ("PATCH", r"/services/"), echo_json(400)),
    ("ingress patch, transport error", ("PATCH", r"/services/"), echo_raise),
    ("ingress patch, failed operation", ("PATCH", r"/services/"), echo_operation),
    ("service list, malformed name", ("GET", r"/locations/-/services"), echo_service_name),
    ("hosting release, JSON 500", ("POST", r"/releases"), echo_json(500)),
    ("vm list, proxy page 500", ("GET", r"/aggregated/instances"), echo_page(500)),
    ("billing read, JSON 403", ("GET", r"/billingInfo"), echo_json(403)),
    ("billing unlink, JSON 403", ("PUT", r"/billingInfo"), echo_json(403)),
    ("every call, transport error", None, echo_raise),
]


def run(google: FakeGoogle, s: LeakSession) -> tuple[int, str]:
    out = io.StringIO()
    logger = JsonLogger(out)

    def factory() -> Reconciler:
        return ks_main.build_reconciler(ENV, logger, fetch_metadata=METADATA.__getitem__,
                                        session_factory=lambda: s,
                                        clock=FakeClock(ts("2026-11-20T10:00:00Z")),
                                        sleep=lambda _: None)

    status, _ = ks_main.App(factory, logger).respond("POST", push("1.05"))
    return status, out.getvalue()


@pytest.mark.parametrize(("name", "target", "make"), SCENARIOS, ids=[s[0] for s in SCENARIOS])
def test_echoed_tokens_never_reach_the_logs(name: str, target: Target,
                                            make: Callable[[str], FakeResponse],
                                            caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    google = google_world()
    s = session(google, answer_on(target, make))
    status, logs = run(google, s)

    # Not vacuous: the token was sent, and an echo of it reached the log, redacted.
    assert f"Bearer {TOKEN}" in s.authorizations
    assert "<redacted>" in logs, f"{name}: no echo reached the logs:\n{logs}"
    assert TOKEN not in logs, f"{name}: token in the logs:\n{logs}"
    assert TOKEN not in caplog.text
    assert "LEAKMARKER" not in logs + caplog.text
    for line in logs.splitlines():
        json.loads(line)  # every record stays one JSON object
    assert status in (200, 500, 503)


def test_a_401_with_a_failed_refresh_logs_no_token(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    google = google_world()
    # Credentials without a refresh token: google-auth's refresh after the 401 fails.
    s = session(google, answer_on(("GET", r"/storage/v1/b/"), echo_json(401)))
    status, logs = run(google, s)
    assert f"Bearer {TOKEN}" in s.authorizations
    assert status == 503
    assert "credentials" in logs, logs
    assert TOKEN not in logs + caplog.text


def test_a_trip_without_errors_logs_no_token(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    google = google_world()
    s = session(google, lambda method, url, headers: None)
    status, logs = run(google, s)
    assert status == 200, logs
    assert google.billing["billingEnabled"] is False
    assert all(a == f"Bearer {TOKEN}" for a in s.authorizations) and s.authorizations
    assert TOKEN not in logs + caplog.text


def test_a_state_download_that_echoes_the_token_is_redacted() -> None:
    # The state object's bytes reach the state parser, whose errors may quote them.
    google = google_world()
    s = session(google, answer_on(("GET", r"/storage/v1/b/"), echo_state))
    store = actions.GcsStore(actions.HttpClient(s, sleep=lambda _: None), "zcd-state-1")
    stored = store.read("killswitch/state.json")
    assert stored is not None
    assert f"Bearer {TOKEN}" in s.authorizations
    assert TOKEN.encode() not in stored.data
    assert b"<redacted>" in stored.data
    assert stored.generation == 7
