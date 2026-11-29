"""zcd-dispatch: Cloud Scheduler → Secret Manager → GitHub `workflow_dispatch`. Scripted fake
sessions for Google and GitHub, no sockets (`--disable-socket`). The token must never show up
in a log record, an answer or an error."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

import pytest
import requests

from zcd_killswitch import actions
from zcd_killswitch import dispatch as dp
from zcd_killswitch import main as ks_main

from .fakes import ListLogger
from .rest_fakes import FakeResponse, FakeSession, api_error, resp

ROOT = Path(__file__).resolve().parent.parent
PROJECT = "zcd-home-4f2a1c"
TOKEN = "github_pat_11TESTTOKEN0123456789abcdef"
SECRET_PATH = f"/v1/projects/{PROJECT}/secrets/zcd-blog-github-dispatch"
ACCESS_PATH = f"{SECRET_PATH}/versions/latest:access"
DISPATCH_PATH = "/repos/Firsak/blog/actions/workflows/zcd-deploy.yml/dispatches"
ANNOTATIONS = {"zcd-github-repo": "Firsak/blog", "zcd-workflow": "zcd-deploy.yml",
               "zcd-ref": "main", "zcd-token-expires": "2027-02-10"}
BODY = json.dumps({"app": "blog"}).encode()


def secret_meta(annotations: dict[str, str] | None = None) -> FakeResponse:
    return resp(200, {"name": f"projects/100000000042/secrets/zcd-blog-github-dispatch",
                      "labels": {"zcd-project": "blog"},
                      "annotations": ANNOTATIONS if annotations is None else annotations})


def version(token: str = TOKEN, *, raw: str | None = None) -> FakeResponse:
    data = raw if raw is not None else base64.b64encode(token.encode()).decode()
    return resp(200, {"name": f"projects/100000000042/secrets/zcd-blog-github-dispatch/"
                              "versions/3", "payload": {"data": data}})


def google(meta: Any = None, access: Any = None) -> FakeSession:
    return (FakeSession()
            .on("GET", SECRET_PATH, meta if meta is not None else secret_meta())
            .on("GET", ACCESS_PATH, access if access is not None else version()))


def github(*answers: Any) -> FakeSession:
    return FakeSession().on("POST", DISPATCH_PATH, *(answers or (resp(204),)))


def dispatcher(g: FakeSession, gh: FakeSession, logger: ListLogger | None = None
               ) -> tuple[dp.Dispatcher, ListLogger]:
    log = logger if logger is not None else ListLogger()

    def factory() -> dp.Clients:
        return dp.SecretReader(g, PROJECT, sleep=lambda _s: None), dp.GitHub(gh)

    return dp.Dispatcher(factory, log), log


def no_token_anywhere(log: ListLogger, *answers: object) -> None:
    text = json.dumps(log.events, default=str) + json.dumps(answers, default=str)
    assert TOKEN not in text
    assert "Bearer" not in text


def test_a_scheduled_rebuild_is_dispatched_with_the_stored_token() -> None:
    g, gh = google(), github()
    app, log = dispatcher(g, gh)
    answer = app.respond("POST", BODY)
    assert answer == (200, {"result": "dispatched"})
    assert [(c.method, c.path) for c in g.calls] == [("GET", SECRET_PATH), ("GET", ACCESS_PATH)]
    (call,) = gh.calls
    assert call.host == "api.github.com"
    assert call.json == {"ref": "main", "inputs": {"trigger": "schedule"}}
    assert call.headers["Authorization"] == f"Bearer {TOKEN}"
    assert call.headers["Accept"] == "application/vnd.github+json"
    assert call.headers["X-GitHub-Api-Version"] == "2022-11-28"
    assert call.timeout == dp.GITHUB_TIMEOUT
    (event,) = log.events
    assert event["result"] == "dispatched" and event["severity"] == "INFO"
    assert (event["app"], event["repo"], event["ref"]) == ("blog", "Firsak/blog", "main")
    no_token_anywhere(log, answer)


def test_a_dispatch_with_run_details_counts_as_dispatched() -> None:
    app, log = dispatcher(google(), github(resp(200, {"workflow_run_id": 1})))
    assert app.respond("POST", BODY) == (200, {"result": "dispatched"})
    assert log.events[0]["github_status"] == 200


@pytest.mark.parametrize("status", [301, 307])
def test_a_moved_repository_is_refused_with_the_fix(status: int) -> None:
    moved = resp(status, {"message": "Moved Permanently"},
                 headers={"location": "https://api.github.com/repositories/2002/actions"})
    gh = github(moved)
    app, log = dispatcher(google(), gh)
    assert app.respond("POST", BODY) == (200, {"result": "refused"})
    (event,) = log.events
    assert event["reason"] == "repository-moved"
    assert "renamed or moved" in event["hint"]
    assert "zcd ci --set-github-token" in event["hint"]
    assert len(gh.calls) == 1  # never followed: the token would go along
    no_token_anywhere(log)


@pytest.mark.parametrize("status", [401, 403, 404, 422, 400])
def test_github_refusals_are_acknowledged_and_logged_as_errors(status: int) -> None:
    refusal = resp(status, {"message": f"Bad credentials for {TOKEN}"})
    gh = github(refusal)
    app, log = dispatcher(google(), gh)
    answer = app.respond("POST", BODY)
    # Cloud Scheduler retries every non-2xx: a refusal for good must not be retried.
    assert answer == (200, {"result": "refused"})
    (event,) = log.events
    assert event["severity"] == "ERROR" and event["reason"] == "github-refused"
    assert event["http_status"] == status
    assert event["github_message"] == "Bad credentials for <redacted>"
    assert event["hint"]
    assert len(gh.calls) == 1
    no_token_anywhere(log, answer)


@pytest.mark.parametrize("answer", [
    resp(500), resp(502), resp(429),
    resp(403, {"message": "API rate limit exceeded"}, headers={"x-ratelimit-remaining": "0"}),
    resp(403, {"message": "secondary rate limit"}, headers={"retry-after": "60"}),
    requests.exceptions.ConnectTimeout("connect timeout"),
    requests.exceptions.ReadTimeout("read timeout"),
    requests.exceptions.ConnectionError("reset"),
])
def test_transient_github_failures_ask_cloud_scheduler_to_retry(answer: Any) -> None:
    gh = github(answer)
    app, log = dispatcher(google(), gh)
    result = app.respond("POST", BODY)
    assert result == (503, {"result": "retry"})
    # One attempt per request: Cloud Scheduler owns the retries.
    assert len(gh.calls) == 1
    assert log.events[0]["severity"] == "WARNING"
    no_token_anywhere(log, result)


def test_a_missing_secret_or_version_is_a_refusal_with_the_fix() -> None:
    for g in (google(meta=api_error(404, "not found")),
              google(access=api_error(404, "no versions"))):
        gh = github()
        app, log = dispatcher(g, gh)
        assert app.respond("POST", BODY) == (200, {"result": "refused"})
        (event,) = log.events
        assert event["reason"] == "no-token-secret"
        assert "zcd ci --set-github-token" in event["hint"]
        assert gh.calls == []


def test_secret_manager_failures_are_retried_by_cloud_scheduler() -> None:
    for g in (google(meta=api_error(503, "down")), google(meta=api_error(429, "slow down")),
              google(access=requests.exceptions.ReadTimeout("slow"))):
        gh = github()
        app, log = dispatcher(g, gh)
        assert app.respond("POST", BODY) == (503, {"result": "retry"})
        assert gh.calls == []
        assert "reading the token" in log.events[0]["reason"]
        # Two tries per read, never more.
        assert len(g.calls) <= 3


@pytest.mark.parametrize(("answer", "reason", "hint"), [
    (api_error(403, "Permission denied on secret", status_name="PERMISSION_DENIED"),
     "secret-access-denied", "run `zcd ci`"),
    (api_error(400, "Secret Version is in DISABLED state", status_name="FAILED_PRECONDITION"),
     "secret-version-unusable", "`zcd ci`"),
    (api_error(409, "odd"), "secret-refused", "run `zcd ci`"),
])
def test_secret_manager_refusals_are_acknowledged_with_the_fix(
        answer: FakeResponse, reason: str, hint: str) -> None:
    for g in (google(meta=answer), google(access=answer)):
        gh = github()
        app, log = dispatcher(g, gh)
        assert app.respond("POST", BODY) == (200, {"result": "refused"})
        (event,) = log.events
        assert event["severity"] == "ERROR" and event["reason"] == reason
        assert hint in event["hint"]
        assert gh.calls == []
        # A refusal for good is not tried again.
        assert [c.path for c in g.calls].count(g.calls[-1].path) == 1


class Clock:
    """Monotonic seconds that the fake answers move forward."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def timed(clock: Clock, seconds: float, answer: FakeResponse) -> Any:
    def respond(_call: Any) -> FakeResponse:
        clock.now += seconds
        return answer
    return respond


def budget_dispatcher(clock: Clock, g: FakeSession, gh: FakeSession
                      ) -> tuple[dp.Dispatcher, ListLogger]:
    log = ListLogger()

    def factory() -> dp.Clients:
        return dp.SecretReader(g, PROJECT, sleep=lambda _s: None, clock=clock), dp.GitHub(gh)

    return dp.Dispatcher(factory, log, monotonic=clock), log


def test_secret_reads_end_within_their_budget() -> None:
    clock = Clock()
    # Each try takes the whole timeout and fails: the second read never gets two tries.
    slow = timed(clock, 13.0, api_error(503, "down"))
    g = FakeSession().on("GET", SECRET_PATH, slow)
    app, log = budget_dispatcher(clock, g, github())
    assert app.respond("POST", BODY) == (503, {"result": "retry"})
    assert len(g.calls) == 2
    # Every try's timeout ends by the deadline.
    for call in g.calls:
        assert call.timeout[1] <= dp.SECRET_TIMEOUT[1]
    clock = Clock()
    g = (FakeSession()
         .on("GET", SECRET_PATH, timed(clock, 30.0, secret_meta()))
         .on("GET", ACCESS_PATH, version()))
    app, log = budget_dispatcher(clock, g, github())
    assert app.respond("POST", BODY) == (200, {"result": "dispatched"})
    # 5 s were left for the token read: its timeout was cut to them.
    assert g.calls[1].timeout == (3.0, 5.0)
    clock = Clock()
    g = (FakeSession()
         .on("GET", SECRET_PATH, timed(clock, 34.5, secret_meta()))
         .on("GET", ACCESS_PATH, version()))
    gh = github()
    app, log = budget_dispatcher(clock, g, gh)
    assert app.respond("POST", BODY) == (503, {"result": "retry"})
    assert [c.path for c in g.calls] == [SECRET_PATH]
    assert "used up" in log.events[0]["reason"]
    assert gh.calls == []


def test_github_is_not_called_without_time_for_its_answer() -> None:
    clock = Clock()
    g = (FakeSession()
         .on("GET", SECRET_PATH, timed(clock, 20.0, secret_meta()))
         .on("GET", ACCESS_PATH, timed(clock, 14.0, version())))
    gh = github()
    app, log = budget_dispatcher(clock, g, gh)
    # 34 s spent: 21 s left of the 55 s budget, enough for GitHub's 20 s.
    assert app.respond("POST", BODY) == (200, {"result": "dispatched"})
    assert len(gh.calls) == 1

    # A slow start (metadata server, credentials) counts against the same budget: 35.5 s
    # spent leaves 19.5 s, too little for GitHub's answer.
    clock = Clock()

    def factory() -> dp.Clients:
        clock.now += 20.0
        return dp.SecretReader(g2, PROJECT, sleep=lambda _s: None, clock=clock), dp.GitHub(gh2)

    g2 = (FakeSession()
          .on("GET", SECRET_PATH, timed(clock, 10.0, secret_meta()))
          .on("GET", ACCESS_PATH, timed(clock, 5.5, version())))
    gh2 = github()
    log = ListLogger()
    app2 = dp.Dispatcher(factory, log, monotonic=clock)
    assert app2.respond("POST", BODY) == (503, {"result": "retry"})
    assert gh2.calls == []
    assert "GitHub needs 20 s" in log.events[0]["reason"]
    no_token_anywhere(log)


def test_the_pinned_version_is_read_with_its_repository() -> None:
    pinned = f"{SECRET_PATH}/versions/7:access"
    g = (FakeSession()
         .on("GET", SECRET_PATH, secret_meta({**ANNOTATIONS, "zcd-token-version": "7"}))
         .on("GET", pinned, version()))
    gh = github()
    app, _ = dispatcher(g, gh)
    assert app.respond("POST", BODY) == (200, {"result": "dispatched"})
    assert [c.path for c in g.calls] == [SECRET_PATH, pinned]


@pytest.mark.parametrize("annotations", [
    {},
    {**ANNOTATIONS, "zcd-token-version": "0"},
    {**ANNOTATIONS, "zcd-token-version": "7/../8"},
    {**ANNOTATIONS, "zcd-token-version": 7},
    {**ANNOTATIONS, "zcd-github-repo": "Firsak"},
    {**ANNOTATIONS, "zcd-github-repo": "Firsak/blog/x"},
    {**ANNOTATIONS, "zcd-workflow": "../x.yml"},
    {**ANNOTATIONS, "zcd-workflow": "deploy.sh"},
    {**ANNOTATIONS, "zcd-ref": "main..x"},
    {**ANNOTATIONS, "zcd-ref": "main/"},
    {**ANNOTATIONS, "zcd-ref": "-main"},
])
def test_secrets_without_usable_annotations_are_refused(annotations: dict[str, str]) -> None:
    gh = github()
    app, log = dispatcher(google(meta=secret_meta(annotations)), gh)
    assert app.respond("POST", BODY) == (200, {"result": "refused"})
    assert log.events[0]["reason"] == "bad-annotations"
    assert gh.calls == []


def test_annotations_that_are_not_a_map_are_refused() -> None:
    meta = resp(200, {"name": "x", "annotations": ["zcd-github-repo"]})
    app, log = dispatcher(google(meta=meta), github())
    assert app.respond("POST", BODY) == (200, {"result": "refused"})
    assert log.events[0]["reason"] == "bad-annotations"


@pytest.mark.parametrize("access", [
    version(raw="***not base64***"),
    version(""),
    version("two words"),
    version(raw=base64.b64encode(b"\xff\xfe").decode()),
    resp(200, {"payload": {}}),
    resp(200, {}),
])
def test_a_secret_without_a_token_is_refused(access: FakeResponse) -> None:
    gh = github()
    app, log = dispatcher(google(access=access), gh)
    assert app.respond("POST", BODY) == (200, {"result": "refused"})
    assert log.events[0]["reason"] == "bad-token-secret"
    assert gh.calls == []


def test_the_stored_token_is_trimmed() -> None:
    gh = github()
    app, _ = dispatcher(google(access=version(TOKEN + "\n")), gh)
    assert app.respond("POST", BODY) == (200, {"result": "dispatched"})
    assert gh.calls[0].headers["Authorization"] == f"Bearer {TOKEN}"


@pytest.mark.parametrize("body", [
    b"", b"not json", b"[]", b'{"app": 1}', b'{"app": "Blog"}', b'{"app": "-x"}',
    b'{"name": "blog"}', json.dumps({"app": "a" * 40}).encode(),
    json.dumps({"app": "blog", "pad": "x" * 5000}).encode(), b"\xff",
])
def test_malformed_requests_are_refused_without_reading_anything(body: bytes) -> None:
    g, gh = google(), github()
    app, log = dispatcher(g, gh)
    assert app.respond("POST", body) == (200, {"result": "refused"})
    assert g.calls == [] and gh.calls == []
    assert log.events[0]["reason"] in {"malformed-request", "request-too-large"}


def test_only_post_is_answered() -> None:
    app, log = dispatcher(google(), github())
    assert app.respond("GET", b"") == (405, {"result": "method-not-allowed"})
    assert log.events[0]["method"] == "GET"


def test_a_failed_startup_is_retried_and_rebuilt_on_the_next_request() -> None:
    attempts: list[int] = []
    g, gh = google(), github()

    def factory() -> dp.Clients:
        attempts.append(1)
        if len(attempts) == 1:
            raise actions.PortError("metadata server project/project-id: ConnectTimeout")
        return dp.SecretReader(g, PROJECT, sleep=lambda _s: None), dp.GitHub(gh)

    log = ListLogger()
    app = dp.Dispatcher(factory, log)
    assert app.respond("POST", BODY) == (503, {"result": "retry"})
    assert log.events[0]["reason"].startswith("startup: PortError")
    assert app.respond("POST", BODY) == (200, {"result": "dispatched"})
    assert app.respond("POST", BODY) == (200, {"result": "dispatched"})
    assert len(attempts) == 2


def test_an_unexpected_error_answers_500() -> None:
    class Broken:
        def request(self, *args: object, **kwargs: object) -> Any:
            raise ValueError("bug")

    app, log = dispatcher(google(), Broken())  # type: ignore[arg-type]
    assert app.respond("POST", BODY) == (500, {"result": "error"})
    assert log.events[0]["error"] == "ValueError"


def test_a_failing_log_sink_never_breaks_the_answer() -> None:
    class Exploding:
        def event(self, *args: object, **kwargs: object) -> None:
            raise RuntimeError("log sink down")

    app, _ = dispatcher(google(), github(), Exploding())  # type: ignore[arg-type]
    assert app.respond("POST", BODY) == (200, {"result": "dispatched"})


def test_the_token_never_shows_in_a_target_repr() -> None:
    target = dp.Target("Firsak/blog", "zcd-deploy.yml", "main", TOKEN)
    assert TOKEN not in repr(target)


def test_a_malformed_project_is_refused() -> None:
    with pytest.raises(actions.PortError):
        dp.SecretReader(FakeSession(), "Not/a/project")


def test_build_clients_takes_the_project_from_the_metadata_server() -> None:
    g, gh = google(), github()
    secrets, client = dp.build_clients(fetch_metadata={"project/project-id": PROJECT}.__getitem__,
                                       google_session=lambda: g, github_session=lambda: gh)
    assert secrets.project == PROJECT
    target = secrets.read("blog")
    assert client.dispatch(target) == 204
    # GitHub is called with the plain session, Secret Manager with the Google one.
    assert [c.host for c in g.calls] == ["secretmanager.googleapis.com"] * 2
    assert [c.host for c in gh.calls] == ["api.github.com"]


def test_the_http_function_wraps_the_answer_in_json(monkeypatch: pytest.MonkeyPatch) -> None:
    class Request:
        method = "POST"

        def get_data(self, cache: bool = True) -> bytes:
            return BODY

    app, _ = dispatcher(google(), github())
    monkeypatch.setattr(dp, "_DISPATCHER", app)
    handler: Any = dp.dispatch
    body, status, headers = handler(Request())
    assert (json.loads(body), status) == ({"result": "dispatched"}, 200)
    assert headers == {"Content-Type": "application/json"}


def test_functions_framework_finds_the_dispatch_target_in_main(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The image loads `zcd_killswitch/main.py`; with FUNCTION_TARGET=dispatch it must find
    the dispatch handler there, boot without configuration and answer a POST."""
    import functions_framework

    assert ks_main.dispatch is dp.dispatch
    failing = dp.Dispatcher(lambda: (_ for _ in ()).throw(actions.PortError("no metadata")),
                            ListLogger())
    monkeypatch.setattr(dp, "_DISPATCHER", failing)
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setitem(sys.modules, "main", sys.modules.get("main"))  # restored afterwards
    app = functions_framework.create_app(target="dispatch",
                                         source=str(ROOT / "zcd_killswitch" / "main.py"))
    client = app.test_client()
    posted = client.post("/", data=BODY, content_type="application/json")
    assert posted.status_code == 503
    assert posted.get_json() == {"result": "retry"}
    assert client.get("/").status_code == 405
