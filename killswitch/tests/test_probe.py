"""The Firestore write probe job (`probe.py`): one line per probe, the exit code, the request
shapes, and the configuration it refuses."""

from __future__ import annotations

import re
from typing import Any

import pytest
import requests

from zcd_killswitch import probe
from zcd_killswitch.ports import PortError

from .fakes import FakeClock, ListLogger, ts
from .rest_fakes import FakeSession, api_error, resp

PROJECT = "zcd-my-blog-9b1e2d"
DOC = re.escape(f"/v1/projects/{PROJECT}/databases/(default)/documents/_zcd_probe/run-1")
ENV = {"ZCD_PROBE_RUN_ID": "run-1"}
METADATA = {"project/project-id": PROJECT}


class Sleeps(list[float]):
    def __call__(self, seconds: float) -> None:
        self.append(seconds)


def run(session: FakeSession, env: dict[str, str] | None = None, *,
        logger: ListLogger | None = None, sleeps: Sleeps | None = None,
        monotonic: Any = None) -> tuple[int, ListLogger]:
    log = logger if logger is not None else ListLogger()
    code = probe.run(env if env is not None else ENV, log,
                     fetch_metadata=METADATA.__getitem__, session_factory=lambda: session,
                     clock=FakeClock(ts("2026-12-13T10:00:00Z")),
                     sleep=sleeps if sleeps is not None else Sleeps(),
                     monotonic=monotonic if monotonic is not None else lambda: 0.0)
    return code, log


def denied() -> Any:
    return api_error(403, "Missing or insufficient permissions.",
                     status_name="PERMISSION_DENIED")


def test_a_write_that_works_exits_0() -> None:
    session = FakeSession()
    session.on("PATCH", DOC, resp(200, {"name": "doc"}))
    session.on("DELETE", DOC, resp(200, {}))
    code, log = run(session)
    assert code == 0
    assert [(c.method, c.host) for c in session.calls] == [
        ("PATCH", "firestore.googleapis.com"), ("DELETE", "firestore.googleapis.com")]
    write = session.calls[0]
    assert write.params == {}
    assert write.json == {"fields": {"at": {"timestampValue": "2026-12-13T10:00:00Z"},
                                     "probe": {"stringValue": "_zcd_probe/run-1"}}}
    line = log.find("probe", "written")[0]
    assert (line["probe"], line["deleted"], line["database"]) == (1, True, "(default)")
    assert line["document"] == "_zcd_probe/run-1"
    done = log.find("probe-done", "ok")[0]
    assert (done["count"], done["written"], done["denied"], done["failed"]) == (1, 1, 0, 0)


def test_a_refused_write_exits_1() -> None:
    session = FakeSession()
    session.on("PATCH", DOC, denied())
    code, log = run(session)
    assert code == 1
    assert [c.method for c in session.calls] == ["PATCH"]  # nothing to delete
    assert "403" in log.find("probe", "denied")[0]["error"]
    assert log.find("probe-done", "not-written")[0]["denied"] == 1


@pytest.mark.parametrize("answer", [
    api_error(403, "Cloud Firestore API has not been used", reason="SERVICE_DISABLED",
              status_name="PERMISSION_DENIED"),
    api_error(404, "no database", status_name="NOT_FOUND"),
    api_error(403, "other", status_name="FORBIDDEN"),
    requests.exceptions.ReadTimeout("slow"),
])
def test_anything_else_is_a_failed_probe(answer: Any) -> None:
    session = FakeSession()
    session.on("PATCH", DOC, answer)
    code, log = run(session)
    assert code == 1 and len(log.find("probe", "failed")) == 1
    assert log.find("probe", "failed")[0]["severity"] == "WARNING"


def test_a_series_prints_every_probe_and_keeps_the_interval() -> None:
    session = FakeSession()
    session.on("PATCH", DOC, denied(), denied(), resp(200, {}), resp(200, {}))
    session.on("DELETE", DOC, resp(200, {}))
    clock = iter([0.0, 2.0, 15.0, 15.5, 30.0, 31.0, 45.0, 60.0])
    sleeps = Sleeps()
    code, log = run(session, {**ENV, "ZCD_PROBE_COUNT": "4", "ZCD_PROBE_INTERVAL_S": "15"},
                    sleeps=sleeps, monotonic=lambda: next(clock))
    assert code == 1
    assert [e["result"] for e in log.find("probe")] == ["denied", "denied", "written", "written"]
    assert [e["probe"] for e in log.find("probe")] == [1, 2, 3, 4]
    assert sleeps == [13.0, 14.5, 14.0]
    assert log.find("probe-done")[0]["written"] == 2


def test_a_failed_delete_is_reported_and_tried_again_at_the_end() -> None:
    session = FakeSession()
    session.on("PATCH", DOC, resp(200, {}))
    session.on("DELETE", DOC, api_error(403, "no", status_name="PERMISSION_DENIED"),
               resp(200, {}))
    code, log = run(session)
    assert code == 0
    line = log.find("probe", "written")[0]
    assert line["deleted"] is False and "403" in line["delete_error"]
    assert log.find("probe-cleanup", "deleted")


def test_a_document_left_behind_is_logged() -> None:
    session = FakeSession()
    session.on("PATCH", DOC, resp(200, {}))
    session.on("DELETE", DOC, api_error(403, "no", status_name="PERMISSION_DENIED"))
    code, log = run(session)
    assert code == 0
    assert log.find("probe-cleanup", "error")[0]["severity"] == "WARNING"


def test_a_later_delete_clears_what_an_earlier_one_left() -> None:
    session = FakeSession()
    session.on("PATCH", DOC, resp(200, {}))
    session.on("DELETE", DOC, api_error(403, "no", status_name="PERMISSION_DENIED"),
               resp(200, {}))
    code, log = run(session, {**ENV, "ZCD_PROBE_COUNT": "2", "ZCD_PROBE_INTERVAL_S": "0"})
    assert code == 0
    assert [e["deleted"] for e in log.find("probe")] == [False, True]
    assert log.find("probe-cleanup") == []


def test_settings_from_the_environment() -> None:
    session = FakeSession()
    other = "/v1/projects/zcd-other-123456/databases/app-db/documents/_zcd_probe/exec-7"
    session.on("PATCH", other, resp(200, {}))
    session.on("DELETE", other, resp(200, {}))
    env = {"ZCD_PROBE_DATABASE": "app-db", "CLOUD_RUN_EXECUTION": "exec-7",
           "ZCD_TARGET_PROJECT": "zcd-other-123456"}
    code, _ = run(session, env)
    assert code == 0


def test_a_random_run_id_without_one_given() -> None:
    session = FakeSession()
    session.on("PATCH", r"/v1/projects/.+/documents/_zcd_probe/[0-9a-f]{16}", resp(200, {}))
    session.on("DELETE", r"/v1/projects/.+/documents/_zcd_probe/[0-9a-f]{16}", resp(200, {}))
    code, _ = run(session, {})
    assert code == 0


@pytest.mark.parametrize("env", [
    {"ZCD_PROBE_DATABASE": "Bad_DB"},
    {"ZCD_PROBE_DATABASE": "../x"},
    {"ZCD_PROBE_RUN_ID": "a/b"},
    {"ZCD_PROBE_COUNT": "0"},
    {"ZCD_PROBE_COUNT": "121"},
    {"ZCD_PROBE_COUNT": "many"},
    {"ZCD_PROBE_INTERVAL_S": "-1"},
    {"ZCD_TARGET_PROJECT": "Bad/Project"},
])
def test_a_bad_configuration_exits_1_without_a_call(env: dict[str, str]) -> None:
    session = FakeSession()
    code, log = run(session, env)
    assert code == 1 and session.calls == []
    assert log.find("probe-setup", "error")[0]["severity"] == "ERROR"


def test_no_metadata_or_no_credentials_exits_1() -> None:
    log = ListLogger()

    def no_metadata(path: str) -> str:
        raise PortError("metadata server project/project-id: HTTP 500")

    assert probe.run(ENV, log, fetch_metadata=no_metadata) == 1
    assert "metadata" in log.find("probe-setup")[0]["error"]

    def no_credentials() -> Any:
        raise RuntimeError("no default credentials")

    assert probe.run(ENV, log, fetch_metadata=METADATA.__getitem__,
                     session_factory=no_credentials) == 1
    assert "no default credentials" in log.find("probe-setup")[1]["error"]


def test_main_reads_the_process_environment(monkeypatch: pytest.MonkeyPatch,
                                            capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("ZCD_PROBE_COUNT", "0")
    assert probe.main() == 1
    assert '"action": "probe-setup"' in capsys.readouterr().out
