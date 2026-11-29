"""The kill switch runtime end to end: HTTP layer (`main.py`) → real reconciler → real REST
adapters → an in-memory Google (`FakeGoogle`). Also the image contract: tzdata, pinned and
hashed requirements, Dockerfile. No sockets (`--disable-socket`)."""

from __future__ import annotations

import io
import json
import re
import sys
import zoneinfo
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from zcd_killswitch import main as ks_main
from zcd_killswitch import state as st
from zcd_killswitch.ports import JsonLogger
from zcd_killswitch.reconcile import Reconciler

from .fakes import NOV, FakeClock, ListLogger, envelope, push, svc, ts
from .rest_fakes import BILLING, BUCKET, OWN, PROJECT, REGION, FakeGoogle

ROOT = Path(__file__).resolve().parent.parent
SVC_A = svc("my-blog")
SVC_B = svc("prompt-injection")
SVC_LB = svc("notes-api", "us-central1")
SVC_PRIVATE = svc("private-worker", "us-central1")
# Same id as the kill switch, another region: NOT the kill switch, must be closed.
SVC_TWIN = svc("zcd-killswitch", "europe-west1")
VM = ("us-central1-a", "pg-micro")
CONFIG = {"rewrites": [{"glob": "/my-blog/**",
                        "run": {"region": "europe-west1", "serviceId": "my-blog"}}]}
ENV = {"ZCD_STATE_BUCKET": BUCKET, "K_SERVICE": "zcd-killswitch"}
METADATA = {"project/project-id": PROJECT,
            "instance/region": f"projects/123456789012/regions/{REGION}"}


def google_world(*, hard_stop: str = "on", with_state: bool = True) -> FakeGoogle:
    g = FakeGoogle()
    g.add_service(SVC_A, st.INGRESS_ALL, {"zcd-project": "my-blog"})
    g.add_service(SVC_B, st.INGRESS_ALL)
    g.add_service(SVC_LB, st.INGRESS_INTERNAL_LB)
    g.add_service(SVC_PRIVATE, st.INGRESS_INTERNAL)
    g.add_service(SVC_TWIN, st.INGRESS_ALL)
    g.add_site("zcd-home", "v1", CONFIG)
    g.instances[VM] = "RUNNING"
    g.project_labels[st.LABEL_HARD_STOP] = hard_stop
    if with_state:
        fresh = st.fresh_state(PROJECT, hard_stop=hard_stop, consented_by="owner@example.com",
                               consented_at="2026-11-07T10:00:00Z")
        g.put_object(st.STATE_OBJECT, st.dumps(fresh))
    return g


def app_for(g: FakeGoogle, logger: Any | None = None) -> ks_main.App:
    log = logger if logger is not None else ListLogger()

    def factory() -> Reconciler:
        return ks_main.build_reconciler(ENV, log, fetch_metadata=METADATA.__getitem__,
                                        session_factory=lambda: g,
                                        clock=FakeClock(ts("2026-11-20T10:00:00Z")),
                                        sleep=lambda s: None)

    return ks_main.App(factory, log)


def state_of(g: FakeGoogle) -> st.KillSwitchState:
    return st.loads(g.objects[st.STATE_OBJECT][0])


def patches(g: FakeGoogle, mask: str) -> list[tuple[str, Any]]:
    return [(c.path.removeprefix("/v2/"), c.json) for c in g.calls
            if c.method == "PATCH" and c.params.get("updateMask") == mask]


# ---------------------------------------------------------------------------------------------
# End to end
# ---------------------------------------------------------------------------------------------


def test_trip_at_100_closes_everything_and_unlinks_last() -> None:
    g = google_world()
    status, body = app_for(g).respond("POST", push("1.05"))
    assert (status, body) == (200, {"result": "ok"})

    # Every open service is closed, including the same-id twin in another region; the kill
    # switch itself and already-internal services are never patched.
    assert {name for name, _ in patches(g, "ingress")} == {SVC_A, SVC_B, SVC_LB, SVC_TWIN}
    assert all(svc["ingress"] == st.INGRESS_INTERNAL for svc in g.services.values())
    assert g.services[OWN]["labels"][st.LABEL_KS_LEVEL] == "100"
    # Soft mirror merged into the existing labels (read-modify-write).
    assert g.services[SVC_A]["labels"] == {"zcd-project": "my-blog",
                                           st.LABEL_PREV_INGRESS: "all"}
    assert g.services[SVC_LB]["labels"][st.LABEL_PREV_INGRESS] == \
        "internal-and-cloud-load-balancing"
    assert g.releases["zcd-home"][0]["type"] == "SITE_DISABLE"
    assert g.instances[VM] == "TERMINATED"
    assert g.billing["billingEnabled"] is False

    calls = g.mutations()
    unlink = calls.index(("PUT", f"/v1/projects/{PROJECT}/billingInfo"))
    mirror = calls.index(("PATCH", f"/v2/{OWN}"))
    closes = [i for i, (m, p) in enumerate(calls)
              if (m == "PATCH" and p != f"/v2/{OWN}")
              or p.endswith(("/stop", "/releases"))]
    assert mirror < min(closes) and max(closes) < unlink

    s = state_of(g)
    assert s.trip_level == 100 and s.intent is not None
    assert s.intent.status == st.STATUS_DONE
    assert s.intent.billing_account == BILLING
    assert s.intent.services == {SVC_A: st.INGRESS_ALL, SVC_B: st.INGRESS_ALL,
                                 SVC_LB: st.INGRESS_INTERNAL_LB, SVC_TWIN: st.INGRESS_ALL}
    assert s.intent.sites["zcd-home"].prior_version == "sites/zcd-home/versions/v1"
    assert s.intent.sites["zcd-home"].config_json == CONFIG
    assert s.intent.vms == [f"projects/{PROJECT}/zones/us-central1-a/instances/pg-micro"]
    assert st.history_object_name(NOV) in g.objects

    # Redelivery of the same message: nothing left to do, nothing written.
    before = len(g.mutations())
    assert app_for(g).respond("POST", push("1.05"))[0] == 200
    assert g.mutations()[before:] == []


def test_trip_at_50_closes_without_unlinking() -> None:
    g = google_world()
    assert app_for(g).respond("POST", push("0.6"))[0] == 200
    assert g.services[SVC_A]["ingress"] == st.INGRESS_INTERNAL
    assert g.billing["billingEnabled"] is True
    assert state_of(g).trip_level == 50


def test_missing_state_is_rebuilt_from_labels() -> None:
    g = google_world(with_state=False)
    status, _ = app_for(g).respond("POST", push("0.1"))
    assert status == 200
    s = state_of(g)
    assert s.rebuilt and s.trip_level == 0 and s.hard_stop.mode == "on"


def test_state_read_failure_answers_503_and_touches_nothing() -> None:
    g = google_world()
    g.fail("GET", rf"/storage/v1/b/{BUCKET}/o/.*", 500)
    status, body = app_for(g).respond("POST", push("1.05"))
    assert (status, body) == (503, {"result": "retry"})
    assert g.mutations() == []


def test_failed_close_answers_500_then_redelivery_finishes() -> None:
    g = google_world()
    g.fail("PATCH", f"/v2/{SVC_B}", 500)
    app = app_for(g)
    assert app.respond("POST", push("0.6", message_id="m-1")) == (500, {"result": "partial"})
    assert g.services[SVC_A]["ingress"] == st.INGRESS_INTERNAL
    assert g.services[SVC_B]["ingress"] == st.INGRESS_ALL
    g.heal()
    assert app.respond("POST", push("0.6", message_id="m-1")) == (200, {"result": "ok"})
    assert g.services[SVC_B]["ingress"] == st.INGRESS_INTERNAL


def test_malformed_envelope_is_acked_and_sampled() -> None:
    g = google_world()
    app = app_for(g)
    assert app.respond("POST", b"{not json") == (200, {"result": "rejected"})
    assert app.respond("POST", envelope(b"\xff\xfe")) == (200, {"result": "rejected"})
    rejected = [n for n in g.objects if n.startswith(st.REJECTED_PREFIX)]
    assert len(rejected) == 1  # at most one sample per hour


def test_compute_api_disabled_means_no_vms() -> None:
    g = google_world()
    g.fail("GET", rf"/compute/v1/projects/{PROJECT}/aggregated/instances", 403,
           reason="SERVICE_DISABLED")
    assert app_for(g).respond("POST", push("0.6")) == (200, {"result": "ok"})
    assert g.services[SVC_A]["ingress"] == st.INGRESS_INTERNAL


def test_compute_permission_denied_still_closes_the_rest() -> None:
    g = google_world()
    g.fail("GET", rf"/compute/v1/projects/{PROJECT}/aggregated/instances", 403)
    # A plain 403 is a real permission problem: reported (500), services still closed.
    assert app_for(g).respond("POST", push("0.6")) == (500, {"result": "partial"})
    assert g.services[SVC_A]["ingress"] == st.INGRESS_INTERNAL


def test_refused_patch_is_an_alert_and_the_message_is_acked() -> None:
    """Through the real adapters: a service on a runtime SA the kill switch may not act
    as answers 403 to its patch. The others close, the answer is 200, an ALERT names the SA."""
    g = google_world()
    foreign_sa = "123456789012-compute@developer.gserviceaccount.com"
    g.services[SVC_B]["template"] = {"serviceAccount": foreign_sa}
    g.fail("PATCH", f"/v2/{SVC_B}", 403, reason="IAM_PERMISSION_DENIED")
    logger = ListLogger()
    assert app_for(g, logger).respond("POST", push("0.6")) == (200, {"result": "refused"})
    assert g.services[SVC_A]["ingress"] == st.INGRESS_INTERNAL
    assert g.services[SVC_B]["ingress"] == st.INGRESS_ALL
    alert = logger.find("close-service", "refused")
    assert len(alert) == 1 and alert[0]["severity"] == "ALERT"
    assert (alert[0]["target"], alert[0]["service_account"], alert[0]["http_status"]) == \
        (SVC_B, foreign_sa, 403)
    assert "IAM_PERMISSION_DENIED" in alert[0]["error"]
    # The acked message is visibly not "ok", in both the reconcile and the HTTP log.
    assert logger.find("message")[-1]["severity"] == "ALERT"
    assert logger.find("http")[-1]["severity"] == "ALERT"


def test_403_on_a_zcd_run_service_is_transient() -> None:
    """Through the real adapters: right after `zcd init` the actAs binding on `zcd-run@` may
    not be effective yet. The 403 is retried (500), never acked as a refusal for good."""
    g = google_world()
    g.services[SVC_B]["template"] = {
        "serviceAccount": f"zcd-run@{PROJECT}.iam.gserviceaccount.com"}
    g.fail("PATCH", f"/v2/{SVC_B}", 403, reason="IAM_PERMISSION_DENIED")
    logger = ListLogger()
    app = app_for(g, logger)
    assert app.respond("POST", push("0.6")) == (500, {"result": "partial"})
    assert g.services[SVC_A]["ingress"] == st.INGRESS_INTERNAL
    assert not logger.find("close-service", "refused")
    error = [e for e in logger.find("close-service", "error") if e["target"] == SVC_B]
    assert error and error[0]["http_status"] == 403
    g.heal()  # the binding propagated: the redelivery closes it
    assert app.respond("POST", push("0.6")) == (200, {"result": "ok"})
    assert g.services[SVC_B]["ingress"] == st.INGRESS_INTERNAL


def test_structured_logs_carry_trip_key_latency_and_result() -> None:
    g = google_world()
    out = io.StringIO()
    app_for(g, JsonLogger(out)).respond("POST", push("0.6"))
    records = [json.loads(line) for line in out.getvalue().splitlines()]
    message = [r for r in records if r["action"] == "message"][-1]
    assert message["result"] == "ok"
    assert message["trip_key"] == st.trip_key(NOV, 50)
    assert isinstance(message["latency_ms"], int)
    http = [r for r in records if r["action"] == "http"][-1]
    assert (http["http_status"], http["result"]) == (200, "ok")
    assert all({"severity", "message", "action", "result"} <= set(r) for r in records)


# ---------------------------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------------------------


def test_only_post_is_accepted() -> None:
    logger = ListLogger()
    app = ks_main.App(lambda: pytest.fail("no reconcile for GET"), logger)
    assert app.respond("GET", b"") == (405, {"result": "method-not-allowed"})
    assert logger.find("http", "method-not-allowed")[0]["http_status"] == 405


def test_startup_failure_answers_503_and_is_retried() -> None:
    g = google_world()
    attempts: list[int] = []
    good = app_for(g)

    def factory() -> Reconciler:
        attempts.append(1)
        if len(attempts) == 1:
            raise RuntimeError("metadata server unreachable")
        return good._factory()

    logger = ListLogger()
    app = ks_main.App(factory, logger)
    assert app.respond("POST", push("0.1")) == (503, {"result": "unavailable"})
    assert "metadata server unreachable" in logger.find("http", "unavailable")[0]["error"]
    assert app.respond("POST", push("0.1"))[0] == 200
    assert app.respond("POST", push("0.1"))[0] == 200
    assert len(attempts) == 2  # built once, then kept


def test_unexpected_reconciler_crash_answers_500() -> None:
    class Broken:
        def handle(self, body: bytes) -> Any:
            raise RuntimeError("bug")

    app = ks_main.App(lambda: Broken(), ListLogger())  # type: ignore[arg-type, return-value]
    assert app.respond("POST", b"{}") == (500, {"result": "error"})


def test_unknown_outcome_status_maps_to_500() -> None:
    class Odd:
        def handle(self, body: bytes) -> Any:
            from zcd_killswitch.reconcile import Outcome
            return Outcome(418, "odd")

    app = ks_main.App(lambda: Odd(), ListLogger())  # type: ignore[arg-type, return-value]
    assert app.respond("POST", b"{}")[0] == 500


@pytest.mark.parametrize("env, error", [
    ({"K_SERVICE": "zcd-killswitch"}, "ZCD_STATE_BUCKET is not set"),
    ({"STATE_BUCKET": BUCKET}, "K_SERVICE"),
])
def test_build_reconciler_config_errors(env: dict[str, str], error: str) -> None:
    with pytest.raises(Exception, match=error):
        ks_main.build_reconciler(env, ListLogger(), fetch_metadata=METADATA.__getitem__,
                                 session_factory=lambda: FakeGoogle())


def test_identity_uses_k_service_and_metadata_region() -> None:
    reconciler = ks_main.build_reconciler({"STATE_BUCKET": BUCKET, "K_SERVICE": "zcd-killswitch"},
                                          ListLogger(), fetch_metadata=METADATA.__getitem__,
                                          session_factory=lambda: FakeGoogle())
    assert reconciler.cfg.own_service == OWN
    assert reconciler.cfg.project_id == PROJECT


def test_functions_framework_target(monkeypatch: pytest.MonkeyPatch) -> None:
    """The image entry point: functions-framework loads `zcd_killswitch/main.py` as a top-level
    module. Without configuration it must boot and answer 503, never crash."""
    import functions_framework

    for name in ks_main.BUCKET_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setitem(sys.modules, "main", sys.modules.get("main"))  # restored afterwards
    app = functions_framework.create_app(target="handle",
                                         source=str(ROOT / "zcd_killswitch" / "main.py"))
    client = app.test_client()
    posted = client.post("/", data=push("1.05"), content_type="application/json")
    assert posted.status_code == 503
    assert posted.get_json() == {"result": "unavailable"}
    assert client.get("/").status_code == 405


# ---------------------------------------------------------------------------------------------
# Image contract
# ---------------------------------------------------------------------------------------------


def test_tzdata_package_alone_resolves_the_billing_timezone() -> None:
    """python:3.12-slim may lack /usr/share/zoneinfo; the pinned `tzdata` wheel must suffice."""
    import tzdata  # noqa: F401 - the runtime dependency itself

    zoneinfo.reset_tzpath(to=[])
    try:
        la = zoneinfo.ZoneInfo.no_cache("America/Los_Angeles")
        assert datetime(2026, 11, 1, 7, tzinfo=UTC).astimezone(la).hour == 0
    finally:
        zoneinfo.reset_tzpath()


def _pins(path: Path) -> dict[str, str]:
    pins = {}
    for line in path.read_text().splitlines():
        match = re.match(r"^([A-Za-z0-9_.-]+)==([^\s;\\]+)", line)
        if match:
            pins[match.group(1).lower()] = match.group(2)
    return pins


def test_runtime_requirements_are_pinned_hashed_and_match_dev() -> None:
    text = (ROOT / "requirements.txt").read_text()
    runtime = _pins(ROOT / "requirements.txt")
    assert {"functions-framework", "google-auth", "requests", "tzdata"} <= set(runtime)
    blocks = re.split(r"\n(?=[A-Za-z0-9_.-]+==)", text.split("\n", 1)[1])
    for block in blocks:
        if re.match(r"[A-Za-z0-9_.-]+==", block):
            assert "--hash=sha256:" in block, block.splitlines()[0]
    dev = _pins(ROOT / "requirements-dev.txt")
    assert {name: dev.get(name) for name in runtime} == runtime


def test_dockerfile_contract() -> None:
    text = (ROOT / "Dockerfile").read_text()
    assert re.search(r"^FROM python:3\.12-slim@sha256:[0-9a-f]{64}$", text, re.MULTILINE)
    assert "--require-hashes" in text and "--no-cache-dir" in text
    assert re.search(r"^USER 10001", text, re.MULTILINE)
    copies = re.findall(r"^COPY (.+)$", text, re.MULTILINE)
    assert copies == ["requirements.txt ./", "zcd_killswitch/ ./zcd_killswitch/"]
    assert re.search(r"^\s+FUNCTION_TARGET=handle \\$", text, re.MULTILINE)
    assert re.search(r"^\s+FUNCTION_SOURCE=zcd_killswitch/main.py \\$", text, re.MULTILINE)
    # No flag on the command line: a flag would win over FUNCTION_TARGET=dispatch.
    assert re.search(r'^CMD \["functions-framework"\]$', text, re.MULTILINE)


def test_handle_wraps_the_app_answer_in_json(monkeypatch: pytest.MonkeyPatch) -> None:
    class Request:
        method = "POST"

        def get_data(self, cache: bool = True) -> bytes:
            return push("0.1")

    monkeypatch.setattr(ks_main, "_APP", app_for(google_world()))
    handle: Any = ks_main.handle  # functions-framework's stub types it as a Flask view
    body, status, headers = handle(Request())
    assert (json.loads(body), status) == ({"result": "ok"}, 200)
    assert headers == {"Content-Type": "application/json"}


def test_a_failing_log_sink_never_breaks_the_answer() -> None:
    class Exploding:
        def event(self, *args: object, **kwargs: object) -> None:
            raise RuntimeError("log sink down")

    app = ks_main.App(lambda: pytest.fail("no reconcile for GET"), Exploding())
    assert app.respond("GET", b"") == (405, {"result": "method-not-allowed"})
