"""The guard of a graduated app: the kill switch image running in the app's old project, with
`ZCD_TARGET_PROJECT` naming the paid project it guards. Every port acts on the target, the
mirror is a label of the target project (read-modify-write with its etag), no call sends
`x-goog-user-project`, and the kill switch of the old project leaves the guard's service alone.
Also the rebuild of `graduate` from the ceiling mirrors."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from zcd_killswitch import actions
from zcd_killswitch import main as ks_main
from zcd_killswitch import prices as pr
from zcd_killswitch import state as st
from zcd_killswitch.ports import MirrorPort, PortError
from zcd_killswitch.reconcile import Reconciler, guard_account_id

from .fakes import NOV, PROJECT, FakeClock, ListLogger, SvcRec, World, push, svc, ts
from .golden import GRADUATE_BUDGET_ID, graduate_settings, prices_eur
from .rest_fakes import BUCKET, FakeGoogle, FakeSession, api_error, resp

TARGET = "zcd-my-blog-9b1e2d"  # the paid project
FROM = PROJECT  # the old project, where the guard runs
GUARD = f"projects/{FROM}/locations/us-central1/services/zcd-ks-my-blog"
APP = f"projects/{TARGET}/locations/europe-west1/services/my-blog"
SITE = f"{TARGET}-my-blog"
ENV = {"ZCD_STATE_BUCKET": BUCKET, "K_SERVICE": "zcd-ks-my-blog", "ZCD_TARGET_PROJECT": TARGET}
METADATA = {"project/project-id": FROM,
            "instance/region": "projects/123456789012/regions/us-central1"}
BUDGET_ATTRS = {"billingAccountId": "000000-000000-000000", "budgetId": GRADUATE_BUDGET_ID,
                "schemaVersion": "1.0"}
MIRROR_CASES = Path(__file__).parent / "fixtures" / "graduate_mirrors.json"
CRM = "/v3/projects/" + TARGET


def mirror_case(name: str) -> dict[str, Any]:
    return next(c for c in json.loads(MIRROR_CASES.read_text())["cases"] if c["name"] == name)


def paid_project(*, with_state: bool = True, on_ceiling: str = st.ON_CEILING_STOP) -> FakeGoogle:
    """The paid project of `my-blog` as its guard sees it: the app service and site, the
    labels `zcd graduate` wrote (the mirrors of the `valid` shared case), the prices object."""
    g = FakeGoogle(project=TARGET, own=None)
    g.add_service(APP, st.INGRESS_ALL, {"zcd-project": "my-blog"})
    g.add_site(SITE, "v1", {"rewrites": [{"glob": "**", "run": {"serviceId": "my-blog",
                                                                "region": "europe-west1"}}]})
    hard_stop = "on" if on_ceiling == st.ON_CEILING_UNLINK else "off"
    g.project_labels.update(mirror_case("valid")["labels"])
    g.project_labels.update({st.LABEL_KS_LEVEL: "0", st.LABEL_HARD_STOP: hard_stop,
                             st.LABEL_GRAD_ON_CEILING: on_ceiling})
    g.put_object(pr.PRICES_OBJECT, prices_eur())
    if with_state:
        state = st.fresh_state(TARGET, hard_stop=hard_stop,
                               consented_by="owner@example.com" if hard_stop == "on" else None,
                               consented_at="2026-11-07T10:00:00Z" if hard_stop == "on"
                               else None,
                               graduate=graduate_settings(on_ceiling, fixed="8"))
        g.put_object(st.STATE_OBJECT, st.dumps(state))
    return g


def guard_app(g: FakeGoogle, logger: ListLogger | None = None) -> ks_main.App:
    log = logger if logger is not None else ListLogger()

    def factory() -> Reconciler:
        return ks_main.build_reconciler(ENV, log, fetch_metadata=METADATA.__getitem__,
                                        session_factory=lambda: g,
                                        clock=FakeClock(ts("2026-11-20T10:00:00Z")),
                                        sleep=lambda s: None)

    return ks_main.App(factory, log)


def assert_only_target(g: FakeGoogle) -> None:
    """Every call names the target project (or its bucket, or a site of it), never the old
    project, and none sends `x-goog-user-project`."""
    for call in g.calls:
        assert FROM not in call.url, call.url
        assert TARGET in call.path or f"/b/{BUCKET}/" in call.path \
            or f"/sites/{SITE}/" in call.path, call.path
        assert "x-goog-user-project" not in {k.lower() for k in call.headers}, call


# ---------------------------------------------------------------------------------------------
# Identity and wiring
# ---------------------------------------------------------------------------------------------


def test_the_target_comes_from_the_environment() -> None:
    identity = actions.resolve_identity(ENV, METADATA.__getitem__)
    assert (identity.project_id, identity.target, identity.cross_project) == (FROM, TARGET, True)
    assert identity.own_service == GUARD
    plain = actions.resolve_identity({**ENV, "ZCD_TARGET_PROJECT": ""}, METADATA.__getitem__)
    assert (plain.target, plain.cross_project) == (FROM, False)
    same = actions.resolve_identity({**ENV, "ZCD_TARGET_PROJECT": FROM}, METADATA.__getitem__)
    assert (same.target, same.cross_project) == (FROM, False)


@pytest.mark.parametrize("bad", ["Bad/Project", "../x", "a b"])
def test_a_malformed_target_is_refused(bad: str) -> None:
    with pytest.raises(PortError, match="ZCD_TARGET_PROJECT"):
        actions.resolve_identity({**ENV, "ZCD_TARGET_PROJECT": bad}, METADATA.__getitem__)


def test_every_port_of_a_guard_acts_on_the_target() -> None:
    identity = actions.Identity(FROM, "us-central1", "zcd-ks-my-blog", TARGET)
    ports = actions.build_ports(identity, BUCKET, FakeSession(), ListLogger())
    assert isinstance(ports.mirror, actions.ProjectLabelMirror)
    assert isinstance(ports.mirror, MirrorPort)
    for port in (ports.run, ports.hosting, ports.compute, ports.billing, ports.mirror,
                 ports.metrics):
        assert port.project == TARGET  # type: ignore[union-attr]
    own = actions.build_ports(actions.Identity(FROM, "us-central1", "zcd-killswitch"), BUCKET,
                              FakeSession(), ListLogger())
    assert isinstance(own.mirror, actions.LabelMirror)


def test_the_session_never_sends_a_quota_project(monkeypatch: pytest.MonkeyPatch) -> None:
    import google.auth
    from google.oauth2.credentials import Credentials

    def fake_default(scopes: list[str] | None = None, **kw: object) -> tuple[object, None]:
        return Credentials(token="t0k", quota_project_id="someone-elses-project"), None

    monkeypatch.setattr(google.auth, "default", fake_default)
    session = actions.authorized_session()
    assert session.credentials.quota_project_id is None
    headers: dict[str, str] = {}
    session.credentials.apply(headers)
    assert "x-goog-user-project" not in {k.lower() for k in headers}


# ---------------------------------------------------------------------------------------------
# End to end against the paid project
# ---------------------------------------------------------------------------------------------


def test_the_guard_closes_the_paid_project_and_mirrors_on_its_labels() -> None:
    g = paid_project()
    status, body = guard_app(g).respond("POST", push("10.5", budget="10",
                                                     attributes=BUDGET_ATTRS))
    assert (status, body) == (200, {"result": "ok"})
    assert g.services[APP]["ingress"] == st.INGRESS_INTERNAL
    assert g.releases[SITE][0]["type"] == "SITE_DISABLE"
    assert g.project_labels[st.LABEL_KS_LEVEL] == "100"
    # The CLI's labels survive the read-modify-write.
    assert g.project_labels[st.LABEL_GRADUATE] == "my-blog"
    assert g.billing["billingEnabled"] is True  # `stop` never unlinks
    state = st.loads(g.objects[st.STATE_OBJECT][0])
    assert state.trip_level == 100 and state.graduate is not None
    assert_only_target(g)


def test_a_label_write_by_the_cli_in_between_is_kept() -> None:
    g = paid_project()
    g.concurrent_label_writes = [{"zcd-g2": "passed"}]
    status, _ = guard_app(g).respond("POST", push("10.5", budget="10", attributes=BUDGET_ATTRS))
    assert status == 200
    assert g.project_labels["zcd-g2"] == "passed"
    assert g.project_labels[st.LABEL_KS_LEVEL] == "100"
    label_patches = [c for c in g.calls if c.method == "PATCH" and c.path == CRM]
    assert len(label_patches) == 2  # the first lost on the etag, the second landed
    assert_only_target(g)


def test_the_guard_rebuilds_graduate_from_the_mirrors() -> None:
    g = paid_project(with_state=False)
    logger = ListLogger()
    status, _ = guard_app(g, logger).respond("POST", push("1", budget="10",
                                                          attributes=BUDGET_ATTRS))
    assert status == 200
    state = st.loads(g.objects[st.STATE_OBJECT][0])
    assert state.rebuilt and state.schema == st.SCHEMA_GRADUATE
    assert state.graduate is not None
    assert st._graduate_body(state.graduate) == mirror_case("valid")["graduate"]
    assert logger.find("rebuild-graduate", "rebuilt")
    assert_only_target(g)


# ---------------------------------------------------------------------------------------------
# ProjectLabelMirror
# ---------------------------------------------------------------------------------------------


def project_body(labels: dict[str, str], etag: str = "e1") -> dict[str, Any]:
    return {"projectId": TARGET, "labels": labels, "etag": etag}


def mirror(session: FakeSession, **kw: Any) -> actions.ProjectLabelMirror:
    http = actions.HttpClient(session, sleep=lambda s: None)
    return actions.ProjectLabelMirror(http, TARGET, sleep=lambda s: None, **kw)


def test_a_level_is_written_with_the_whole_map_and_the_etag() -> None:
    session = FakeSession()
    session.on("GET", CRM, resp(200, project_body({"zcd-graduate": "my-blog"}, "e7")),
               resp(200, project_body({"zcd-graduate": "my-blog", st.LABEL_KS_LEVEL: "50"})))
    session.on("PATCH", CRM, resp(200, {"done": True}))
    mirror(session).set_ks_level(50)
    patch = session.calls[1]
    assert patch.params == {"updateMask": "labels"}
    assert patch.json == {"labels": {"zcd-graduate": "my-blog", st.LABEL_KS_LEVEL: "50"},
                          "etag": "e7"}
    # A done operation is checked by one read, not polled.
    assert [c.method for c in session.calls] == ["GET", "PATCH", "GET"]


def test_a_change_another_write_replaced_is_applied_again() -> None:
    """Whether `projects.patch` refuses a stale etag is not verified live: a write of the whole
    map by someone else right after ours may drop our label. The read after the patch sees it
    and the change goes in again on a fresh read."""
    session = FakeSession()
    session.on("GET", CRM, resp(200, project_body({"zcd-g2": "passed"}, "e1")),
               resp(200, project_body({"zcd-g2": "passed", "zcd-x": "1"}, "e2")),
               resp(200, project_body({"zcd-g2": "passed", "zcd-x": "1"}, "e2")),
               resp(200, project_body({"zcd-g2": "passed", "zcd-x": "1",
                                       st.LABEL_KS_LEVEL: "50"}, "e3")))
    session.on("PATCH", CRM, resp(200, {"done": True}))
    mirror(session).set_ks_level(50)
    patches = [c for c in session.calls if c.method == "PATCH"]
    assert [p.json["etag"] for p in patches] == ["e1", "e2"]
    assert patches[-1].json["labels"] == {"zcd-g2": "passed", "zcd-x": "1",
                                          st.LABEL_KS_LEVEL: "50"}


def test_a_change_that_never_shows_gives_up_after_bounded_tries() -> None:
    session = FakeSession()
    session.on("GET", CRM, resp(200, project_body({})))
    session.on("PATCH", CRM, resp(200, {"done": True}))
    with pytest.raises(PortError, match="another write replaced the change after each of 3"):
        mirror(session, tries=3).set_ks_level(100)
    assert len([c for c in session.calls if c.method == "PATCH"]) == 3


@pytest.mark.parametrize("conflict", [
    api_error(409, "changed", status_name="ABORTED"),
    api_error(412, "changed", status_name="FAILED_PRECONDITION"),
    api_error(400, "etag", status_name="FAILED_PRECONDITION"),
])
def test_a_stale_etag_reads_again_and_retries(conflict: Any) -> None:
    session = FakeSession()
    session.on("GET", CRM, resp(200, project_body({}, "e1")),
               resp(200, project_body({"zcd-g2": "passed"}, "e2")),
               resp(200, project_body({"zcd-g2": "passed", st.LABEL_KS_LEVEL: "50",
                                       st.LABEL_KS_DEGRADED: "2026-11-20T10:00:00Z"}, "e3")))
    session.on("PATCH", CRM, conflict, resp(200, {"done": True}))
    mirror(session).set_degraded(50, "2026-11-20T10:00:00Z")
    patches = [c for c in session.calls if c.method == "PATCH"]
    assert [p.json["etag"] for p in patches] == ["e1", "e2"]
    assert patches[-1].json["labels"] == {"zcd-g2": "passed", st.LABEL_KS_LEVEL: "50",
                                          st.LABEL_KS_DEGRADED: "2026-11-20T10:00:00Z"}


def test_conflicts_give_up_after_bounded_tries() -> None:
    session = FakeSession()
    session.on("GET", CRM, resp(200, project_body({})))
    session.on("PATCH", CRM, api_error(409, "changed", status_name="ABORTED"))
    with pytest.raises(PortError, match="409"):
        mirror(session, tries=3).set_ks_level(100)
    assert len([c for c in session.calls if c.method == "PATCH"]) == 3


def test_other_refusals_are_not_retried() -> None:
    session = FakeSession()
    session.on("GET", CRM, resp(200, project_body({})))
    session.on("PATCH", CRM, api_error(403, "denied", status_name="PERMISSION_DENIED"))
    with pytest.raises(PortError, match="403"):
        mirror(session).set_ks_level(100)
    assert len([c for c in session.calls if c.method == "PATCH"]) == 1
    session = FakeSession()
    session.on("GET", CRM, resp(200, project_body({})))
    session.on("PATCH", CRM, api_error(400, "bad label", status_name="INVALID_ARGUMENT"))
    with pytest.raises(PortError, match="400"):
        mirror(session).set_ks_level(100)


def test_nothing_to_change_sends_no_patch() -> None:
    session = FakeSession()
    session.on("GET", CRM, resp(200, project_body({st.LABEL_KS_LEVEL: "50"})))
    m = mirror(session)
    m.set_ks_level(50)
    m.clear_degraded("2026-11-20T10:00:00Z")
    assert all(c.method == "GET" for c in session.calls)


def test_the_degraded_label_is_cleared_only_while_it_holds_the_episode() -> None:
    since = "2026-11-20T10:00:00Z"
    session = FakeSession()
    held = resp(200, project_body({st.LABEL_KS_LEVEL: "50", st.LABEL_KS_DEGRADED: since}, "e3"))
    session.on("GET", CRM, held, held, resp(200, project_body({st.LABEL_KS_LEVEL: "50"}, "e4")))
    session.on("PATCH", CRM, resp(200, {"done": True}))
    m = mirror(session)
    m.clear_degraded("2026-11-20T11:00:00Z")
    assert all(c.method == "GET" for c in session.calls)
    m.clear_degraded(since)
    patch = next(c for c in session.calls if c.method == "PATCH")
    assert patch.json == {"labels": {st.LABEL_KS_LEVEL: "50"}, "etag": "e3"}


def test_a_read_without_an_etag_patches_without_one() -> None:
    session = FakeSession()
    session.on("GET", CRM, resp(200, {"projectId": TARGET}),
               resp(200, {"projectId": TARGET, "labels": {st.LABEL_KS_LEVEL: "0"}}))
    session.on("PATCH", CRM, resp(200, {"done": True}))
    mirror(session).set_ks_level(0)
    patch = next(c for c in session.calls if c.method == "PATCH")
    assert patch.json == {"labels": {st.LABEL_KS_LEVEL: "0"}}


def test_a_pending_operation_is_awaited_by_reading_the_project() -> None:
    session = FakeSession()
    session.on("GET", CRM, resp(200, project_body({"zcd-g2": "passed"})),
               resp(200, project_body({"zcd-g2": "passed"})),
               resp(200, project_body({"zcd-g2": "other", st.LABEL_KS_LEVEL: "50"})))
    session.on("PATCH", CRM, resp(200, {"name": "operations/cp.1", "done": False}))
    mirror(session).set_ks_level(50)
    assert [c.method for c in session.calls] == ["GET", "PATCH", "GET", "GET"]


def test_a_pending_operation_that_never_lands_is_an_error() -> None:
    clock = iter(range(1000))
    session = FakeSession()
    session.on("GET", CRM, resp(200, project_body({})))
    session.on("PATCH", CRM, resp(200, {"name": "operations/cp.1", "done": False}))
    m = mirror(session, monotonic=lambda: float(next(clock)), lro_timeout=3.0)
    with pytest.raises(PortError, match="not applied after 2 s"):
        m.set_ks_level(50, timeout=2.0)


def test_a_failed_operation_is_an_error() -> None:
    session = FakeSession()
    session.on("GET", CRM, resp(200, project_body({})))
    session.on("PATCH", CRM, resp(200, {"done": True, "error": {"message": "nope"}}))
    with pytest.raises(PortError, match="operation failed: nope"):
        mirror(session).set_ks_level(50)


def test_the_project_labels_are_read() -> None:
    labels = {st.LABEL_KS_LEVEL: "50", st.LABEL_KS_DEGRADED: "since", st.LABEL_HARD_STOP: "on",
              st.LABEL_TRIPWIRE: "20", st.LABEL_FAST_ALERTS: "on", st.LABEL_GRADUATE: "my-blog",
              st.LABEL_GRAD_CEILING: "1000", "zcd-purpose": "app"}
    session = FakeSession()
    session.on("GET", CRM, resp(200, project_body(labels)))
    m = mirror(session)
    assert m.get_ks_level() == "50"
    assert m.get_ks_labels() == ("50", "since")
    assert m.get_hard_stop() == "on"
    assert m.get_tripwire_labels() == ("20", "on")
    assert m.get_graduate_labels() == {st.LABEL_GRADUATE: "my-blog",
                                       st.LABEL_GRAD_CEILING: "1000"}


def test_the_own_service_mirror_reads_the_graduate_labels_of_its_project() -> None:
    session = FakeSession()
    session.on("GET", f"/v3/projects/{PROJECT}",
               resp(200, {"labels": {st.LABEL_GRADUATE: "my-blog", "zcd-purpose": "app",
                                     st.LABEL_GRAD_FIXED: 5}}))
    http = actions.HttpClient(session, sleep=lambda s: None)
    run = actions.CloudRun(http, PROJECT)
    own = actions.LabelMirror(http, run, PROJECT, svc("zcd-killswitch", "us-central1"))
    assert own.get_graduate_labels() == {st.LABEL_GRADUATE: "my-blog"}


# ---------------------------------------------------------------------------------------------
# The kill switch of the old project and the guard's service
# ---------------------------------------------------------------------------------------------


def test_the_kill_switch_leaves_a_guard_service_alone() -> None:
    w = World.standard(hard_stop="off")
    guard_sa = f"{guard_account_id('my-blog')}@{PROJECT}.iam.gserviceaccount.com"
    elsewhere = f"{guard_account_id('my-blog')}@zcd-other-123456.iam.gserviceaccount.com"
    short = f"zcd-ksg-0123@{PROJECT}.iam.gserviceaccount.com"
    w.run.services[GUARD] = SvcRec(st.INGRESS_ALL, {st.LABEL_KS_LEVEL: "0"}, guard_sa.upper())
    other = svc("not-a-guard")
    lookalike = svc("lookalike")
    w.run.services[other] = SvcRec(st.INGRESS_ALL, service_account=elsewhere)
    w.run.services[lookalike] = SvcRec(st.INGRESS_ALL, service_account=short)
    out = w.send("0.6")
    assert out.trip_level == 50
    assert w.run.services[GUARD].ingress == st.INGRESS_ALL
    assert w.run.services[GUARD].labels == {st.LABEL_KS_LEVEL: "0"}
    assert GUARD not in {target for _, target, _ in w.ks_ops()}
    intent = w.state().intent
    assert intent is not None and GUARD not in intent.services
    # Another project's guard account, or a name that only looks like one, is no guard: the
    # kill switch tries to close them (and, without actAs on those accounts, is refused).
    assert {other, lookalike} <= set(intent.services)


def test_only_the_guard_name_with_its_own_account_is_left_alone_and_reported() -> None:
    w = World.standard(hard_stop="off")
    guard_sa = f"{guard_account_id('my-blog')}@{PROJECT}.iam.gserviceaccount.com"
    w.run.services[GUARD] = SvcRec(st.INGRESS_ALL, {st.LABEL_KS_LEVEL: "0"}, guard_sa)
    # A guard account behind another name, the guard name of another app, the guard name in
    # another region: none of them is a guard.
    renamed = svc("my-app")
    other_app = svc("zcd-ks-notes", "us-central1")
    elsewhere = svc("zcd-ks-my-blog", "europe-west1")
    for name in (renamed, other_app, elsewhere):
        w.run.services[name] = SvcRec(st.INGRESS_ALL, service_account=guard_sa)
    out = w.send("0.6")
    assert out.trip_level == 50
    assert w.run.services[GUARD].ingress == st.INGRESS_ALL
    intent = w.state().intent
    assert intent is not None and GUARD not in intent.services
    assert {renamed, other_app, elsewhere} <= set(intent.services)
    # Left open, it is reported once per trip, like a dispatch service.
    alerts = w.logger.find("guard-left", "left")
    assert [a["target"] for a in alerts] == [GUARD] and alerts[0]["severity"] == "ALERT"
    assert GUARD in intent.alerted
    w.send("0.7")
    assert len(w.logger.find("guard-left", "left")) == 1


def test_an_internal_guard_without_instances_is_not_reported() -> None:
    w = World.standard(hard_stop="off")
    guard_sa = f"{guard_account_id('my-blog')}@{PROJECT}.iam.gserviceaccount.com"
    w.run.services[GUARD] = SvcRec(st.INGRESS_INTERNAL, {}, guard_sa)
    assert w.send("0.6").trip_level == 50
    assert w.logger.find("guard-left", "left") == []
    assert GUARD not in {target for _, target, _ in w.ks_ops()}


def test_guard_accounts_fit_a_service_account_id() -> None:
    account = guard_account_id("my-blog")
    assert account.startswith("zcd-ksg-") and len(account) == 30


# ---------------------------------------------------------------------------------------------
# Rebuilding `graduate`
# ---------------------------------------------------------------------------------------------


def graduated_labels(w: World, **change: str | None) -> None:
    labels = dict(mirror_case("valid")["labels"])
    for key, value in change.items():
        if value is None:
            labels.pop(key, None)
        else:
            labels[key] = value
    w.mirror.project_labels.update(labels)


def lost_state(on_ceiling: str = st.ON_CEILING_STOP, *, prices: bytes | None = None,
               **change: str | None) -> World:
    hard_stop = "on" if on_ceiling == st.ON_CEILING_UNLINK else "off"
    w = World.standard(hard_stop=hard_stop, with_state=False)
    graduated_labels(w, **{st.LABEL_GRAD_ON_CEILING: on_ceiling, **change})
    w.store.put(pr.PRICES_OBJECT, prices_eur() if prices is None else prices)
    w.budget = Decimal(10)
    return w


def test_a_lost_state_comes_back_with_graduate() -> None:
    w = lost_state()
    out = w.send("6", attributes=BUDGET_ATTRS)
    s = w.state()
    assert s.graduate is not None and s.schema == st.SCHEMA_GRADUATE
    assert st._graduate_body(s.graduate) == mirror_case("valid")["graduate"]
    # The ceiling rule decides: half of the ceiling with 8 of fixed cost still due on Nov 20
    # reaches it.
    assert out.rule == "graduate"


def test_unlink_comes_back_only_with_the_hard_stop_on() -> None:
    w = lost_state(st.ON_CEILING_UNLINK)
    w.send("1", attributes=BUDGET_ATTRS)
    s = w.state()
    assert s.graduate is not None and s.graduate.on_ceiling == st.ON_CEILING_UNLINK
    assert s.hard_stop.mode == "on"


@pytest.mark.parametrize(("on_ceiling", "hard_stop"), [
    (st.ON_CEILING_UNLINK, "off"), (st.ON_CEILING_STOP, "on"), (st.ON_CEILING_ALERT, "on")])
def test_a_hard_stop_mirror_that_contradicts_on_ceiling_gives_the_base_levels(
        on_ceiling: str, hard_stop: str) -> None:
    w = lost_state(on_ceiling)
    w.mirror.project_labels[st.LABEL_HARD_STOP] = hard_stop
    out = w.send("6", attributes=BUDGET_ATTRS)
    assert w.state().graduate is None and out.trip_level == 50
    alert = w.logger.find("rebuild-graduate", "base-levels")[0]
    assert alert["severity"] == "ALERT" and "zcd-hard-stop" in alert["error"]


@pytest.mark.parametrize(("change", "reason"), [
    ({st.LABEL_GRAD_CEILING: None}, "mirror labels"),
    ({st.LABEL_GRAD_CURRENCY: "EUR"}, "mirror labels"),
    ({st.LABEL_GRAD_PRICES: "0" * 12}, "not the one the mirrors name"),
])
def test_mirrors_that_do_not_hold_give_the_base_levels(change: dict[str, str | None],
                                                        reason: str) -> None:
    w = lost_state(**change)
    out = w.send("5", attributes=BUDGET_ATTRS)
    assert w.state().graduate is None and w.state().schema == st.SCHEMA_VERSION
    assert out.trip_level == 50 and out.rule == "base"
    alert = w.logger.find("rebuild-graduate", "base-levels")[0]
    assert alert["severity"] == "ALERT" and reason in alert["error"]
    assert alert["app"] == "my-blog"


def test_a_missing_or_corrupt_prices_object_gives_the_base_levels() -> None:
    w = lost_state()
    del w.store.objects[pr.PRICES_OBJECT]
    w.send("5", attributes=BUDGET_ATTRS)
    assert w.state().graduate is None
    assert "missing" in w.logger.find("rebuild-graduate", "base-levels")[0]["error"]
    w = lost_state(prices=b"{")
    w.send("5", attributes=BUDGET_ATTRS)
    assert w.state().graduate is None
    assert "not valid JSON" in w.logger.find("rebuild-graduate", "base-levels")[0]["error"]


def test_unreadable_labels_give_the_base_levels() -> None:
    w = lost_state()
    w.mirror.graduate_error = PortError("projects.get: HTTP 503")
    out = w.send("5", attributes=BUDGET_ATTRS)
    assert w.state().graduate is None and out.trip_level == 50
    alert = w.logger.find("rebuild-graduate", "base-levels")[0]
    assert alert["severity"] == "ALERT" and "503" in alert["error"]


def test_a_project_without_the_app_label_rebuilds_as_before() -> None:
    w = lost_state(**{st.LABEL_GRADUATE: None})
    w.send("0.4", budget="1")
    assert w.state().graduate is None
    assert w.logger.find("rebuild-graduate") == []


def test_rebuilt_settings_round_trip_through_the_state() -> None:
    w = lost_state()
    w.send("1", attributes=BUDGET_ATTRS)
    data = w.store.objects[st.STATE_OBJECT].data
    assert st.dumps(st.loads(data)) == data
    assert NOV in st.loads(data).last_interval_seen
