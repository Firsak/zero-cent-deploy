"""Service-level scaling: instances Cloud Run keeps whatever the traffic.

At 50 % the kill switch sets ingress internal AND service-level scaling to keep no instance
(automatic with minimum 0, or manual with 0 instances), records the prior scaling in the intent
(and the `zcd-prev-scaling` mirror) so `zcd revive` can restore it, and only reports, once per
trip, revision templates that keep instances and the dispatch service it may not change."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from zcd_killswitch import actions
from zcd_killswitch import state as st
from zcd_killswitch.ports import PortError

from .fakes import (
    EXPOSED,
    NOTES,
    OWN,
    PROJECT,
    PROMPT,
    WORKER,
    Cli,
    SvcRec,
    World,
    svc,
)
from .fakes import push
from .rest_fakes import FakeSession, resp
from .test_actions import SVC, SVC_PATH, Ticker, http, run_port, session, sleeps  # noqa: F401
from .test_runtime import SVC_A, SVC_PRIVATE, app_for, google_world

WARM = st.PriorScaling(st.SCALING_AUTOMATIC, 2, 20, None)
MANUAL = st.PriorScaling(st.SCALING_MANUAL, 0, None, 3)
MANUAL_OFF = st.PriorScaling(st.SCALING_MANUAL, 0, None, 0)
IDLE_MAX20 = st.PriorScaling(st.SCALING_AUTOMATIC, 0, 20, None)
DISPATCH = svc("zcd-dispatch")
DISPATCH_SA = f"zcd-dispatch@{PROJECT}.iam.gserviceaccount.com"


def scaled_world() -> World:
    """`World.standard()` plus instances kept at the service level: an open service with a
    service-level minimum, and an internal one (nothing to close on ingress) in manual mode."""
    w = World.standard()
    w.run.services[EXPOSED].scaling = WARM
    w.run.services[WORKER].scaling = MANUAL
    return w


def scaling_ops(w: World) -> list[tuple[str, object]]:
    return [(target, detail) for op, target, detail in w.ks_ops() if op == "set-scaling"]


# ---------------------------------------------------------------------------------------------
# State: model, canonical JSON, mirrors
# ---------------------------------------------------------------------------------------------


def test_prior_scaling_always_on() -> None:
    assert st.PriorScaling().always_on() == 0
    assert IDLE_MAX20.always_on() == 0
    assert WARM.always_on() == 2
    assert MANUAL.always_on() == 3
    assert st.PriorScaling(st.SCALING_MANUAL, 4, None, None).always_on() == 4
    assert st.PriorScaling(st.SCALING_MANUAL, 0, None, None).always_on() == 0


@pytest.mark.parametrize(("scaling", "label"), [
    (WARM, "auto-min2-max20"),
    (MANUAL, "manual-min0-manual3"),
    (st.PriorScaling(), "auto-min0"),
    (st.PriorScaling(st.SCALING_MANUAL, 1, 7, 2), "manual-min1-max7-manual2"),
])
def test_scaling_label_round_trips(scaling: st.PriorScaling, label: str) -> None:
    assert st.encode_scaling_label(scaling) == label
    assert st.decode_scaling_label(label) == scaling
    assert len(label) <= 63


@pytest.mark.parametrize("label", [None, "", "auto", "auto-2", "fast-min1", "auto-min-1",
                                   "auto-min1-max", "AUTO-min1", "auto-min99999999999",
                                   "auto-min1-manual2-max3", " auto-min1"])
def test_bad_scaling_labels_decode_to_nothing(label: str | None) -> None:
    assert st.decode_scaling_label(label) is None


def tripped_state(scaling: dict[str, object] | None) -> dict[str, object]:
    intent: dict[str, object] = {
        "billing_account": None, "services": {}, "sites": {}, "vms": [], "status": "acting",
        "unlink_requested_at": None,
    }
    if scaling is not None:
        intent["scaling"] = scaling
    raw = st.to_dict(st.fresh_state(PROJECT))
    raw.update(trip_level=50, intent=intent)
    return raw


def test_scaling_is_written_only_when_recorded_and_read_back() -> None:
    state = st.from_dict(tripped_state(None))
    assert state.intent is not None and state.intent.scaling == {}
    assert "scaling" not in st.to_dict(state)["intent"]  # objects without it stay as they were
    state.intent.scaling[WORKER] = MANUAL
    raw = st.to_dict(state)
    assert raw["intent"]["scaling"] == {WORKER: {
        "manual_instance_count": 3, "max_instance_count": None, "min_instance_count": 0,
        "scaling_mode": "MANUAL"}}
    again = st.loads(st.dumps(state))
    assert again.intent is not None and again.intent.scaling == {WORKER: MANUAL}
    assert st.dumps(again) == st.dumps(state)


def test_scaling_in_restore_pending_is_read_back() -> None:
    state = st.from_dict(tripped_state({EXPOSED: {
        "scaling_mode": "AUTOMATIC", "min_instance_count": 2, "max_instance_count": 20,
        "manual_instance_count": None}}))
    assert state.intent is not None
    state.restore_pending = st.RestorePending(scaling=dict(state.intent.scaling))
    state.trip_level, state.intent = 0, None
    again = st.loads(st.dumps(state))
    assert again.restore_pending is not None and again.restore_pending.scaling == {EXPOSED: WARM}


@pytest.mark.parametrize("bad", [
    [],
    {"": {"scaling_mode": "AUTOMATIC", "min_instance_count": 1, "max_instance_count": None,
          "manual_instance_count": None}},
    {EXPOSED: {"scaling_mode": "FAST", "min_instance_count": 1, "max_instance_count": None,
               "manual_instance_count": None}},
    {EXPOSED: {"scaling_mode": "AUTOMATIC", "min_instance_count": -1, "max_instance_count": None,
               "manual_instance_count": None}},
    {EXPOSED: {"scaling_mode": "AUTOMATIC", "min_instance_count": True,
               "max_instance_count": None, "manual_instance_count": None}},
    {EXPOSED: {"scaling_mode": "AUTOMATIC", "min_instance_count": None,
               "max_instance_count": None, "manual_instance_count": None}},
    {EXPOSED: {"scaling_mode": "AUTOMATIC", "min_instance_count": 1, "max_instance_count": 1.5,
               "manual_instance_count": None}},
    {EXPOSED: {"scaling_mode": "AUTOMATIC", "min_instance_count": 2**31,
               "max_instance_count": None, "manual_instance_count": None}},
    {EXPOSED: {"scaling_mode": "AUTOMATIC", "min_instance_count": 1, "max_instance_count": None}},
    {EXPOSED: {"scaling_mode": "AUTOMATIC", "min_instance_count": 1, "max_instance_count": None,
               "manual_instance_count": None, "extra": 1}},
    {EXPOSED: "auto-min1"},
])
def test_malformed_scaling_is_corrupt(bad: object) -> None:
    with pytest.raises(st.StateCorrupt):
        st.from_dict(tripped_state(bad))  # type: ignore[arg-type]


def test_rebuild_reads_the_prev_scaling_mirror() -> None:
    rebuilt = st.rebuild_state(project_id=PROJECT, ks_level_label="0", hard_stop_label="on",
                               prev_ingress_labels={},
                               prev_scaling_labels={WORKER: "manual-min0-manual3",
                                                    EXPOSED: "bogus"},
                               disabled_sites=[])
    assert rebuilt.trip_level == 50  # instances set back mean the project was closed
    assert rebuilt.intent is not None
    assert rebuilt.intent.scaling == {WORKER: MANUAL}
    assert rebuilt.intent.services == {}
    st.loads(st.dumps(rebuilt))


# ---------------------------------------------------------------------------------------------
# Reconcile
# ---------------------------------------------------------------------------------------------


def test_level_50_sets_service_level_scaling_back_and_records_the_prior_one() -> None:
    w = scaled_world()
    out = w.send("0.55")
    assert (out.status, out.trip_level) == (200, 50)
    # Automatic: nothing kept, the maximum unchanged; ingress internal as before. Manual stays
    # manual with 0 instances (automatic could start what the template asks for).
    assert w.run.services[EXPOSED].scaling == IDLE_MAX20
    assert w.run.services[EXPOSED].ingress == st.INGRESS_INTERNAL
    assert w.run.services[WORKER].scaling == MANUAL_OFF
    assert sorted(scaling_ops(w)) == sorted([(EXPOSED, IDLE_MAX20), (WORKER, MANUAL_OFF)])
    # The already internal service gets no ingress patch and no ingress intent.
    assert WORKER not in [t for op, t, _ in w.ks_ops() if op == "set-ingress"]
    s = w.state()
    assert s.intent is not None
    assert s.intent.scaling == {EXPOSED: WARM, WORKER: MANUAL}
    assert WORKER not in s.intent.services and EXPOSED in s.intent.services
    # Mirrors: prior scaling (and prior ingress only where ingress was open).
    assert w.run.services[EXPOSED].labels[st.LABEL_PREV_SCALING] == "auto-min2-max20"
    assert w.run.services[EXPOSED].labels[st.LABEL_PREV_INGRESS] == "all"
    assert w.run.services[WORKER].labels == {st.LABEL_PREV_SCALING: "manual-min0-manual3"}
    # Intent first: the state written last before the first scaling patch already holds it.
    first_patch = next(i for i, (a, o, _, _) in enumerate(w.timeline)
                       if (a, o) == ("ks", "set-scaling"))
    stores = sum(1 for _, o, t, _ in w.timeline[:first_patch]
                 if o == "store" and t == st.STATE_OBJECT)
    before = w.store.state_writes()[stores - 1]
    assert before.intent is not None and before.intent.scaling == {EXPOSED: WARM, WORKER: MANUAL}


def test_services_without_kept_instances_get_no_scaling_patch(world: World) -> None:
    world.run.services[NOTES].scaling = IDLE_MAX20  # only a maximum: nothing kept
    world.send("0.55")
    assert scaling_ops(world) == []
    s = world.state()
    assert s.intent is not None and s.intent.scaling == {}
    assert st.LABEL_PREV_SCALING not in world.run.services[NOTES].labels


def test_the_kill_switch_never_changes_its_own_scaling() -> None:
    w = scaled_world()
    w.run.services[OWN].scaling = WARM
    w.send("0.55")
    assert w.run.services[OWN].scaling == WARM
    assert OWN not in [t for t, _ in scaling_ops(w)]


def test_closing_is_idempotent_and_redone_when_someone_raises_it_again() -> None:
    w = scaled_world()
    w.send("0.55")
    first = len(scaling_ops(w))
    w.send("0.56")
    assert len(scaling_ops(w)) == first  # nothing kept any more: no second patch
    # Raised by hand while tripped: set back again; the intent keeps the FIRST prior value.
    w.run.services[EXPOSED].scaling = st.PriorScaling(st.SCALING_AUTOMATIC, 5, None, None)
    w.send("0.57")
    assert w.run.services[EXPOSED].scaling.always_on() == 0
    s = w.state()
    assert s.intent is not None and s.intent.scaling[EXPOSED] == WARM


def test_a_failed_scaling_patch_is_retried() -> None:
    w = scaled_world()
    w.run.fail_scaling.add(WORKER)
    out = w.send("0.55")
    assert out.status == 500 and any("close-service" in e for e in out.errors)
    assert w.run.services[WORKER].scaling == MANUAL
    w.run.fail_scaling.clear()
    out = w.send("0.55")
    assert out.status == 200
    assert w.run.services[WORKER].scaling == MANUAL_OFF
    assert w.run.services[WORKER].labels[st.LABEL_PREV_SCALING] == "manual-min0-manual3"


def test_a_scaling_patch_that_keeps_failing_never_costs_the_ingress_mirror() -> None:
    w = scaled_world()
    w.run.fail_scaling.add(EXPOSED)
    for _ in range(3):
        assert w.send("0.55").status == 500
    # Ingress closed and its mirror written right after it; scaling refused, so no mirror yet.
    labels = w.run.services[EXPOSED].labels
    assert w.run.services[EXPOSED].ingress == st.INGRESS_INTERNAL
    assert labels[st.LABEL_PREV_INGRESS] == "all"
    assert st.LABEL_PREV_SCALING not in labels
    # A lost state is rebuilt from the mirror: revive would still reopen the service.
    w.store.objects.pop(st.STATE_OBJECT)
    w.send("0.1")
    s = w.state()
    assert s.intent is not None and s.intent.services[EXPOSED] == st.INGRESS_ALL
    w.run.fail_scaling.clear()
    w.send("0.55")
    assert w.run.services[EXPOSED].labels[st.LABEL_PREV_SCALING] == "auto-min2-max20"


def test_a_mirror_the_intent_knows_is_completed_without_a_new_patch() -> None:
    w = scaled_world()
    w.send("0.55")
    w.run.services[EXPOSED].labels.pop(st.LABEL_PREV_INGRESS)  # the label write was lost
    w.run.services[EXPOSED].scaling = WARM  # raised again by hand: the service is patched
    w.send("0.56")
    assert w.run.services[EXPOSED].labels[st.LABEL_PREV_INGRESS] == "all"
    assert [t for op, t, _ in w.ks_ops() if op == "set-ingress"].count(EXPOSED) == 1


def test_templates_that_keep_instances_are_reported_not_changed() -> None:
    w = World.standard()
    w.run.services[EXPOSED].template_min = 1
    w.run.services[NOTES].cpu_always = True
    w.send("0.3")  # below 50 %: nothing reported
    assert w.logger.find("always-on-template") == []
    w.send("0.55")
    alerts = {e["target"]: e for e in w.logger.find("always-on-template", "left")}
    assert set(alerts) == {EXPOSED, NOTES}
    assert all(e["severity"] == "ALERT" for e in alerts.values())
    assert alerts[EXPOSED]["template_min_instances"] == 1
    assert alerts[NOTES]["cpu_always_allocated"] is True
    assert "gcloud run services update notes-api --region us-central1" in alerts[NOTES]["hint"]
    # Only ingress (and the mirror labels) changed: the template itself is never patched.
    assert {op for op, t, _ in w.ks_ops() if t == EXPOSED} <= {"set-ingress", "set-labels"}
    # Once per trip: recorded in the intent, not repeated by the next messages.
    s = w.state()
    assert s.intent is not None and s.intent.alerted == sorted([EXPOSED, NOTES])
    w.send("0.56")
    w.send("0.57")
    assert len(w.logger.find("always-on-template", "left")) == 2
    # A service that starts keeping instances later in the same trip is reported then.
    w.run.services[PROMPT].template_min = 3
    w.send("0.58")
    assert [e["target"] for e in w.logger.find("always-on-template", "left")][2:] == [PROMPT]
    # A new trip after revive reports again.
    Cli(w).revive()
    w.send("0.3", interval="2026-12-01T08:00:00Z")
    w.send("0.6", interval="2026-12-01T08:00:00Z")
    assert len(w.logger.find("always-on-template", "left")) == 6


def test_the_dispatch_service_is_reported_once_and_never_patched() -> None:
    w = World.standard()
    w.run.services[DISPATCH] = SvcRec(st.INGRESS_ALL, service_account=DISPATCH_SA,
                                      scaling=WARM)
    out = w.send("0.55")
    assert out.status == 200 and out.result == "ok"
    assert DISPATCH not in [t for _, t, _ in w.ks_ops()]
    assert w.run.services[DISPATCH].scaling == WARM
    (alert,) = w.logger.find("dispatch-left", "left")
    assert alert["severity"] == "ALERT" and alert["kept_instances"] == 2
    assert "not allowed to act as" in alert["hint"]
    assert "--ingress internal --scaling auto --min 0" in alert["hint"]
    s = w.state()
    assert s.intent is not None
    assert DISPATCH not in s.intent.services and DISPATCH not in s.intent.scaling
    assert DISPATCH in s.intent.alerted
    w.send("0.56")
    assert len(w.logger.find("dispatch-left", "left")) == 1


def test_a_closed_dispatch_service_is_not_reported() -> None:
    w = World.standard()
    w.run.services[DISPATCH] = SvcRec(st.INGRESS_INTERNAL, service_account=DISPATCH_SA,
                                      scaling=IDLE_MAX20)
    w.send("0.55")
    assert w.logger.find("dispatch-left") == []
    assert DISPATCH not in [t for _, t, _ in w.ks_ops()]


def test_a_refusal_names_the_account_the_kill_switch_may_not_act_as() -> None:
    w = World.standard()
    w.run.services[EXPOSED].service_account = f"someone@{PROJECT}.iam.gserviceaccount.com"
    w.send("0.55")
    (refusal,) = [e for e in w.logger.find("close-service", "refused") if e["target"] == EXPOSED]
    assert f"it runs as someone@{PROJECT}.iam.gserviceaccount.com" in refusal["hint"]


def test_revive_restores_the_prior_scaling_and_drops_the_mirror() -> None:
    w = scaled_world()
    w.send("0.55")
    Cli(w).revive()
    assert w.run.services[EXPOSED].scaling == WARM
    assert w.run.services[EXPOSED].ingress == st.INGRESS_ALL
    assert w.run.services[WORKER].scaling == MANUAL
    assert w.run.services[WORKER].ingress == st.INGRESS_INTERNAL  # was internal: stays
    for name in (EXPOSED, WORKER):
        assert st.LABEL_PREV_SCALING not in w.run.services[name].labels
    assert w.state().restore_pending is None


def test_a_trip_during_revive_carries_the_unrestored_scaling_over() -> None:
    w = scaled_world()
    w.send("0.55")
    cli = Cli(w)
    cli.revive_begin()
    assert cli.pending_items()[0] == ("services", EXPOSED)
    cli.restore_next()  # EXPOSED restored (scaling and ingress)
    w.send("1.5")  # spend goes on: trips again before WORKER is restored
    s = w.state()
    assert s.intent is not None
    assert s.intent.scaling[WORKER] == MANUAL  # not restored yet: kept for the next revive
    assert s.intent.scaling[EXPOSED] == WARM  # closed again, prior read fresh from the service
    assert w.run.services[WORKER].scaling.always_on() == 0


def test_a_lost_state_is_rebuilt_from_the_scaling_mirror() -> None:
    w = scaled_world()
    w.send("0.55")
    del w.store.objects[st.STATE_OBJECT]
    w.run.services[OWN].labels[st.LABEL_KS_LEVEL] = "0"  # the level mirror lost as well
    w.run.services[EXPOSED].labels.pop(st.LABEL_PREV_INGRESS)
    for rec in w.run.services.values():
        if rec is not w.run.services[WORKER] and rec is not w.run.services[EXPOSED]:
            rec.labels.pop(st.LABEL_PREV_INGRESS, None)
    w.hosting.sites["zcd-home"].release = None
    w.send("0.1")
    s = w.state()
    assert s.rebuilt and s.trip_level == 50
    assert s.intent is not None and s.intent.scaling == {EXPOSED: WARM, WORKER: MANUAL}


# ---------------------------------------------------------------------------------------------
# REST adapter
# ---------------------------------------------------------------------------------------------


def test_scaling_template_minimum_and_cpu_are_parsed(session: FakeSession,
                                                     http: actions.HttpClient) -> None:
    session.on("GET", SVC_PATH, resp(200, {
        "name": SVC, "ingress": "INGRESS_TRAFFIC_ALL",
        "scaling": {"scalingMode": "MANUAL", "manualInstanceCount": 2, "maxInstanceCount": 20},
        "template": {"scaling": {"minInstanceCount": 1, "maxInstanceCount": 2},
                     "containers": [{"resources": {"cpuIdle": True}},
                                    {"resources": {"cpuIdle": False}}]}}))
    service = run_port(http).get_service(SVC)
    assert service.scaling == st.PriorScaling(st.SCALING_MANUAL, 0, 20, 2)
    assert service.template_min_instances == 1 and service.cpu_always_allocated


@pytest.mark.parametrize(("containers", "always"), [
    ([], False),
    ([{"image": "x"}], False),  # no resources: request-based by default
    ([{"resources": {"limits": {"cpu": "1"}, "cpuIdle": True}}], False),
    ([{"resources": {"limits": {"cpu": "1"}}}], True),  # set without cpuIdle: always allocated
    ([{"resources": {}}], True),
    ([{"resources": {"cpuIdle": True}}, {"resources": {"limits": {"memory": "1Gi"}}}], True),
])
def test_resources_without_cpu_idle_count_as_cpu_always_allocated(
        session: FakeSession, http: actions.HttpClient, containers: list[object],
        always: bool) -> None:
    session.on("GET", SVC_PATH, resp(200, {"name": SVC, "ingress": "INGRESS_TRAFFIC_ALL",
                                           "template": {"containers": containers}}))
    assert run_port(http).get_service(SVC).cpu_always_allocated is always


# The service zcd writes while the maintenance filter runs (the Rust adapter's contract test
# checks it writes exactly this fixture): app and filter both request-billed.
MAINTENANCE_SERVICE = (Path(__file__).resolve().parents[2] / "crates" / "zcd-gcp" / "tests"
                       / "fixtures" / "synthetic" / "run_services_get_maintenance.json")


def test_a_service_behind_the_maintenance_filter_is_not_always_on(
        session: FakeSession, http: actions.HttpClient) -> None:
    body = json.loads(MAINTENANCE_SERVICE.read_text(encoding="utf-8"))["body"]
    containers = body["template"]["containers"]
    assert [c.get("name") for c in containers] == ["app", "zcd-maintenance"]
    assert all(c["resources"]["cpuIdle"] is True for c in containers)
    body["name"] = SVC
    # A filter written without `cpuIdle` would bill CPU around the clock: always on.
    unbilled = copy.deepcopy(body)
    del unbilled["template"]["containers"][1]["resources"]["cpuIdle"]
    session.on("GET", SVC_PATH, resp(200, body), resp(200, unbilled))
    assert run_port(http).get_service(SVC).cpu_always_allocated is False
    assert run_port(http).get_service(SVC).cpu_always_allocated is True


@pytest.mark.parametrize(("raw", "want"), [
    (None, st.PriorScaling()),
    ({}, st.PriorScaling()),
    ({"maxInstanceCount": 20}, IDLE_MAX20),
    ({"scalingMode": "SCALING_MODE_UNSPECIFIED", "minInstanceCount": 2}, WARM.__class__(
        st.SCALING_AUTOMATIC, 2, None, None)),
    ({"scalingMode": "AUTOMATIC", "minInstanceCount": "3"},
     st.PriorScaling(st.SCALING_AUTOMATIC, 3, None, None)),
    ({"minInstanceCount": "\u0663"}, st.PriorScaling()),  # a digit, but not an ASCII one
    ({"scalingMode": "SOMETHING_NEW"}, st.PriorScaling(st.SCALING_MANUAL, 0, None, None)),
    ({"minInstanceCount": -1, "maxInstanceCount": True, "manualInstanceCount": 2**31},
     st.PriorScaling()),
])
def test_scaling_wire_forms(session: FakeSession, http: actions.HttpClient, raw: object,
                            want: st.PriorScaling) -> None:
    body: dict[str, object] = {"name": SVC, "ingress": "INGRESS_TRAFFIC_ALL"}
    if raw is not None:
        body["scaling"] = raw
    session.on("GET", SVC_PATH, resp(200, body))
    got = run_port(http).get_service(SVC)
    assert got.scaling == want
    assert got.template_min_instances == 0 and not got.cpu_always_allocated


def test_set_scaling_patches_only_scaling_and_waits(session: FakeSession,
                                                    http: actions.HttpClient) -> None:
    ticker = Ticker()
    session.on("PATCH", SVC_PATH, resp(200, {"name": "op", "done": False}))
    session.on("GET", SVC_PATH,
               resp(200, {"name": SVC, "scaling": {"minInstanceCount": 2},
                          "generation": "4", "observedGeneration": "4"}),
               resp(200, {"name": SVC, "scaling": {"maxInstanceCount": 20},
                          "generation": "5", "observedGeneration": "5"}))
    run_port(http, ticker).set_scaling(SVC, IDLE_MAX20)
    patch = session.calls[0]
    assert patch.params == {"updateMask": "scaling"}
    assert patch.json == {"scaling": {"scalingMode": "AUTOMATIC", "minInstanceCount": 0,
                                      "maxInstanceCount": 20}}
    assert [c.method for c in session.calls] == ["PATCH", "GET", "GET"]


def test_set_scaling_sends_the_counts_that_are_set(session: FakeSession,
                                                   http: actions.HttpClient) -> None:
    session.on("PATCH", SVC_PATH, resp(200, {"done": True}))
    run_port(http).set_scaling(SVC, MANUAL)
    assert session.calls[-1].json == {"scaling": {"scalingMode": "MANUAL",
                                                  "manualInstanceCount": 3}}
    # The body the kill switch closes a manual service with, as verified live (validateOnly).
    run_port(http).set_scaling(SVC, MANUAL_OFF)
    assert session.calls[-1].json == {"scaling": {"scalingMode": "MANUAL",
                                                  "manualInstanceCount": 0}}
    run_port(http).set_scaling(SVC, st.PriorScaling(st.SCALING_MANUAL, 2, None, 3))
    assert session.calls[-1].json == {"scaling": {"scalingMode": "MANUAL",
                                                  "minInstanceCount": 2,
                                                  "manualInstanceCount": 3}}


def test_set_scaling_times_out_when_instances_stay(session: FakeSession,
                                                   http: actions.HttpClient) -> None:
    session.on("PATCH", SVC_PATH, resp(200, {"done": False}))
    session.on("GET", SVC_PATH, resp(200, {"name": SVC, "scaling": {"minInstanceCount": 2}}))
    with pytest.raises(PortError, match="scaling is"):
        run_port(http, Ticker()).set_scaling(SVC, st.PriorScaling(), timeout=3.0)


def test_the_rest_stack_closes_scaling_with_update_mask_scaling() -> None:
    """The real reconciler over the REST adapters and the in-memory Google: the scaling patch
    carries nothing but `scaling` (the scripted Google asserts it), the service ends up with
    nothing kept and the maximum unchanged, and the template is never sent."""
    g = google_world()
    g.services[SVC_A]["scaling"] = {"minInstanceCount": 2, "maxInstanceCount": 20}
    g.services[SVC_PRIVATE]["scaling"] = {"scalingMode": "MANUAL", "manualInstanceCount": 1}
    assert app_for(g).respond("POST", push("0.6")) == (200, {"result": "ok"})
    assert g.services[SVC_A]["scaling"] == {"scalingMode": "AUTOMATIC", "minInstanceCount": 0,
                                            "maxInstanceCount": 20}
    assert g.services[SVC_A]["ingress"] == st.INGRESS_INTERNAL
    assert g.services[SVC_PRIVATE]["scaling"] == {"scalingMode": "MANUAL",
                                                  "manualInstanceCount": 0}
    masks = [c.params.get("updateMask") for c in g.calls if c.method == "PATCH"]
    assert "scaling" in masks and "template" not in masks
    state = st.loads(g.objects[st.STATE_OBJECT][0])
    assert state.intent is not None
    assert state.intent.scaling == {
        SVC_A: st.PriorScaling(st.SCALING_AUTOMATIC, 2, 20, None),
        SVC_PRIVATE: st.PriorScaling(st.SCALING_MANUAL, 0, None, 1)}
    assert g.services[SVC_PRIVATE]["labels"][st.LABEL_PREV_SCALING] == "manual-min0-manual1"
