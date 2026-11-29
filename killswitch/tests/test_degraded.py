"""Degraded mode: the state object refuses writes for good (HTTP 403: a lost role, a retention
policy or a hold; HTTP 404: the bucket is gone). The kill switch then closes without an intent
write and records on labels: `zcd-ks-level` + `zcd-ks-degraded` on its own service first, the
restore labels of each service before its patches, sites disabled (the release history keeps the
prior version), VMs stopped with an ALERT. It does not unlink billing while writes are refused.
The same refusal is answered 503 for 30 minutes of the episode, then acked as `refused`. Every record of this mode names the
episode (the `zcd-ks-degraded` value): `zcd-ks-degraded` on each service it closed, the message of
each `SITE_DISABLE` release. When writes work again, the intent picks up only what this episode
closed; stale labels and what a person closed stay as they are. Once that fold has landed, the
episode is over: the kill switch removes its `zcd-ks-degraded` and the hard stop applies again."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from hypothesis import HealthCheck, settings
from hypothesis import strategies as hs
from hypothesis.stateful import RuleBasedStateMachine, initialize, invariant, rule

from zcd_killswitch import state as st
from zcd_killswitch.ports import PortError
from zcd_killswitch.reconcile import DEADLINE_S

from .fakes import (
    ALL_OPEN,
    DEC,
    EXPOSED,
    NOTES,
    OWN,
    PG,
    PROMPT,
    Cli,
    ListLogger,
    ReviveRefused,
    SvcRec,
    World,
    incident_push,
    push,
    svc,
    vm,
)
from .rest_fakes import BUCKET, PROJECT
from .test_runtime import SVC_A, SVC_LB, VM, app_for, google_world


def refuse(w: World, status: int, *, everything: bool = False) -> None:
    """Every write of the state object (or of every object) answers `status`."""

    def err(name: str, data: bytes) -> Exception | None:
        if everything or name == st.STATE_OBJECT:
            return PortError(f"{status} refused for good", status=status)
        return None

    w.store.write_error = err


def bucket_gone(w: World) -> None:
    """The bucket was deleted: every read finds nothing, every write answers 404."""
    w.store.objects.clear()
    refuse(w, 404, everything=True)


def ks_ops(w: World) -> list[tuple[str, str, Any]]:
    return w.ks_ops()


def first(ops: list[tuple[str, str, Any]], op: str, target: str | None = None) -> int:
    return next(i for i, (o, t, _) in enumerate(ops) if o == op and (target is None or t == target))


def assert_everything_closed(w: World) -> None:
    assert not w.open_services()
    assert not w.open_sites()
    assert not w.running_vms()


def assert_labels_before_patches(w: World) -> None:
    ops = ks_ops(w)
    mirror = first(ops, "mirror-degraded")
    closes = [i for i, (o, _, _) in enumerate(ops)
              if o in ("set-ingress", "set-scaling", "disable-site", "stop-vm")]
    assert mirror < min(closes)
    for name in ALL_OPEN:
        label = next(i for i, (o, t, d) in enumerate(ops)
                     if o == "set-labels" and t == name and st.LABEL_PREV_INGRESS in d)
        assert label < first(ops, "set-ingress", name)


# ---------------------------------------------------------------------------------------------
# 403 / 404 at 50 % and 100 %
# ---------------------------------------------------------------------------------------------


def test_403_at_50_closes_everything_on_labels_and_answers_503() -> None:
    w = World.standard()
    refuse(w, 403)
    out = w.send("0.55")
    assert (out.status, out.result, out.trip_level) == (503, "retry", 50)
    assert out.errors == ["state write: 403 refused for good"]
    assert_everything_closed(w)
    assert_labels_before_patches(w)
    labels = w.run.services[OWN].labels
    assert labels[st.LABEL_KS_LEVEL] == "50"
    assert labels[st.LABEL_KS_DEGRADED] == "20261120t100000z"
    assert w.run.services[EXPOSED].labels[st.LABEL_PREV_INGRESS] == "all"
    assert w.run.services[NOTES].labels[st.LABEL_PREV_INGRESS] == \
        "internal-and-cloud-load-balancing"
    assert w.state().trip_level == 0  # nothing was written
    assert w.billing.unlinks == 0
    # The VM is labelled with the episode and its prior status before it is stopped.
    assert w.compute.labels[PG] == {st.LABEL_KS_DEGRADED: "20261120t100000z",
                                    st.LABEL_PREV_STATUS: "running"}
    ops = ks_ops(w)
    assert first(ops, "label-vm", PG) < first(ops, "stop-vm", PG)
    assert not w.logger.find("stop-vm-unrecorded", "alert")
    assert w.logger.find("state-write", "refused")[0]["severity"] == "ALERT"


def test_404_bucket_gone_at_50_is_a_state_write_not_a_state_read() -> None:
    w = World.standard()
    bucket_gone(w)
    out = w.send("0.55")
    assert (out.status, out.result) == (503, "retry")
    assert out.errors == ["state write: 404 refused for good"]
    assert not [e for e in out.errors if e.startswith("state read")]
    assert_everything_closed(w)
    assert_labels_before_patches(w)
    assert w.logger.find("state", "rebuilt-missing")[0]["written"] is False


def test_404_bucket_gone_at_level_0_closes_nothing() -> None:
    w = World.standard()
    bucket_gone(w)
    out = w.send("0.1")
    assert (out.status, out.result, out.trip_level) == (503, "retry", 0)
    assert w.open_services() == ALL_OPEN
    assert st.LABEL_KS_DEGRADED not in w.run.services[OWN].labels


def test_403_at_100_with_hard_stop_never_unlinks() -> None:
    w = World.standard(hard_stop="on")
    refuse(w, 403)
    out = w.send("1.05")
    assert (out.status, out.trip_level) == (503, 100)
    assert w.billing.unlinks == 0
    assert_everything_closed(w)
    assert w.run.services[OWN].labels[st.LABEL_KS_LEVEL] == "100"
    skipped = w.logger.find("hard-stop-skipped-state-unwritable", "alert")
    assert skipped and skipped[0]["severity"] == "ALERT"


def test_404_at_100_never_unlinks() -> None:
    w = World.standard(hard_stop="on")
    w.mirror.project_labels[st.LABEL_HARD_STOP] = "on"
    bucket_gone(w)
    out = w.send("1.05")
    assert out.status == 503 and w.billing.unlinks == 0
    assert_everything_closed(w)


def test_unlink_intent_write_refused_closes_and_never_unlinks() -> None:
    # Trip recorded at 50, the 100 % message cannot record `unlinking`: no unlink, ever.
    w = World.standard(hard_stop="on")
    w.send("0.55")
    refuse(w, 403)
    out = w.send("1.05")
    assert out.status == 503 and w.billing.unlinks == 0
    assert w.logger.find("hard-stop-skipped-state-unwritable", "alert")
    assert_everything_closed(w)


def test_503_for_30_minutes_then_200_refused() -> None:
    w = World.standard()
    refuse(w, 403)
    assert w.send("0.55").status == 503
    w.clock.advance(minutes=29)
    assert w.send("0.56").status == 503
    w.clock.advance(minutes=1)
    out = w.send("0.57")
    assert (out.status, out.result) == (200, "refused")
    assert out.refused == ["state write: 403 refused for good"]
    # The episode started 30 minutes ago: another refusal in it is not retried either.
    refuse(w, 404)
    assert w.send("0.58").status == 200


def test_the_episode_label_keeps_the_clock_on_a_new_instance() -> None:
    w = World.standard()
    refuse(w, 403)
    assert w.send("0.55").status == 503
    w.clock.advance(minutes=31)
    w._reconciler = None  # a recycled instance: nothing in memory
    out = w.send("0.56")
    assert (out.status, out.result) == (200, "refused")


def test_a_write_that_lands_restarts_the_clock_below_50() -> None:
    w = World.standard()
    w.send("0.1")
    refuse(w, 403)
    assert w.send("0.1", interval="2026-12-01T08:00:00Z").status == 503
    w.clock.advance(minutes=31)
    w.store.write_error = None
    assert w.send("0.1", interval="2026-12-01T08:00:00Z").status == 200  # recorded now
    refuse(w, 403)
    assert w.send("0.1", interval="2027-01-01T08:00:00Z").status == 503


def test_transient_failures_of_closing_still_fail_after_30_minutes() -> None:
    w = World.standard()
    refuse(w, 403)
    w.run.fail_patch.add(EXPOSED)
    w.send("0.55")
    w.clock.advance(minutes=31)
    out = w.send("0.56")
    assert (out.status, out.result) == (500, "partial")
    assert EXPOSED in w.open_services()


def test_billing_off_403_is_not_degraded_mode() -> None:
    w = World.standard()
    w.store.write_error = lambda name, data: PortError(
        "403 The billing account for the owning project is disabled in state absent",
        status=403)
    out = w.send("0.55")
    assert (out.status, out.result) == (503, "retry")
    assert w.open_services() == ALL_OPEN
    assert st.LABEL_KS_DEGRADED not in w.run.services[OWN].labels


def test_corrupt_state_whose_copy_aside_is_refused_rebuilds_in_memory() -> None:
    w = World.standard()
    w.store.put(st.STATE_OBJECT, b"{not json")
    refuse(w, 403, everything=True)
    out = w.send("0.55")
    assert out.status == 503
    assert_everything_closed(w)
    assert w.store.objects[st.STATE_OBJECT].data == b"{not json"  # never overwritten


def test_an_incident_while_writes_are_refused_closes_at_50() -> None:
    w = World.standard()
    refuse(w, 403)
    out = w.deliver(incident_push())
    assert (out.status, out.trip_level, out.level) == (503, 50, None)
    assert_everything_closed(w)
    assert w.run.services[OWN].labels[st.LABEL_KS_LEVEL] == "50"


def test_a_mirror_that_cannot_be_set_is_an_error_but_the_rest_still_closes() -> None:
    w = World.standard()
    refuse(w, 403)
    w.mirror.error = PortError("500 run", status=500)
    out = w.send("0.55")
    assert out.status == 503
    assert "mirror zcd-ks-level: 500 run" in out.errors
    assert_everything_closed(w)
    w.clock.advance(minutes=31)
    assert w.send("0.56").status == 500  # still failing: never acked as done


# ---------------------------------------------------------------------------------------------
# Labels
# ---------------------------------------------------------------------------------------------


def test_a_label_that_cannot_be_written_still_closes_with_an_alert() -> None:
    w = World.standard()
    refuse(w, 403)
    real = w.run.set_labels

    def flaky(name: str, labels: Any, *, timeout: float | None = None) -> None:
        if name == PROMPT:
            raise PortError("500 labels", status=500)
        real(name, labels, timeout=timeout)

    w.run.set_labels = flaky  # type: ignore[method-assign]
    out = w.send("0.55")
    assert out.status == 503
    assert PROMPT not in w.open_services()
    assert st.LABEL_PREV_INGRESS not in w.run.services[PROMPT].labels
    alert = w.logger.find("prior-unrecorded", "alert")
    assert [(a["target"], a["prior_ingress"], a["severity"]) for a in alert] == \
        [(PROMPT, "all", "ALERT")]


def test_scaling_and_internal_are_handled_like_the_recorded_path() -> None:
    w = World.standard()
    w.run.services[NOTES].scaling = st.PriorScaling(st.SCALING_AUTOMATIC, 2, 20, None)
    w.run.services[svc("private-worker", "us-central1")].scaling = \
        st.PriorScaling(st.SCALING_MANUAL, 0, None, 1)
    refuse(w, 403)
    w.send("0.55")
    notes = w.run.services[NOTES]
    assert notes.labels[st.LABEL_PREV_SCALING] == "auto-min2-max20"
    assert notes.scaling.always_on() == 0
    worker = w.run.services[svc("private-worker", "us-central1")]
    # Internal already: only its scaling label, never `internal` as a prior ingress.
    assert st.LABEL_PREV_INGRESS not in worker.labels
    assert worker.labels[st.LABEL_PREV_SCALING] == "manual-min0-manual1"


def test_existing_labels_are_kept_not_overwritten() -> None:
    w = World.standard()
    w.send("0.55")  # recorded trip: labels written from the intent
    Cli(w).open_manually(NOTES)  # now `all`, the recorded prior is internal-and-LB
    refuse(w, 403)
    Cli(w).deploy("new-app")
    w.send("0.56")
    assert w.run.services[NOTES].labels[st.LABEL_PREV_INGRESS] == \
        "internal-and-cloud-load-balancing"
    assert not w.open_services()


def test_the_mirror_is_never_lowered_while_degraded() -> None:
    w = World.standard()
    w.send("0.1")  # the interval is recorded while writes still work
    refuse(w, 403)
    w.send("0.55")
    # A level-0 message that needs no write: the state still says 0, the mirror stays 50.
    out = w.send("0.1")
    assert out.status == 200
    labels = w.run.services[OWN].labels
    assert labels[st.LABEL_KS_LEVEL] == "50"
    assert w.logger.find("mirror-ks-level", "kept")
    # One that needs a write (a new month) is a refused write at level 0: nothing lowered.
    assert w.send("0", interval="2026-12-01T08:00:00Z").status == 503
    assert w.run.services[OWN].labels[st.LABEL_KS_LEVEL] == "50"


def test_the_degraded_time_is_kept_and_the_mirror_only_rises() -> None:
    w = World.standard()
    refuse(w, 403)
    w.send("0.55")
    w.clock.advance(hours=1)
    w.send("1.05")
    labels = w.run.services[OWN].labels
    assert (labels[st.LABEL_KS_LEVEL], labels[st.LABEL_KS_DEGRADED]) == \
        ("100", "20261120t100000z")


# ---------------------------------------------------------------------------------------------
# Writes work again
# ---------------------------------------------------------------------------------------------


def test_writes_recovering_record_what_was_closed_on_labels_and_revive_restores_it() -> None:
    w = World.standard()
    refuse(w, 403)
    w.send("0.55")
    assert w.state().trip_level == 0
    w.store.write_error = None
    out = w.send("0.56")
    assert (out.status, out.trip_level) == (200, 50)
    intent = w.state().intent
    assert intent is not None
    assert intent.services == {EXPOSED: st.INGRESS_ALL, PROMPT: st.INGRESS_ALL,
                               NOTES: st.INGRESS_INTERNAL_LB}
    site = intent.sites["zcd-home"]
    assert site.prior_version == "sites/zcd-home/versions/v1"
    assert site.config_json is not None
    # The VM's labels recorded it: the revive starts it and removes the tag.
    assert intent.vms == [PG]
    Cli(w).revive()
    assert w.open_services() == ALL_OPEN
    assert w.run.services[NOTES].ingress == st.INGRESS_INTERNAL_LB
    assert w.open_sites() == {"zcd-home"}
    assert w.compute.vms[PG] == "RUNNING"
    assert st.LABEL_KS_DEGRADED not in w.compute.labels[PG]


def test_the_rebuild_takes_the_prior_version_of_a_disabled_site() -> None:
    w = World.standard()
    bucket_gone(w)
    w.send("0.55")
    w.store.write_error = None  # `zcd init` made the bucket again
    w.send("0.56")
    s = w.state()
    assert s.rebuilt and s.trip_level == 50 and s.intent is not None
    assert s.intent.sites["zcd-home"].prior_version == "sites/zcd-home/versions/v1"
    assert s.intent.services[NOTES] == st.INGRESS_INTERNAL_LB


def test_an_unreadable_site_history_is_left_out_not_guessed() -> None:
    w = World.standard()
    refuse(w, 403)
    w.send("0.55")
    w.store.write_error = None
    w.hosting.history_errors["zcd-home"] = PortError("503 hosting", status=503)
    w.send("0.56")
    assert "zcd-home" not in w.state().intent.sites
    assert w.logger.find("site-history", "error")
    assert st.LABEL_KS_DEGRADED in w.run.services[OWN].labels  # not all folded: it stays
    w.hosting.history_errors.clear()
    w.send("0.57")
    assert w.state().intent.sites["zcd-home"].prior_version == "sites/zcd-home/versions/v1"
    assert st.LABEL_KS_DEGRADED not in w.run.services[OWN].labels


def test_new_service_while_tripped_and_writes_refused_is_closed() -> None:
    w = World.standard()
    w.send("0.55")
    name = svc("new-app")
    w.run.services[name] = copy.deepcopy(w.run.services[EXPOSED])
    w.run.services[name].ingress = st.INGRESS_ALL
    w.run.services[name].labels = {}
    refuse(w, 403)
    out = w.send("0.56")
    assert out.status == 503
    assert not w.open_services()
    assert w.run.services[name].labels[st.LABEL_PREV_INGRESS] == "all"


def test_a_vm_whose_labels_cannot_be_written_is_still_stopped_with_an_alert() -> None:
    w = World.standard()
    w.compute.label_errors[PG] = PortError("403 compute.instances.setLabels", status=403)
    refuse(w, 403)
    w.send("0.55")
    assert w.compute.vms[PG] == "TERMINATED"
    alert = w.logger.find("stop-vm-unrecorded", "alert")
    assert alert and alert[0]["vms"] == [PG] and alert[0]["severity"] == "ALERT"


def test_a_vm_label_operation_that_hangs_or_fails_still_stops_the_vm_with_an_alert() -> None:
    # Still running when the wait (capped by the message deadline) ends.
    w = World.standard()
    w.compute.label_pending.add(PG)
    refuse(w, 403)
    w.send("0.55")
    assert w.compute.vms[PG] == "TERMINATED"
    assert w.logger.find("stop-vm-unrecorded", "alert")[0]["vms"] == [PG]
    timeout = w.compute.label_timeouts[0]
    assert timeout is not None and 0 < timeout <= DEADLINE_S
    # Accepted, then failed: through the adapter, the stop comes after the failed operation.
    g = google_world()
    g.fail("POST", rf"/upload/storage/v1/b/{BUCKET}/o", 403)
    g.label_operation_fails = True
    log = ListLogger()
    app_for(g, log).respond("POST", push("0.55"))
    assert g.instances[VM] == "TERMINATED"
    assert VM not in g.vm_labels
    assert log.find("stop-vm-unrecorded", "alert")[0]["vms"] == [
        f"projects/{PROJECT}/zones/{VM[0]}/instances/{VM[1]}"]
    paths = [c.path for c in g.calls]
    op = next(i for i, path in enumerate(paths) if "/operations/" in path)
    stop = next(i for i, path in enumerate(paths) if path.endswith("/stop"))
    assert op < stop


def test_a_label_conflict_on_a_vm_is_read_again_once() -> None:
    w = World.standard()
    w.compute.before_set_labels[PG] = lambda: w.compute.label_by_hand(PG, {"team": "db"})
    refuse(w, 403)
    w.send("0.55")
    assert w.compute.labels[PG] == {"team": "db", st.LABEL_KS_DEGRADED: "20261120t100000z",
                                    st.LABEL_PREV_STATUS: "running"}
    assert not w.logger.find("stop-vm-unrecorded", "alert")
    # Two conflicts in a row: no third try, the VM is stopped and named.
    w = World.standard()

    def conflict_twice() -> None:
        w.compute.label_by_hand(PG, {"team": "db"})
        w.compute.before_set_labels[PG] = lambda: w.compute.label_by_hand(PG, {"team": "ops"})

    w.compute.before_set_labels[PG] = conflict_twice
    refuse(w, 403)
    w.send("0.55")
    assert w.compute.vms[PG] == "TERMINATED"
    assert w.logger.find("stop-vm-unrecorded", "alert")[0]["vms"] == [PG]


def test_revive_starts_only_the_vms_of_the_episode() -> None:
    w = World.standard()
    by_hand, older = vm("stopped-by-hand"), vm("older-episode")
    w.compute.vms[by_hand] = "TERMINATED"
    w.compute.vms[older] = "TERMINATED"
    w.compute.label_by_hand(older, {st.LABEL_KS_DEGRADED: "20261001t000000z",
                                    st.LABEL_PREV_STATUS: "running"})
    refuse(w, 403)
    w.send("0.55")
    w.store.write_error = None
    w.send("0.56")
    assert w.state().intent.vms == [PG]
    Cli(w).revive()
    assert w.compute.vms[PG] == "RUNNING"
    assert w.compute.vms[by_hand] == "TERMINATED"
    assert w.compute.vms[older] == "TERMINATED"
    assert w.compute.labels[older][st.LABEL_KS_DEGRADED] == "20261001t000000z"  # kept


def test_the_rebuild_takes_the_vms_of_the_episode() -> None:
    w = World.standard()
    bucket_gone(w)
    w.send("0.55")
    w.store.write_error = None  # `zcd init` made the bucket again
    w.send("0.56")
    s = w.state()
    assert s.rebuilt and s.intent is not None and s.intent.vms == [PG]


def test_the_scaling_label_goes_before_the_scaling_patch() -> None:
    w = World.standard()
    w.run.services[NOTES].scaling = st.PriorScaling(st.SCALING_AUTOMATIC, 2, 20, None)
    refuse(w, 403)
    w.send("0.55")
    ops = ks_ops(w)
    label = next(i for i, (o, t, d) in enumerate(ops)
                 if o == "set-labels" and t == NOTES and st.LABEL_PREV_SCALING in d)
    assert label < first(ops, "set-scaling", NOTES)


# ---------------------------------------------------------------------------------------------
# Only the current episode counts
# ---------------------------------------------------------------------------------------------


def stale_all_label(w: World, name: str) -> None:
    """A revive that could not remove the restore label of `name` leaves `all` behind."""
    with w.acting_as("revive"):
        labels = dict(w.run.services[name].labels)
        labels[st.LABEL_PREV_INGRESS] = "all"
        w.run.set_labels(name, labels)


def test_a_stale_label_never_opens_a_service_made_private_since() -> None:
    w = World.standard()
    w.send("0.55")
    Cli(w).revive()
    stale_all_label(w, EXPOSED)
    with w.acting_as("human"):
        w.run.set_ingress(EXPOSED, st.INGRESS_INTERNAL)
    w.clock.advance(hours=24 * 12)
    out = w.send("0.55", interval=DEC)
    assert (out.status, out.trip_level) == (200, 50)
    assert EXPOSED not in w.state().intent.services
    Cli(w).revive()
    assert w.run.services[EXPOSED].ingress == st.INGRESS_INTERNAL


def test_a_stale_wider_label_is_replaced_by_what_the_service_has_now() -> None:
    w = World.standard()
    w.send("0.55")
    Cli(w).revive()
    stale_all_label(w, EXPOSED)
    with w.acting_as("human"):
        w.run.set_ingress(EXPOSED, st.INGRESS_INTERNAL_LB)
    w.clock.advance(hours=24 * 12)
    refuse(w, 403)
    assert w.send("0.55", interval=DEC).status == 503
    labels = w.run.services[EXPOSED].labels
    assert labels[st.LABEL_PREV_INGRESS] == "internal-and-cloud-load-balancing"
    assert labels[st.LABEL_KS_DEGRADED] == w.run.services[OWN].labels[st.LABEL_KS_DEGRADED]
    w.store.write_error = None
    out = w.send("0.56", interval=DEC)
    assert (out.status, out.trip_level) == (200, 50)
    assert w.state().intent.services[EXPOSED] == st.INGRESS_INTERNAL_LB
    Cli(w).revive()
    assert w.run.services[EXPOSED].ingress == st.INGRESS_INTERNAL_LB


def test_labels_of_an_earlier_episode_are_not_taken_back() -> None:
    w = World.standard()
    with w.acting_as("human"):
        w.run.set_ingress(EXPOSED, st.INGRESS_INTERNAL)
        w.run.set_labels(EXPOSED, {st.LABEL_PREV_INGRESS: "all",
                                   st.LABEL_KS_DEGRADED: "20261001t000000z"})
    refuse(w, 403)
    w.send("0.55")
    w.store.write_error = None
    w.send("0.56")
    assert EXPOSED not in w.state().intent.services
    assert w.run.services[EXPOSED].ingress == st.INGRESS_INTERNAL


def test_a_site_disabled_by_hand_is_not_enabled_again() -> None:
    w = World.standard()
    with w.acting_as("human"):
        w.hosting.disable_site("zcd-home")
    refuse(w, 403)
    w.send("0.55")
    w.store.write_error = None
    w.send("0.56")
    assert "zcd-home" not in w.state().intent.sites
    Cli(w).revive()
    assert "zcd-home" not in w.open_sites()


def test_a_site_disabled_in_the_episode_names_it_in_the_release() -> None:
    w = World.standard()
    refuse(w, 403)
    w.send("0.55")
    episode = w.run.services[OWN].labels[st.LABEL_KS_DEGRADED]
    assert w.hosting.sites["zcd-home"].release.message == f"zcd-ks-degraded={episode}"


def test_a_service_closed_on_labels_after_a_recorded_trip_waits_for_the_repair() -> None:
    w = World.standard()
    w.send("0.55")
    cli = Cli(w)
    new = cli.deploy("new-app")
    refuse(w, 403)
    assert w.send("0.56").status == 503
    assert w.run.services[new].labels[st.LABEL_PREV_INGRESS] == "all"
    assert new not in w.state().intent.services
    w.store.write_error = None  # `zcd init` restored the role; no message since
    with pytest.raises(ReviveRefused, match="repair-state"):
        cli.revive()
    assert w.run.services[new].labels[st.LABEL_PREV_INGRESS] == "all"  # still the record
    cli.repair_from_labels()
    assert w.state().intent.services[new] == st.INGRESS_ALL
    cli.revive()
    assert w.run.services[new].ingress == st.INGRESS_ALL
    assert not {st.LABEL_PREV_INGRESS, st.LABEL_KS_DEGRADED} & set(w.run.services[new].labels)
    assert st.LABEL_KS_DEGRADED not in w.run.services[OWN].labels


def test_after_a_short_refusal_the_hard_stop_applies_again_in_the_same_interval() -> None:
    w = World.standard(hard_stop="on")
    refuse(w, 403)  # e.g. a role not effective yet right after `zcd init`
    assert w.send("0.55").status == 503
    assert st.LABEL_KS_DEGRADED in w.run.services[OWN].labels
    w.store.write_error = None
    assert w.send("0.56").trip_level == 50
    # The fold landed: the episode is over.
    assert st.LABEL_KS_DEGRADED not in w.run.services[OWN].labels
    assert w.logger.find("degraded-episode", "ended")
    out = w.send("1.05")
    assert (out.status, out.trip_level) == (200, 100)
    assert w.billing.unlinks == 1


def test_never_an_unlink_while_writes_are_refused() -> None:
    w = World.standard(hard_stop="on")
    w.send("0.55")
    refuse(w, 403)
    for cost in ("1.05", "1.2"):
        w.send(cost)
        w.clock.advance(minutes=40)
    assert w.billing.unlinks == 0
    assert w.logger.find("hard-stop-skipped-state-unwritable", "alert")


def test_the_episode_label_stays_until_its_fold_landed() -> None:
    w = World.standard()
    refuse(w, 403)
    w.send("0.55")
    episode = w.run.services[OWN].labels[st.LABEL_KS_DEGRADED]
    w.store.write_error = None
    # Clearing the label fails: it stays for the next message.
    real = w.mirror.clear_degraded

    def busy(since: str, *, timeout: float | None = None) -> None:
        raise PortError("409 busy", status=409)

    w.mirror.clear_degraded = busy  # type: ignore[method-assign]
    assert w.send("0.56").status == 200
    assert w.run.services[OWN].labels[st.LABEL_KS_DEGRADED] == episode
    w.mirror.clear_degraded = real  # type: ignore[method-assign]
    w.send("0.57")
    assert st.LABEL_KS_DEGRADED not in w.run.services[OWN].labels


def test_a_repair_before_the_next_message_then_the_message_ends_the_episode() -> None:
    w = World.standard()
    refuse(w, 403)
    w.send("0.55")
    w.store.write_error = None
    cli = Cli(w)
    cli.repair_from_labels()  # `zcd doctor --repair-state` before any message
    assert w.state().trip_level == 50
    w.send("0.56")
    assert st.LABEL_KS_DEGRADED not in w.run.services[OWN].labels
    cli.revive()  # without the label: an ordinary revive
    assert w.open_services() == ALL_OPEN


def test_a_one_off_tag_is_reused_by_the_next_message_of_the_instance() -> None:
    w = World.standard()
    refuse(w, 403)
    real = w.mirror.set_degraded
    calls = {"n": 0}

    def flaky(level: int, since: str, *, timeout: float | None = None) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            raise PortError("409 own service busy", status=409)
        real(level, since, timeout=timeout)

    w.mirror.set_degraded = flaky  # type: ignore[method-assign]
    assert w.send("0.55").status == 503
    tag = w.run.services[EXPOSED].labels[st.LABEL_KS_DEGRADED]
    w.clock.advance(minutes=5)
    w.send("0.56")
    assert w.run.services[OWN].labels[st.LABEL_KS_DEGRADED] == tag
    w.store.write_error = None
    out = w.send("0.57")
    assert (out.status, out.trip_level) == (200, 50)
    assert w.state().intent.services[EXPOSED] == st.INGRESS_ALL
    Cli(w).revive()
    assert w.run.services[EXPOSED].ingress == st.INGRESS_ALL


def test_a_tag_of_another_episode_keeps_its_labels_through_a_revive() -> None:
    w = World.standard()
    refuse(w, 403)
    real = w.mirror.set_degraded

    def failing(level: int, since: str, *, timeout: float | None = None) -> None:
        raise PortError("409 own service busy", status=409)

    w.mirror.set_degraded = failing  # type: ignore[method-assign]
    w.send("0.55")
    orphan = dict(w.run.services[EXPOSED].labels)
    w.mirror.set_degraded = real  # type: ignore[method-assign]
    w._reconciler = None  # a new instance: it cannot know the first tag
    w.clock.advance(minutes=5)
    w.send("0.56")
    assert w.run.services[OWN].labels[st.LABEL_KS_DEGRADED] != orphan[st.LABEL_KS_DEGRADED]
    w.store.write_error = None
    w.send("0.57")
    assert EXPOSED not in w.state().intent.services  # never folded from a foreign tag
    Cli(w).revive()
    assert w.run.services[EXPOSED].ingress == st.INGRESS_INTERNAL
    assert w.run.services[EXPOSED].labels == orphan  # kept: the only record of `all`


def test_a_revive_ends_the_episode_for_the_instance_too() -> None:
    for later in ({"days": 3}, {"minutes": 30}):  # past the memo's age, and within it
        w = World.standard()
        refuse(w, 403)
        w.send("0.55")
        first = w.run.services[OWN].labels[st.LABEL_KS_DEGRADED]
        w.store.write_error = None
        cli = Cli(w)
        cli.repair_from_labels()
        cli.revive()  # before any kill-switch message: only the ack tells the instance
        # A person makes the blog private; the revive left the episode's labels on it.
        with w.acting_as("human"):
            w.run.set_ingress(EXPOSED, st.INGRESS_INTERNAL)
            w.run.set_labels(EXPOSED, {st.LABEL_PREV_INGRESS: "all",
                                       st.LABEL_KS_DEGRADED: first})
        w.clock.advance(**later)
        refuse(w, 403)
        out = w.send("0.55", interval=DEC)
        assert (out.status, out.result) == (503, "retry"), later  # a fresh 30 minutes
        assert w.run.services[OWN].labels[st.LABEL_KS_DEGRADED] != first, later
        w.store.write_error = None
        w.send("0.56", interval=DEC)
        assert EXPOSED not in w.state().intent.services, later
        cli.revive()
        assert w.run.services[EXPOSED].ingress == st.INGRESS_INTERNAL, later


def test_a_second_revive_with_an_equal_ack_still_ends_the_episode() -> None:
    # Two revives in one interval at the same spend and level write equal acks; the tripwire's
    # `acked_at`, stamped by every revive, still tells the instance that the episode ended.
    w = World.standard()
    w.deliver(incident_push())
    Cli(w).revive()
    first_ack = w.state().ack
    w.clock.advance(minutes=30)
    refuse(w, 403)
    w.deliver(incident_push())
    tag = w.run.services[OWN].labels[st.LABEL_KS_DEGRADED]
    w.store.write_error = None
    cli = Cli(w)
    cli.repair_from_labels()
    cli.revive()
    assert w.state().ack == first_ack  # the case this test is about
    w.clock.advance(minutes=40)
    refuse(w, 403)
    out = w.deliver(incident_push())
    assert (out.status, out.result) == (503, "retry")  # a fresh 30 minutes
    assert w.run.services[OWN].labels[st.LABEL_KS_DEGRADED] != tag


def test_an_old_memo_is_not_reused() -> None:
    w = World.standard()
    refuse(w, 403)
    real = w.mirror.set_degraded

    def failing(level: int, since: str, *, timeout: float | None = None) -> None:
        raise PortError("409 own service busy", status=409)

    w.mirror.set_degraded = failing  # type: ignore[method-assign]
    w.send("0.55")
    first = w.run.services[EXPOSED].labels[st.LABEL_KS_DEGRADED]
    w.mirror.set_degraded = real  # type: ignore[method-assign]
    w.clock.advance(hours=3)
    w.send("0.56")
    assert w.run.services[OWN].labels[st.LABEL_KS_DEGRADED] != first


def test_a_service_opened_wider_before_writes_recover_keeps_the_narrower_value() -> None:
    w = World.standard()
    refuse(w, 403)
    w.send("0.55")
    assert w.run.services[NOTES].labels[st.LABEL_PREV_INGRESS] == \
        "internal-and-cloud-load-balancing"
    Cli(w).open_manually(NOTES)  # `all` now, after the last degraded message
    w.store.write_error = None
    w.send("0.56")
    assert w.state().intent.services[NOTES] == st.INGRESS_INTERNAL_LB
    Cli(w).revive()
    assert w.run.services[NOTES].ingress == st.INGRESS_INTERNAL_LB


def test_the_episode_label_stays_while_a_listing_fails() -> None:
    w = World.standard()
    refuse(w, 403)
    w.send("0.55")
    w.store.write_error = None
    w.hosting.list_error = PortError("503 hosting", status=503)
    assert w.send("0.56").status == 500
    assert "zcd-home" not in w.state().intent.sites
    assert st.LABEL_KS_DEGRADED in w.run.services[OWN].labels  # not all of it is folded
    w.hosting.list_error = None
    w.send("0.57")
    assert w.state().intent.sites["zcd-home"].prior_version == "sites/zcd-home/versions/v1"
    assert st.LABEL_KS_DEGRADED not in w.run.services[OWN].labels


def test_a_label_of_another_episode_never_narrows_the_recorded_ingress() -> None:
    w = World.standard()
    with w.acting_as("human"):
        w.run.set_labels(EXPOSED, {st.LABEL_PREV_INGRESS: "internal-and-cloud-load-balancing",
                                   st.LABEL_KS_DEGRADED: "20261001t000000z"})
    refuse(w, 403)
    w.send("0.55")
    assert w.run.services[EXPOSED].labels[st.LABEL_PREV_INGRESS] == "all"


# ---------------------------------------------------------------------------------------------
# Through the real REST adapters
# ---------------------------------------------------------------------------------------------


def test_end_to_end_403_closes_through_the_adapters() -> None:
    g = google_world()
    g.fail("POST", rf"/upload/storage/v1/b/{BUCKET}/o", 403)
    status, _ = app_for(g).respond("POST", push("1.05"))
    assert status == 503
    assert all(s["ingress"] == st.INGRESS_INTERNAL for s in g.services.values())
    own = g.services[OWN]["labels"]
    assert own[st.LABEL_KS_LEVEL] == "100" and st.LABEL_KS_DEGRADED in own
    assert g.services[SVC_A]["labels"][st.LABEL_PREV_INGRESS] == "all"
    assert g.services[SVC_LB]["labels"][st.LABEL_PREV_INGRESS] == \
        "internal-and-cloud-load-balancing"
    assert g.releases["zcd-home"][0]["type"] == "SITE_DISABLE"
    assert g.releases["zcd-home"][0]["message"] == \
        f"{st.LABEL_KS_DEGRADED}={own[st.LABEL_KS_DEGRADED]}"
    assert g.instances[VM] == "TERMINATED"
    assert g.vm_labels[VM] == {st.LABEL_KS_DEGRADED: own[st.LABEL_KS_DEGRADED],
                               st.LABEL_PREV_STATUS: "running"}
    assert g.billing["billingEnabled"] is True
    # The prior version is still in the release history.
    assert g.releases["zcd-home"][1]["version"]["name"] == "sites/zcd-home/versions/v1"


# ---------------------------------------------------------------------------------------------
# Invariant: every closed item has an intent entry, a label or an ALERT
# ---------------------------------------------------------------------------------------------


class DegradedMachine(RuleBasedStateMachine):
    """Random messages while state writes break and heal, services open by hand or appear, and
    restore labels fail or stay behind from an earlier revive. After every step: each item the
    kill switch closed is recorded in the intent, on a label (services) or the release history
    (sites), or named by an ALERT; a prior ingress recorded while writes are refused is never
    wider than the ingress the service had right before its patch; billing is never unlinked by
    a message whose state write was refused."""

    @initialize(hard_stop=hs.sampled_from(["on", "off"]))
    def setup(self, hard_stop: str) -> None:
        self.w = World.standard(hard_stop=hard_stop)
        self.cli = Cli(self.w)
        self.mode: str | None = None
        self.label_failures: set[str] = set()
        self.hand_stopped: set[str] = set()
        self.extra = 0
        real = self.w.run.set_labels

        def set_labels(name: str, labels: Any, *, timeout: float | None = None) -> None:
            if self.w.actor == "ks" and name in self.label_failures:
                raise PortError("500 labels", status=500)
            real(name, labels, timeout=timeout)

        self.w.run.set_labels = set_labels  # type: ignore[method-assign]
        # Ingress of each service right before the kill switch's patch, per message.
        self.before: dict[str, str] = {}
        set_ingress = self.w.run.set_ingress

        def seen(name: str, ingress: str, *, timeout: float | None = None) -> None:
            if self.w.actor == "ks":
                self.before.setdefault(name, self.w.run.services[name].ingress)
            set_ingress(name, ingress, timeout=timeout)

        self.w.run.set_ingress = seen  # type: ignore[method-assign]

    @rule(cost=hs.sampled_from(["0.1", "0.55", "0.7", "1.05", "1.2"]))
    def send(self, cost: str) -> None:
        unlinks = self.w.billing.unlinks
        seen = len(self.w.timeline)
        self.before = {}
        self.w.logger.events.clear()
        out = self.w.send(cost)
        if self.mode is not None:
            assert self.w.billing.unlinks == unlinks
            assert out.status in (200, 500, 503)
            self.never_wider_than_seen()
        self.closed_now_are_recorded(self.w.timeline[seen:])
        self.w.clock.advance(minutes=20)

    @rule(mode=hs.sampled_from([None, "403", "404", "gone"]))
    def writes(self, mode: str | None) -> None:
        self.mode = mode
        if mode is None:
            self.w.store.write_error = None
        elif mode == "gone":
            bucket_gone(self.w)
        else:
            refuse(self.w, int(mode))

    @rule(name=hs.sampled_from(sorted(ALL_OPEN)), fail=hs.booleans())
    def labels(self, name: str, fail: bool) -> None:
        if fail:
            self.label_failures.add(name)
        else:
            self.label_failures.discard(name)

    @rule(name=hs.sampled_from(sorted(ALL_OPEN)))
    def open_by_hand(self, name: str) -> None:
        self.cli.open_manually(name)

    @rule()
    def revive(self) -> None:
        obj = self.w.store.objects.get(st.STATE_OBJECT)
        if self.mode is not None or obj is None:
            return
        state = st.loads(obj.data)
        if state.rebuilt or state.trip_level == 0:
            return  # `zcd revive` refuses: `zcd doctor --repair-state` first
        try:
            self.cli.revive()
        except ReviveRefused:
            self.cli.repair_from_labels()
            self.cli.revive()

    @rule(fail=hs.booleans())
    def vm_labels(self, fail: bool) -> None:
        if fail:
            self.w.compute.label_errors[PG] = PortError("403 setLabels", status=403)
        else:
            self.w.compute.label_errors.pop(PG, None)

    @rule()
    def vm_started_by_hand(self) -> None:
        with self.w.acting_as("human"):
            self.w.compute.start_instance(PG)

    @rule()
    def vm_stopped_by_hand(self) -> None:
        self.extra += 1
        name = vm(f"stopped-{self.extra}")
        with self.w.acting_as("human"):
            self.w.compute.vms[name] = "TERMINATED"
        self.hand_stopped.add(name)

    @rule(name=hs.sampled_from(sorted(ALL_OPEN)))
    def narrow_by_hand(self, name: str) -> None:
        with self.w.acting_as("human"):
            self.w.run.set_ingress(name, st.INGRESS_INTERNAL_LB)

    @rule(name=hs.sampled_from(sorted(ALL_OPEN)))
    def stale_label(self, name: str) -> None:
        """A revive that could not remove the restore label leaves `all` behind."""
        stale_all_label(self.w, name)

    @rule()
    def new_service(self) -> None:
        self.extra += 1
        with self.w.acting_as("deploy"):
            self.w.run.services[svc(f"extra-{self.extra}")] = SvcRec(st.INGRESS_ALL)

    def _recorded(self) -> tuple[set[str], set[str], set[str]]:
        obj = self.w.store.objects.get(st.STATE_OBJECT)
        if obj is None:
            return set(), set(), set()
        try:
            s = st.loads(obj.data)
        except st.StateCorrupt:
            return set(), set(), set()
        services: set[str] = set()
        sites: set[str] = set()
        vms: set[str] = set()
        for record in (s.intent, s.restore_pending):
            if record is not None:
                services |= set(record.services) | set(record.scaling)
                sites |= set(record.sites)
                vms |= set(record.vms)
        return services, sites, vms

    def closed_now_are_recorded(self, steps: list[tuple[str, str, str, Any]]) -> None:
        """Every item the kill switch closed in this message is recorded when the message is
        done: in the intent, on a label (services) or in the release history (sites), or named by
        an ALERT. Later damage (the bucket deleted) cannot take that back."""
        services, sites, vms = self._recorded()
        alerted = {e["target"] for e in self.w.logger.events
                   if e["severity"] == "ALERT" and isinstance(e.get("target"), str)}
        vm_alerts = {vm for e in self.w.logger.find("stop-vm-unrecorded", "alert")
                     for vm in e["vms"]}
        ops = [(op, target, detail) for actor, op, target, detail in steps if actor == "ks"]
        for name in {t for o, t, d in ops if o == "set-ingress" and d == st.INGRESS_INTERNAL}:
            label = self.w.run.services[name].labels.get(st.LABEL_PREV_INGRESS)
            assert name in services or label is not None or name in alerted, name
        for name in {t for o, t, _ in ops if o == "set-scaling"}:
            label = self.w.run.services[name].labels.get(st.LABEL_PREV_SCALING)
            assert name in services or label is not None or name in alerted, name
        for site in {t for o, t, _ in ops if o == "disable-site"}:
            assert site in sites or self.w.hosting.prior_version(site) is not None, site
        episode = self.w.run.services[OWN].labels.get(st.LABEL_KS_DEGRADED)
        for name in {t for o, t, _ in ops if o == "stop-vm"}:
            tag = self.w.compute.labels.get(name, {}).get(st.LABEL_KS_DEGRADED)
            assert name in vms or name in vm_alerts or (tag is not None and tag == episode), name
        # A VM a person stopped is never recorded, so never started by a revive.
        assert not vms & self.hand_stopped

    def never_wider_than_seen(self) -> None:
        """A message whose state write was refused records, for every service it closed, a prior
        ingress no wider than the one the service had right before the patch. Where the label
        write failed, the ALERT holds that value instead (an earlier label of the episode stays:
        the value the kill switch first saw)."""
        episode = self.w.run.services[OWN].labels.get(st.LABEL_KS_DEGRADED)
        unrecorded = {e["target"]: e for e in self.w.logger.find("prior-unrecorded", "alert")}
        for name, ingress in self.before.items():
            labels = self.w.run.services[name].labels
            if name in unrecorded:
                prior = unrecorded[name]["prior_ingress"]
                assert st.INGRESS_WIDTH[st.decode_ingress_label(prior)] <= \
                    st.INGRESS_WIDTH[ingress], (name, prior, ingress)
                continue
            if episode is None or labels.get(st.LABEL_KS_DEGRADED) != episode:
                continue
            recorded = st.decode_ingress_label(labels.get(st.LABEL_PREV_INGRESS))
            assert recorded is not None, name
            assert st.INGRESS_WIDTH[recorded] <= st.INGRESS_WIDTH[ingress], (name, recorded,
                                                                             ingress)

    @invariant()
    def no_label_records_internal(self) -> None:
        if not hasattr(self, "w"):
            return
        for rec in self.w.run.services.values():
            assert rec.labels.get(st.LABEL_PREV_INGRESS) not in ("internal", "")

    @invariant()
    def hand_stopped_vms_stay_stopped(self) -> None:
        if hasattr(self, "w"):
            assert all(self.w.compute.vms[n] == "TERMINATED" for n in self.hand_stopped)

    @invariant()
    def kill_switch_never_opened_anything(self) -> None:
        if hasattr(self, "w"):
            assert not [x for x in self.w.timeline if x[0] == "ks" and x[1].startswith("open-")]


DegradedMachine.TestCase.settings = settings(
    max_examples=150,
    stateful_step_count=30,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
TestDegradedStateful = DegradedMachine.TestCase
