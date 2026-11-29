"""Reconcile scenarios."""

from __future__ import annotations

import io
import json
import time
from decimal import Decimal

import pytest

from zcd_killswitch import state as st
from zcd_killswitch.ports import JsonLogger, PortError, PreconditionFailed, SystemClock
from zcd_killswitch.reconcile import MAX_ATTEMPTS

from .fakes import (
    ALL_OPEN,
    BILLING,
    DEC,
    EXPOSED,
    NOTES,
    NOV,
    OCT,
    OWN,
    PG,
    PROJECT,
    PROMPT,
    WORKER,
    Cli,
    SvcRec,
    World,
    push,
    svc,
    ts,
)


def ops(w: World, op: str) -> list[str]:
    return [target for o, target, _ in w.ks_ops() if o == op]


def first_index(w: World, op: str) -> int:
    return next(i for i, (_, o, _, _) in enumerate(w.timeline) if o == op)


def opened_by_ks(w: World) -> list[tuple[str, str, object]]:
    return [x for x in w.ks_ops() if x[0].startswith("open-")]


# ---------------------------------------------------------------------------------------------
# 0 / 50 / 100
# ---------------------------------------------------------------------------------------------


def test_level_0_closes_nothing(world: World) -> None:
    out = world.send("0.3")
    assert (out.status, out.level, out.trip_level) == (200, 0, 0)
    assert world.open_services() == ALL_OPEN and world.open_sites() == {"zcd-home"}
    assert world.state().last_interval_seen == NOV
    assert world.run.services[OWN].labels[st.LABEL_KS_LEVEL] == "0"


def test_level_50_reversible_stops_only(world: World) -> None:
    out = world.send("0.55")
    assert (out.status, out.level, out.trip_level) == (200, 50, 50)
    assert not world.open_services() and not world.open_sites() and not world.running_vms()
    assert world.billing.unlinks == 0
    s = world.state()
    assert s.intent is not None and set(s.intent.services) == ALL_OPEN
    assert WORKER not in s.intent.services  # was internal already: nothing to restore
    assert s.intent.vms == [PG] and s.intent.sites["zcd-home"].prior_version
    assert s.intent.billing_account is None
    assert world.run.services[OWN].labels[st.LABEL_KS_LEVEL] == "50"
    assert world.run.services[OWN].ingress == st.INGRESS_INTERNAL


def test_level_100_unlinks_last_with_hard_stop_on(world: World) -> None:
    out = world.send("1.02")
    assert (out.status, out.trip_level) == (200, 100)
    assert world.billing.unlinks == 1
    s = world.state()
    assert s.intent is not None
    assert (s.intent.billing_account, s.intent.status) == (BILLING, st.STATUS_DONE)
    # Unlink is the last closing action.
    assert [o for o, _, _ in world.ks_ops() if o in ("set-ingress", "disable-site", "stop-vm",
                                                     "unlink-billing")][-1] == "unlink-billing"


def test_level_100_without_hard_stop_does_not_unlink() -> None:
    w = World.standard(hard_stop="off")
    assert w.send("5").trip_level == 100
    assert w.billing.unlinks == 0 and not w.open_services()
    assert w.state().intent.billing_account == BILLING  # recorded anyway at 100


# ---------------------------------------------------------------------------------------------
# Duplicates, reorder, late and month change
# ---------------------------------------------------------------------------------------------


def test_duplicate_message_id_is_idempotent(world: World) -> None:
    body = push("0.55", message_id="42")
    world.deliver(body)
    snapshot, n_ops = world.store.objects[st.STATE_OBJECT], len(world.ks_ops())
    assert world.deliver(body).status == 200
    assert world.store.objects[st.STATE_OBJECT] == snapshot
    assert len(world.ks_ops()) == n_ops
    assert len(world.history()) == 1


def test_duplicate_content_with_new_message_id_is_idempotent(world: World) -> None:
    world.send("0.55")
    snapshot, n_ops = world.store.objects[st.STATE_OBJECT], len(world.ks_ops())
    world.clock.advance(minutes=20)
    world.send("0.55")  # Real messages repeat: identical content every ~20 min, new messageId
    assert world.store.objects[st.STATE_OBJECT] == snapshot
    assert len(world.ks_ops()) == n_ops
    assert len(world.history()) == 1


def test_reorder_lower_after_higher_keeps_level(world: World) -> None:
    world.send("1.10")
    world.send("0.55")  # older notification delivered later
    world.send("0.10")
    assert world.state().trip_level == 100
    assert world.billing.unlinks == 1
    assert [e["cost"] for e in world.history()] == ["1.1", "0.55", "0.1"]


def test_late_100_of_prior_interval_reversible_only_no_unlink(world: World) -> None:
    world.send("0.05", interval=NOV)
    out = world.send("1.40", interval=OCT)  # late October 100%
    assert out.trip_level == 50
    assert world.billing.unlinks == 0
    assert not world.open_services()
    assert world.logger.find("late-prior-interval", "alert")
    assert world.state().last_interval_seen == NOV
    assert world.state().trip_interval == OCT


def test_month_change_while_tripped_stays_closed(world: World, cli: Cli) -> None:
    world.send("0.6", interval=OCT)
    cli.open_manually(EXPOSED)
    out = world.send("0", interval=NOV)  # new month, zero spend
    assert out.trip_level == 50
    assert EXPOSED not in world.open_services()
    assert world.state().last_interval_seen == NOV


def test_new_service_after_trip_is_closed_and_recorded_first(world: World, cli: Cli) -> None:
    world.send("0.55")
    new = cli.deploy("fresh-blog")
    world.clock.advance(minutes=20)
    world.send("0.55")
    assert new not in world.open_services()
    assert world.state().intent.services[new] == st.INGRESS_ALL
    # The intent write recording the new service lands before its patch.
    writes = [i for i, (a, o, t, _) in enumerate(world.timeline) if a == "ks" and o == "store"
              and t == st.STATE_OBJECT]
    patch = next(i for i, (a, o, t, _) in enumerate(world.timeline)
                 if a == "ks" and o == "set-ingress" and t == new)
    assert any(i < patch for i in writes[2:])


def test_manually_opened_service_is_closed_again_prior_kept(world: World) -> None:
    world.send("0.55")
    world.run.set_ingress(NOTES, st.INGRESS_ALL)  # human opens it with another ingress
    world.send("0.55")
    assert NOTES not in world.open_services()
    # The first recorded prior ingress stays authoritative.
    assert world.state().intent.services[NOTES] == st.INGRESS_INTERNAL_LB
    assert world.run.services[NOTES].labels[st.LABEL_PREV_INGRESS] == \
        "internal-and-cloud-load-balancing"


# ---------------------------------------------------------------------------------------------
# Re-arm (soft after 50%, hard after 100%), raise_budget, budget reset
# ---------------------------------------------------------------------------------------------


def test_soft_rearm_after_50(world: World, cli: Cli) -> None:
    world.send("0.55")
    cli.revive()
    assert world.open_services() == ALL_OPEN
    for cost in ("0.55", "0.80", "0.99"):
        world.send(cost)
        assert world.state().trip_level == 0, cost  # growth < 0.5·B, below absolute 1.0
    assert world.open_services() == ALL_OPEN
    world.send("1.00")  # the hard threshold stayed absolute (relative 50 would be 1.05)
    assert world.state().trip_level == 100


def test_hard_rearm_after_100() -> None:
    w = World.standard(hard_stop="off")
    cli = Cli(w)
    w.send("1.20")
    cli.revive()
    w.send("1.69")
    assert w.state().trip_level == 0
    w.send("1.70")
    assert w.state().trip_level == 50
    w.send("2.20")
    assert w.state().trip_level == 100


def test_revive_at_50_then_unlink_at_1_00(world: World, cli: Cli) -> None:
    """Revive at 50% must not lose the unlink at 1.00 €."""
    world.send("0.55")
    cli.revive()
    world.send("0.99")
    assert world.billing.unlinks == 0 and world.state().trip_level == 0
    world.send("1.00")
    assert world.state().trip_level == 100
    assert world.billing.unlinks == 1


def test_raise_budget_late_message_with_old_budget(world: World, cli: Cli) -> None:
    world.send("0.55")
    world.clock.current = ts("2026-11-20T12:00:00Z")
    cli.revive(mode=st.MODE_RAISE_BUDGET, amount="3")
    late = "2026-11-20T12:20:00.000Z"
    world.send("0.6", budget="1", publish_time=late)  # old budgetAmount, published in the hour
    assert world.state().trip_level == 0 and world.open_services() == ALL_OPEN
    world.send("1.5", budget="1", publish_time=late)
    assert world.state().trip_level == 50 and not world.open_services()


def test_raise_budget_fresh_messages_use_raised_thresholds(world: World, cli: Cli) -> None:
    world.send("1.05")
    world.clock.current = ts("2026-11-21T09:00:00Z")
    cli.revive(mode=st.MODE_RAISE_BUDGET, amount="3")
    assert world.billing.account == BILLING  # re-linked to the intent's account
    world.clock.advance(hours=2)
    world.send("1.4", budget="3")
    assert world.state().trip_level == 0
    world.send("3.0", budget="3")
    assert world.state().trip_level == 100 and world.billing.unlinks == 2


def test_raise_budget_late_prior_interval_needs_growth() -> None:
    """Invariant 4 in raise_budget mode: an acknowledged previous interval does not close again
    without spend growth, even when its spend is above 0.5 × the raised amount."""
    w = World.standard(hard_stop="off", now="2026-10-30T12:00:00Z")
    cli = Cli(w)
    w.send("1.2", interval=OCT)
    w.clock.current = ts("2026-11-01T09:00:00Z")
    w.send("0", interval=NOV)
    cli.revive(mode=st.MODE_RAISE_BUDGET, amount="2")  # refusal rule: 0.5·2 > 0 (Nov cost)
    w.clock.advance(hours=2)
    w.send("1.2", budget="2", interval=OCT)  # late October, same spend as acknowledged
    assert w.state().trip_level == 0 and w.open_services() == ALL_OPEN
    w.send("1.3", budget="2", interval=OCT)  # October spend grew past 0.5·2
    assert w.state().trip_level == 50
    assert w.state().ack.mode == st.MODE_RAISE_BUDGET
    w.send("0.1", budget="2", interval="2026-09-01T07:00:00Z")  # older than any acked cost
    assert w.logger.find("message")[-1]["rule"] == "acked-old-interval"


def test_budget_reset_absolute_thresholds_apply_again(world: World, cli: Cli) -> None:
    world.send("1.05")
    world.clock.current = ts("2026-11-21T09:00:00Z")
    cli.revive(mode=st.MODE_RAISE_BUDGET, amount="3")
    cli.budget_reset()
    ack = world.state().ack
    assert (ack.mode, ack.budget_amount, ack.raised_at) == (st.MODE_REARM, None, None)
    world.clock.current = ts("2026-12-02T09:00:00Z")
    world.send("0.4", budget="1", interval=DEC)
    assert world.state().trip_level == 0
    world.send("1.0", budget="1", interval=DEC)  # 1·B with B = 1 again
    assert world.state().trip_level == 100


# ---------------------------------------------------------------------------------------------
# Intent, crashes, revive interplay
# ---------------------------------------------------------------------------------------------


def test_intent_written_before_any_action(world: World) -> None:
    n_before = len(world.store.state_writes())
    world.send("1.5")
    writes = world.store.state_writes()[n_before:]
    first, second = writes[0], writes[1]
    assert first.trip_level == 0 and first.intent is not None
    assert first.intent.billing_account == BILLING and set(first.intent.services) == ALL_OPEN
    assert second.trip_level == 100
    first_action = min(first_index(world, op) for op in ("set-ingress", "disable-site", "stop-vm"))
    first_write = next(i for i, (a, o, t, _) in enumerate(world.timeline)
                       if a == "ks" and o == "store" and t == st.STATE_OBJECT)
    assert first_write < first_action
    unlinking = next(s for s in writes if s.intent.status == st.STATUS_UNLINKING)
    assert unlinking.intent.billing_account == BILLING
    assert unlinking.intent.unlink_requested_at == st.format_ts(world.clock.now())
    assert first.intent.unlink_requested_at is None  # only the unlinking write sets it


def test_crash_after_intent_next_message_completes(world: World) -> None:
    calls = {"n": 0}

    def crash_on_second_state_write(name: str, data: bytes) -> Exception | None:
        if name == st.STATE_OBJECT:
            calls["n"] += 1
            if calls["n"] == 2:
                return PortError("instance killed")
        return None

    world.store.write_error = crash_on_second_state_write
    out = world.send("0.55")
    assert out.status >= 500
    s = world.state()
    assert s.trip_level == 0 and s.intent is not None  # intent landed, level did not
    assert world.open_services() == ALL_OPEN  # nothing closed before trip_level rose
    world.store.write_error = None
    out = world.send("0.55")
    assert (out.status, out.trip_level) == (200, 50)
    assert not world.open_services()


def test_crash_after_unlink_revive_uses_intent(world: World, cli: Cli) -> None:
    def fail_done(name: str, data: bytes) -> Exception | None:
        if name == st.STATE_OBJECT and b'"status": "done"' in data:
            return PortError("GCS unavailable after unlink")
        return None

    world.store.write_error = fail_done
    world.send("1.2")
    world.store.write_error = None
    assert world.billing.unlinks == 1 and world.billing.account is None
    s = world.state()
    assert s.intent.status == st.STATUS_UNLINKING and s.intent.billing_account == BILLING
    cli.revive()
    assert world.billing.account == BILLING
    assert world.open_services() == ALL_OPEN
    assert world.open_sites() == {"zcd-home"} and world.running_vms() == {PG}
    after = world.state()
    assert after.trip_level == 0 and after.restore_pending is None and after.intent is None
    assert not any(st.LABEL_PREV_INGRESS in r.labels for r in world.run.services.values())
    assert any(n.startswith(st.TRIPS_PREFIX) for n in world.store.objects)


def test_message_mid_revive_closes_nothing(world: World, cli: Cli) -> None:
    world.send("0.55")
    cli.revive_begin()
    cli.restore_next()
    restored_one = set(world.open_services())
    world.send("0.55")  # same spend arrives mid-revive
    world.send("0.70")
    assert world.state().trip_level == 0
    assert world.open_services() == restored_one
    while cli.restore_next():
        world.send("0.80")
    cli.revive_finish()
    assert world.open_services() == ALL_OPEN and not opened_by_ks(world)


def test_retrip_mid_restore_keeps_unrestored_items(world: World, cli: Cli) -> None:
    world.send("0.55")
    cli.revive_begin()
    cli.restore_next()  # only my-blog restored
    world.send("1.10")  # spend grew: trips again while restore is unfinished
    s = world.state()
    assert s.trip_level == 100
    assert set(s.intent.services) == ALL_OPEN  # unrestored ones carried over from restore_pending
    assert "zcd-home" in s.intent.sites and PG in s.intent.vms
    cli.revive()
    assert world.open_services() == ALL_OPEN and world.running_vms() == {PG}


def test_concurrent_revive_during_message_closes_nothing(world: World, cli: Cli) -> None:
    """412: a revive lands between the state read and enforcement; the attempt restarts with
    the fresh ack and closes nothing."""
    world.send("0.55")
    cli.revive()
    cli.open_manually(WORKER)  # unrelated: stays open
    world.run.on_list = lambda: None
    world.send("0.6")
    assert world.state().trip_level == 0

    # Trip again, then race a revive against an enforcement-only message.
    world.send("1.05")
    assert world.state().trip_level == 100
    world.run.on_list = lambda: cli.revive()
    out = world.send("1.05")
    assert out.status == 200
    assert world.state().trip_level == 0
    assert world.open_services() == ALL_OPEN | {WORKER}
    assert world.logger.find("state-cas", "conflict")


def test_412_race_retries_and_recomputes(world: World) -> None:
    def concurrent_writer(name: str) -> None:
        if name == st.STATE_OBJECT:
            obj = world.store.objects[name]
            world.store.put(name, obj.data)  # same content, new generation

    world.store.before_next_write = concurrent_writer
    out = world.send("0.55")
    assert (out.status, out.trip_level) == (200, 50)
    assert len(world.logger.find("state-cas", "conflict")) == 1
    assert not world.open_services()


def test_412_forever_answers_retry(world: World) -> None:
    def always(name: str, data: bytes) -> Exception | None:
        return PreconditionFailed("412") if name == st.STATE_OBJECT else None

    world.store.write_error = always
    out = world.send("0.55")
    assert (out.status, out.result) == (503, "retry")
    assert len(world.logger.find("state-cas", "conflict")) == MAX_ATTEMPTS
    assert world.open_services() == ALL_OPEN


# ---------------------------------------------------------------------------------------------
# Mirrors and identity
# ---------------------------------------------------------------------------------------------


def test_prev_ingress_mirror_only_if_absent_never_internal(world: World) -> None:
    world.run.services[PROMPT].labels[st.LABEL_PREV_INGRESS] = "internal-and-cloud-load-balancing"
    world.run.services[EXPOSED].labels["zcd-project"] = "my-blog"
    world.send("0.55")
    labels = {n: r.labels.get(st.LABEL_PREV_INGRESS) for n, r in world.run.services.items()}
    assert labels[EXPOSED] == "all"
    assert world.run.services[EXPOSED].labels["zcd-project"] == "my-blog"  # merged
    assert labels[PROMPT] == "internal-and-cloud-load-balancing"  # existing one not overwritten
    assert labels[NOTES] == "internal-and-cloud-load-balancing"
    assert labels[WORKER] is None and labels[OWN] is None
    assert "internal" not in labels.values()
    # Close first, mirror after: the prior ingress is already in the intent.
    tl = [(o, t) for a, o, t, _ in world.timeline if a == "ks" and t == EXPOSED]
    assert tl.index(("set-ingress", EXPOSED)) < tl.index(("set-labels", EXPOSED))


def test_self_excluded_by_identity_forged_label_does_not_exclude(world: World) -> None:
    world.run.services[OWN].ingress = st.INGRESS_ALL  # even if it were open
    forged = svc("zcd-killswitch")  # same short name, other region
    world.run.services[forged] = SvcRec(st.INGRESS_ALL, {st.LABEL_KS_LEVEL: "0",
                                                         "zcd-purpose": "killswitch"})
    labelled = svc("sneaky")
    world.run.services[labelled] = SvcRec(st.INGRESS_ALL, {st.LABEL_KS_LEVEL: "0"})
    world.send("0.55")
    assert world.run.services[OWN].ingress == st.INGRESS_ALL  # own service untouched
    assert OWN not in ops(world, "set-ingress")
    assert world.run.services[forged].ingress == st.INGRESS_INTERNAL
    assert world.run.services[labelled].ingress == st.INGRESS_INTERNAL


def test_mirror_written_before_enforcement(world: World) -> None:
    world.send("0.55")
    mirror = first_index(world, "mirror-ks-level")
    for op in ("set-ingress", "disable-site", "stop-vm", "set-labels"):
        assert mirror < first_index(world, op)


def test_mirror_failure_still_enforces_and_asks_for_redelivery(world: World) -> None:
    world.mirror.error = PortError("403")
    out = world.send("0.55")
    assert out.status == 500 and out.trip_level == 50
    assert not world.open_services()


# ---------------------------------------------------------------------------------------------
# Missing / corrupt / unreadable state
# ---------------------------------------------------------------------------------------------


def test_missing_state_rebuilt_with_if_generation_match_0() -> None:
    w = World.standard(with_state=False)
    w.run.services[OWN].labels[st.LABEL_KS_LEVEL] = "50"
    w.run.services[EXPOSED].ingress = st.INGRESS_INTERNAL
    w.run.services[EXPOSED].labels[st.LABEL_PREV_INGRESS] = "all"
    w.run.set_ingress(PROMPT, st.INGRESS_ALL)  # opened by somebody while state was gone
    out = w.send("0.1")  # level 0 message
    name, if_gen, data = w.store.writes[0]
    assert (name, if_gen) == (st.STATE_OBJECT, 0)
    rebuilt = st.loads(data)
    assert rebuilt.rebuilt is True and rebuilt.trip_level == 50
    assert rebuilt.intent.services == {EXPOSED: st.INGRESS_ALL}
    assert out.trip_level == 50
    assert not w.open_services()  # fail closed: enforcement from the mirrored level
    assert w.state().intent.services[PROMPT] == st.INGRESS_ALL  # recorded before closing
    assert w.state().rebuilt is True  # only `zcd doctor --repair-state` clears it
    assert not opened_by_ks(w)


def test_late_prior_interval_right_after_rebuild_never_unlinks() -> None:
    """Rebuilt state has no last_interval_seen: the clock's billing month is the reference."""
    w = World.standard(with_state=False, now="2026-11-03T10:00:00Z")
    out = w.send("1.5", interval=OCT)  # late October 100%, first message after the rebuild
    assert out.trip_level == 50 and w.billing.unlinks == 0
    assert w.logger.find("late-prior-interval", "alert")
    assert w.state().last_interval_seen == OCT
    w.send("1.0", interval=NOV)  # 100% of the current month: now the hard stop applies
    assert w.state().trip_level == 100 and w.billing.unlinks == 1


def test_unlink_after_rebuild_needs_fresh_billing_account() -> None:
    w = World.standard(with_state=False)
    w.run.services[OWN].labels[st.LABEL_KS_LEVEL] = "100"
    w.send("0.6")  # current interval at 50: no unlink, no billing account
    assert w.billing.unlinks == 0 and w.state().intent.billing_account is None
    w.send("1.1")  # 100 reached in the current interval
    s = w.state()
    assert w.billing.unlinks == 1
    assert s.intent.billing_account == BILLING and s.trip_interval == NOV


def test_corrupt_state_moved_aside_then_base_level() -> None:
    w = World.standard()
    w.send("0.55")
    w.store.put(st.STATE_OBJECT, b'{"schema": 1, "trip_level": 0, "ack": {"mode": "rea')
    w.run.services[OWN].labels[st.LABEL_KS_LEVEL] = "0"  # e.g. a revive had set it
    for name in (EXPOSED, PROMPT):
        w.run.services[name].ingress = st.INGRESS_ALL
    corrupt_gen = w.store.objects[st.STATE_OBJECT].generation
    out = w.send("0.55")  # same spend as acked; base level applies → 50
    names = [n for n, _, _ in w.store.writes]
    aside = next(n for n in names if n.startswith(st.CORRUPT_PREFIX))
    assert w.store.objects[aside].data.startswith(b'{"schema": 1, "trip_level": 0')
    assert names.index(aside) < max(i for i, n in enumerate(names) if n == st.STATE_OBJECT)
    rebuild_write = next(x for x in w.store.writes
                         if x[0] == st.STATE_OBJECT and x[1] == corrupt_gen)
    assert st.loads(rebuild_write[2]).rebuilt is True
    assert (out.level, out.rule, out.trip_level) == (50, "base", 50)
    assert not w.open_services()
    assert w.logger.find("state", "rebuilt-corrupt")


def test_schema_invalid_state_is_treated_as_corrupt(world: World) -> None:
    doc = json.loads(world.store.objects[st.STATE_OBJECT].data)
    doc["trip_level"] = 75
    world.store.put(st.STATE_OBJECT, json.dumps(doc).encode())
    out = world.send("0.1")
    assert out.status == 200
    assert world.state().rebuilt is True
    assert any(n.startswith(st.CORRUPT_PREFIX) for n in world.store.objects)


def test_state_read_error_answers_retry_without_action(world: World) -> None:
    world.store.read_error = PortError("503 backend")
    out = world.send("5")
    assert (out.status, out.result) == (503, "retry")
    assert world.open_services() == ALL_OPEN and world.billing.unlinks == 0


def test_rebuild_without_ks_level_mirror_answers_retry() -> None:
    """Only the `zcd-ks-level` mirror is required to rebuild: without it, 503 and nothing
    is written or touched."""
    w = World.standard(with_state=False)
    w.mirror.error = PortError("503 run", status=503)
    out = w.send("0.55")
    assert (out.status, out.result) == (503, "retry")
    assert "zcd-ks-level" in out.errors[0]
    assert st.STATE_OBJECT not in w.store.objects
    assert w.open_services() == ALL_OPEN


def test_rebuild_with_unreadable_evidence_still_rebuilds_and_closes() -> None:
    """Unreadable evidence sources add no evidence; the rebuild still happens from what can
    be read, and the message still closes everything it can see."""
    w = World.standard(with_state=False)
    w.run.services[OWN].labels[st.LABEL_KS_LEVEL] = "50"
    w.hosting.list_error = PortError("403 hosting", status=403)
    w.mirror.hard_stop_error = PortError("503 crm", status=503)
    w.run.on_list = lambda: (_ for _ in ()).throw(PortError("503 run", status=503))
    out = w.send("0.1")
    rebuilt = st.loads(next(d for n, _, d in w.store.writes if n == st.STATE_OBJECT))
    assert rebuilt.rebuilt and rebuilt.trip_level == 50
    assert rebuilt.hard_stop.mode == "off"  # consent unknown: never unlink on it
    assert w.logger.find("rebuild-evidence", "unreadable")
    assert w.logger.find("rebuild-hard-stop", "unreadable")[0]["severity"] == "ALERT"
    # Services were listable again for enforcement; sites still were not: 500, redelivery.
    assert out.status == 500 and any("list sites" in e for e in out.errors)
    assert not w.open_services()


# ---------------------------------------------------------------------------------------------
# Garbage, parallelism, partial failures, history, logs
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("body", [b"", b"\x00\x01", b'{"message": {"data": "!!"}}',
                                  b'{"subscription": "x"}'])
def test_garbage_is_acked_and_sampled_once_per_hour(world: World, body: bytes) -> None:
    out = world.deliver(body)
    assert (out.status, out.result) == (200, "rejected")
    world.deliver(body)
    world.clock.advance(minutes=30)
    world.reconciler(max_workers=16)  # a restarted instance forgets its in-memory memo
    world.deliver(body)
    rejected = [n for n in world.store.objects if n.startswith(st.REJECTED_PREFIX)]
    assert len(rejected) == 1
    sample = json.loads(world.store.objects[rejected[0]].data)
    assert sample["reason"] and sample["truncated"] is False
    world.clock.advance(hours=1)
    world.deliver(body)
    assert len([n for n in world.store.objects if n.startswith(st.REJECTED_PREFIX)]) == 2
    assert world.open_services() == ALL_OPEN and world.state().trip_level == 0


def test_garbage_while_tripped_does_not_touch_anything(world: World) -> None:
    world.send("0.55")
    n_ops = len([o for o in world.ks_ops() if o[0] != "store"])
    world.deliver(b"garbage" * 20000)
    assert len([o for o in world.ks_ops() if o[0] != "store"]) == n_ops
    sample = json.loads(next(o.data for n, o in world.store.objects.items()
                             if n.startswith(st.REJECTED_PREFIX)))
    assert sample["truncated"] is True


def test_parallel_patch_10_services_within_60_seconds() -> None:
    """A patch takes ~3–5 s. Fake LRO of 0.5 s = 5 s at 1:10 scale; 60 s budget → 6 s."""
    w = World.standard()
    for i in range(10):
        w.run.services[svc(f"blog-{i}")] = SvcRec(st.INGRESS_ALL)
    w.run.patch_delay = 0.5
    started = time.monotonic()
    out = w.send("0.55")
    elapsed = time.monotonic() - started
    assert out.status == 200 and not w.open_services()
    assert elapsed < 6.0
    assert elapsed < 0.5 * 13 / 3  # clearly parallel (13 sequential patches would be 6.5 s)


def test_one_failing_patch_does_not_stop_others(world: World) -> None:
    world.run.fail_patch = {PROMPT}
    out = world.send("0.55")
    assert (out.status, out.result) == (500, "partial")
    assert world.open_services() == {PROMPT}
    assert not world.open_sites() and not world.running_vms()
    world.run.fail_patch = set()
    assert world.send("0.55").status == 200 and not world.open_services()


def test_listing_failure_still_raises_level_and_mirror(world: World) -> None:
    world.run.list_error = PortError("503 list")
    out = world.send("0.55")
    assert out.status == 500 and out.trip_level == 50
    assert world.run.services[OWN].labels[st.LABEL_KS_LEVEL] == "50"  # CI refuses deploys
    world.run.list_error = None
    world.send("0.55")
    assert not world.open_services()
    assert set(world.state().intent.services) == ALL_OPEN


def test_unlink_failure_answers_retry_and_next_message_finishes(world: World) -> None:
    world.billing.unlink_error = PortError("503")
    assert world.send("1.2").status == 500
    assert world.state().intent.status == st.STATUS_UNLINKING
    world.billing.unlink_error = None
    assert world.send("1.2").status == 200
    assert world.billing.unlinks == 1 and world.state().intent.status == st.STATUS_DONE


def test_billing_info_failure_at_trip_is_retried_later(world: World) -> None:
    world.billing.info_error = PortError("503")
    out = world.send("1.2")
    assert out.status == 500 and out.trip_level == 100 and world.billing.unlinks == 0
    assert world.state().intent.billing_account is None
    world.billing.info_error = None
    world.send("1.2")
    assert world.billing.unlinks == 1 and world.state().intent.billing_account == BILLING


def test_missing_site_version_config_still_disables(world: World) -> None:
    world.hosting.sites["zcd-home"].versions.clear()
    world.send("0.55")
    site = world.state().intent.sites["zcd-home"]
    assert site.prior_version == "sites/zcd-home/versions/v1" and site.config_json is None
    assert not world.open_sites()


def test_history_one_record_per_spend_value_per_month(world: World) -> None:
    for cost in ("0", "0", "0.02", "0.02", "0.03"):
        world.send(cost, budget="10")
    world.send("0.4", budget="10", interval=OCT)
    assert [e["cost"] for e in world.history(NOV)] == ["0", "0.02", "0.03"]
    assert [e["cost"] for e in world.history(OCT)] == ["0.4"]


def test_history_write_failure_is_not_fatal(world: World) -> None:
    world.store.write_error = lambda n, d: PortError("503") if n.startswith("history/") else None
    assert world.send("0.1").status == 200
    world.store.write_error = None
    world.send("0.1")
    assert len(world.history()) == 1  # self-heals on the next identical message


def test_history_412_is_retried(world: World) -> None:
    world.send("0.1")
    name = st.history_object_name(NOV)

    def bump(n: str) -> None:
        if n == name:
            world.store.put(n, world.store.objects[n].data)

    world.store.before_next_write = bump
    world.send("0.2")
    assert [e["cost"] for e in world.history()] == ["0.1", "0.2"]


def test_logs_carry_trip_key_action_latency_result() -> None:
    w = World.standard()
    stream = io.StringIO()
    w.logger = JsonLogger(stream)  # type: ignore[assignment]
    w.send("0.55")
    records = [json.loads(line) for line in stream.getvalue().splitlines()]
    closes = [r for r in records if r["action"] == "close-service"]
    assert closes and all(r["trip_key"] == f"{NOV}/50" and "latency_ms" in r
                          and r["result"] == "ok" for r in closes)
    final = records[-1]
    assert final["action"] == "message" and final["severity"] == "INFO"
    assert isinstance(final["latency_ms"], int)


def test_unexpected_exception_never_crashes_handler(world: World) -> None:
    def boom() -> None:
        raise RuntimeError("bug in an adapter")

    world.run.on_list = boom
    world.store.objects.pop(st.STATE_OBJECT)
    out = world.send("0.55")
    assert (out.status, out.result) == (500, "error")


def test_system_clock_is_utc() -> None:
    clock = SystemClock()
    assert clock.now().utcoffset().total_seconds() == 0 and clock.monotonic() > 0


def test_unlink_only_in_current_interval_with_trip_interval() -> None:
    w = World.standard(hard_stop="off")
    w.send("1.2", interval=OCT)
    assert w.state().trip_interval == OCT
    # Hard stop switched on later (CLI writes state); next month's spend is low: no unlink.
    s = w.state()
    s.hard_stop.mode = "on"
    w.store.put(st.STATE_OBJECT, st.dumps(s))
    w.send("0.1", interval=NOV)
    assert w.billing.unlinks == 0
    w.send("1.0", interval=NOV)  # 100 again, now in the current interval
    assert w.state().trip_interval == NOV and w.billing.unlinks == 1


def test_unknown_ingress_value_is_recorded_as_all(world: World) -> None:
    odd = svc("odd")
    world.run.services[odd] = SvcRec("INGRESS_TRAFFIC_UNSPECIFIED")
    world.send("0.55")
    assert world.state().intent.services[odd] == st.INGRESS_ALL
    assert world.run.services[odd].labels[st.LABEL_PREV_INGRESS] == "all"


def test_project_and_identity_constants() -> None:
    assert OWN.startswith(f"projects/{PROJECT}/") and Decimal("1") == World().budget
