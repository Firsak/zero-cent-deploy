"""Hypothesis stateful tests: random sequences of budget notifications, revives,
deploys and state damage against the real reconciler and in-memory fakes.

Invariants, checked after every step in BOTH revive modes:
1. nothing opens except via revive (the kill switch never issues an opening call, and nothing
   closed before a message is open after it);
2. trip_level never decreases except via revive;
3. unlink only with hard_stop=on, level 100 in the current interval and a recorded intent
   (checked at the moment of the unlink call);
4. after revive nothing closes without spend growth or an unfired absolute threshold ("unfired"
   is tracked by the machine itself, so a second revive in the same interval cannot make a fired
   100 % look unfired);
5. after a budget reset (re-init after --raise-budget) the absolute thresholds 1·B apply again.
Extra checks: trip_level follows an independent oracle of `level(msg)`; after a successful
message at level ≥ 50 everything is closed, except services on a runtime SA the kill switch may not
act as (those are ALERTs and never fail the message); after a human re-links billing
that the kill switch unlinked, no second unlink happens in the same trip interval.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal

from hypothesis import HealthCheck, event, settings
from hypothesis import strategies as hs
from hypothesis.stateful import (
    RuleBasedStateMachine,
    initialize,
    invariant,
    precondition,
    rule,
)

from zcd_killswitch import state as st

from .fakes import COMPUTE_SA, OWN, Cli, World, auto_threshold, prior_ack, push

INTERVALS = [
    "2026-10-01T07:00:00Z",
    "2026-11-01T07:00:00Z",
    "2026-12-01T08:00:00Z",
    "2027-01-01T08:00:00Z",
    "2027-02-01T08:00:00Z",
    "2027-03-01T08:00:00Z",
]
ONE = Decimal("1")


@dataclass
class Msg:
    body: bytes
    interval: str
    cost: Decimal
    budget: Decimal
    publish_time: datetime


def _ratio(spend: Decimal, budget: Decimal) -> int:
    return 100 if spend >= budget else 50 if spend * 2 >= budget else 0


def _spend(m: Msg) -> Decimal:
    thr = auto_threshold(m.cost, m.budget)
    return m.cost if thr is None else max(m.cost, thr * m.budget)


def oracle_level(m: Msg, ack: st.Ack | None) -> int:
    """Level with ack, written independently from `reconcile.level`."""
    budget, spend = m.budget, _spend(m)
    if budget <= 0:
        return 0
    if ack is None:
        return _ratio(spend, budget)
    interval = st.parse_ts(m.interval)
    through = st.parse_ts(ack.acked_through_interval) if ack.acked_through_interval else None
    costs = {st.parse_ts(k): v for k, v in ack.cost_at_ack.items()}
    acked = through is not None and interval <= through
    if ack.mode == st.MODE_RAISE_BUDGET:
        if acked and costs and interval < min(costs):
            return 0
        if acked and interval in costs and m.cost <= costs[interval]:
            return 0
        eff = budget
        assert ack.raised_at is not None and ack.budget_amount is not None
        if m.publish_time <= st.parse_ts(ack.raised_at) + timedelta(hours=1):
            eff = max(budget, ack.budget_amount)
        return _ratio(spend, eff)
    if not acked:
        return _ratio(spend, budget)
    if interval in costs:
        c0 = costs[interval]
        if ack.tripped_level == 100:
            return 100 if m.cost >= c0 + budget else 50 if m.cost >= c0 + budget / 2 else 0
        if ack.tripped_level == 50:
            return 100 if spend >= budget else 50 if m.cost >= c0 + budget / 2 else 0
        return _ratio(spend, budget)
    if costs and interval < min(costs):
        return 0
    return _ratio(spend, budget)


def closing_justified(m: Msg, ack: st.Ack, fired_100: set[datetime]) -> bool:
    """Invariant 4 in its own words: spend growth over what revive acknowledged, a new interval
    reaching a threshold, or an absolute threshold that had not fired. `fired_100`: intervals in
    which the machine saw level 100 reached before the latest revive."""
    interval = st.parse_ts(m.interval)
    through = st.parse_ts(ack.acked_through_interval) if ack.acked_through_interval else None
    costs = {st.parse_ts(k): v for k, v in ack.cost_at_ack.items()}
    spend = _spend(m)
    if ack.mode == st.MODE_RAISE_BUDGET:
        assert ack.budget_amount is not None and ack.raised_at is not None
        eff = m.budget
        if m.publish_time <= st.parse_ts(ack.raised_at) + timedelta(hours=1):
            eff = max(m.budget, ack.budget_amount)
        grew = interval not in costs or m.cost > costs[interval]
        return grew and spend * 2 >= eff
    if through is None or interval > through:
        return spend * 2 >= m.budget
    if interval in costs:
        grew = m.cost > costs[interval]
        # The hard 100 % of the acknowledged interval is "unfired" only if it never fired
        # there, whatever a later revive of the same interval wrote into `tripped_level`.
        unfired_absolute = (ack.tripped_level < 100 and spend >= m.budget
                            and not (interval == through and interval in fired_100))
        return grew or unfired_absolute
    return False


class KillSwitchMachine(RuleBasedStateMachine):
    @initialize(hard_stop=hs.sampled_from(["on", "off"]))
    def setup(self, hard_stop: str) -> None:
        self.w = World.standard(hard_stop=hard_stop, now="2026-10-02T00:00:00Z")
        self.cli = Cli(self.w)
        self.month = 0
        self.spend = {i: Decimal(0) for i in INTERVALS}
        self.held: list[Msg] = []
        self.delivered: list[Msg] = []
        self.level_floor = 0
        self.ack_window = False  # invariant 4 applies (revived, no new trip, ack intact)
        self.reset_window = False  # invariant 5 applies
        self.old_budget, self.budget_changed_at = ONE, self.w.clock.now()
        self.current: Msg | None = None
        self.deploys = 0
        self.unlink_checks = 0
        self.w.billing.on_unlink = self._check_unlink
        # What the humans want open; a completed revive must bring all of it back unless state
        # was destroyed meanwhile (then the intent is partly lost by design).
        self.desired = self.w.open_services()
        self.damaged = False
        # Hand-made services on a foreign runtime SA: the kill switch cannot close them.
        self.unclosable: set[str] = set()
        # Trip interval in which a human re-linked billing after the kill switch unlinked it.
        self.relinked_interval: datetime | None = None
        # Intervals in which level 100 was reached (from the state the kill switch wrote), for
        # invariant 4 independently of what revive writes into the ack.
        self.fired_100: set[datetime] = set()

    # ------------------------------------------------------------------ helpers

    def _state(self) -> st.KillSwitchState | None:
        obj = self.w.store.objects.get(st.STATE_OBJECT)
        if obj is None:
            return None
        try:
            return st.loads(obj.data)
        except st.StateCorrupt:
            return None

    def _tick(self, minutes: int = 20) -> None:
        self.w.clock.advance(minutes=minutes)

    def _make(self, interval: str, cost: Decimal, old_budget: bool) -> Msg:
        budget = self.w.budget
        in_grace = self.w.clock.now() < self.budget_changed_at + timedelta(hours=1)
        if old_budget and in_grace:
            budget = self.old_budget  # Budgets API change not yet visible in the message
        publish = self.w.clock.now()
        body = push(cost, budget=budget, interval=interval,
                    publish_time=publish.strftime("%Y-%m-%dT%H:%M:%S.000Z"))
        return Msg(body, interval, cost, budget, publish)

    def _deliver(self, m: Msg) -> None:
        before = self._state()
        snap = (self.w.open_services(), self.w.open_sites(), self.w.running_vms(),
                self.w.billing.account)
        n_timeline = len(self.w.timeline)
        self.current = m
        out = self.w.deliver(m.body)
        self.current = None
        self.delivered.append(m)
        after = self._state()
        assert after is not None, "the kill switch must leave a readable state"

        # Invariant 1: the kill switch never opens anything.
        step_ops = self.w.timeline[n_timeline:]
        assert not [x for x in step_ops if x[0] == "ks" and x[1].startswith("open-")], step_ops
        assert self.w.open_services() <= snap[0]
        assert self.w.open_sites() <= snap[1]
        assert self.w.running_vms() <= snap[2]
        if snap[3] is None:
            assert self.w.billing.account is None

        # Invariant 2: trip_level never decreases (rebuilds read the mirror, which equals it).
        assert after.trip_level >= self.level_floor, (after.trip_level, self.level_floor)

        if before is not None:  # None: missing/corrupt, rebuilt in this very step
            # "Late" = older than the newest interval seen, or, with none seen yet, older than the
            # clock's billing month.
            last = st.parse_ts(before.last_interval_seen) if before.last_interval_seen \
                else st.billing_interval_start(self.w.clock.now())
            late = st.parse_ts(m.interval) < last
            expected = oracle_level(m, before.ack)
            if late:
                expected = min(expected, 50)
            assert after.trip_level == max(before.trip_level, expected), (
                m, before.ack, before.trip_level, after.trip_level)

            # Invariant 4: after revive nothing closes without growth / unfired absolute.
            if self.ack_window and before.trip_level == 0 and after.trip_level > 0:
                event(f"inv4: re-trip after revive ({before.ack.mode if before.ack else '-'})")
                assert before.ack is not None
                assert closing_justified(m, before.ack, self.fired_100), (m, before.ack)

            # Invariant 5: after a budget reset, absolute 1·B thresholds apply again.
            if self.reset_window and m.budget == ONE and not late:
                ack = before.ack
                fresh_interval = (ack is None or ack.acked_through_interval is None
                                  or st.parse_ts(m.interval) > st.parse_ts(
                                      ack.acked_through_interval))
                event("inv5: message after budget reset")
                if fresh_interval and _spend(m) >= ONE:
                    event("inv5: absolute 1·B checked")
                    assert after.trip_level == 100
                elif fresh_interval and _spend(m) * 2 >= ONE:
                    assert after.trip_level >= 50
                elif ack is not None and ack.tripped_level == 50 and _spend(m) >= ONE:
                    assert after.trip_level == 100

        # Enforcement completeness after a clean run.
        if after.trip_level > (before.trip_level if before else 0):
            event(f"trip to {after.trip_level}")
        if after.rebuilt and (before is None or not before.rebuilt):
            event("state rebuilt")
        if self.ack_window and after.trip_level == 0 and before is not None and \
                before.restore_pending is not None:
            event("message mid-restore")
        if out.status == 200 and after.trip_level >= 50:
            assert self.w.open_services() <= self.unclosable, self.w.open_services()
            assert not self.w.open_sites() and not self.w.running_vms()
            if self.w.open_services():
                event("m3: refused service left open, message acked")
        # A permanent refusal is an ALERT, never a reason to redeliver.
        assert not [e for e in out.errors if any(n in e for n in self.unclosable)], out.errors
        assert self.w.run.services[OWN].labels.get(st.LABEL_KS_LEVEL) == str(after.trip_level)

        self.level_floor = after.trip_level
        self._note_fired(after)
        if after.trip_level > 0:
            self.ack_window = False
            self.reset_window = False
        if after.rebuilt and (before is None or not before.rebuilt):
            self.ack_window = False

    def _note_fired(self, s: st.KillSwitchState) -> None:
        if s.trip_level == 100 and s.trip_interval is not None:
            self.fired_100.add(st.parse_ts(s.trip_interval))

    def _check_unlink(self) -> None:
        """Invariant 3, evaluated at the moment the kill switch calls unlink."""
        m = self.current
        assert m is not None, "unlink outside message handling"
        s = self.w.store.state()
        assert s.hard_stop.mode == "on"
        assert s.trip_level == 100
        assert s.intent is not None and s.intent.billing_account
        assert s.intent.status == st.STATUS_UNLINKING
        # The request time is recorded in the same write, before the call.
        assert s.intent.unlink_requested_at == st.format_ts(self.w.clock.now())
        assert s.last_interval_seen is not None and s.trip_interval is not None
        assert st.parse_ts(s.last_interval_seen) == st.parse_ts(m.interval)
        assert st.parse_ts(s.trip_interval) == st.parse_ts(m.interval)
        if self.relinked_interval is not None:
            # Billing re-linked by a human is never unlinked again in the same interval.
            event("h3: unlink after a relink, newer interval")
            assert st.parse_ts(m.interval) > self.relinked_interval
        self.unlink_checks += 1
        event("inv3: unlink checked")

    # ------------------------------------------------------------------ spending and messages
    # Few, dense rules: every rule is drawn with equal probability, so disruptive actions are
    # grouped behind one rule each and spending is fused with a notification.

    @rule(amount=hs.sampled_from(["0", "0.05", "0.2", "0.35", "0.5", "1"]),
          old_budget=hs.booleans())
    def spend_and_notify(self, amount: str, old_budget: bool) -> None:
        interval = INTERVALS[self.month]
        self.spend[interval] += Decimal(amount)
        self._tick()
        self._deliver(self._make(interval, self.spend[interval], old_budget))

    @rule(kind=hs.sampled_from(["hold", "out-of-order", "same-id", "same-content"]),
          data=hs.data())
    def replay(self, kind: str, data: hs.DataObject) -> None:
        """Duplicates (by messageId and by content) and reordering."""
        interval = INTERVALS[self.month]
        if kind == "hold" or (kind == "out-of-order" and not self.held):
            self.held.append(self._make(interval, self.spend[interval], data.draw(hs.booleans())))
            self._tick(5)
        elif kind == "out-of-order":
            self._deliver(self.held.pop(data.draw(hs.integers(0, len(self.held) - 1))))
        elif not self.delivered:
            return
        elif kind == "same-id":
            self._deliver(data.draw(hs.sampled_from(self.delivered)))
        else:
            last = self.delivered[-1]
            self._tick()
            self._deliver(self._make(last.interval, last.cost, False))

    @precondition(lambda self: self.month > 0)
    @rule(extra=hs.sampled_from(["0", "0.02", "0.3", "0.6", "1.2"]))
    def late_prior_interval(self, extra: str) -> None:
        prior = INTERVALS[self.month - 1]
        self.spend[prior] += Decimal(extra)  # cost lags spend by hours
        self._deliver(self._make(prior, self.spend[prior], False))

    @precondition(lambda self: self.month < len(INTERVALS) - 1)
    @rule()
    def new_month(self) -> None:
        self.month += 1
        self.w.clock.current = st.parse_ts(INTERVALS[self.month]) + timedelta(hours=2)

    # ------------------------------------------------------------------ humans and the CLI

    @precondition(lambda self: (s := self._state()) is not None and s.trip_level > 0)
    @rule(mode=hs.sampled_from([st.MODE_REARM, st.MODE_RAISE_BUDGET]),
          extra=hs.integers(0, 3))
    def revive(self, mode: str, extra: int) -> None:
        s = self._state()
        assert s is not None
        amount = None
        budget_before = self.w.budget
        if mode == st.MODE_RAISE_BUDGET:
            # CLI refusal rule: 0.5·amount must exceed the current spend the ack will hold
            # (history, floor, prior ack of the interval).
            amount = str(max(2, int(self.cli.current_cost() * 2) + 1) + extra)
            # A late message of the previous interval can trip again without new spend in this
            # one, so the amount above can be below an earlier raise of the same interval. The
            # CLI refuses that before writing anything (tested in test_regressions_2.py);
            # the machine never asks for less than the earlier raise.
            prior = prior_ack(s)
            if prior is not None and prior.mode == st.MODE_RAISE_BUDGET \
                    and prior.budget_amount is not None:
                amount = str(max(Decimal(amount), prior.budget_amount))
        self.cli.revive_begin(mode=mode, amount=amount)
        if mode == st.MODE_RAISE_BUDGET and s.last_interval_seen is not None:
            # A raise re-bases the thresholds of the acked interval on the raised amount: a 100 %
            # that fired before it no longer counts as fired for invariant 4. A rearm after it
            # records the trip level now, so after a 50 % trip the hard 100 % is
            # absolute again, also for a late message that still carries the old budget
            # (accepted, `test_regressions_3.py`).
            self.fired_100.discard(st.parse_ts(s.last_interval_seen))
        event(f"revive {mode}" + (" mid-restore" if s.restore_pending else ""))
        if mode == st.MODE_RAISE_BUDGET:
            self.old_budget, self.budget_changed_at = budget_before, self.w.clock.now()
        self.relinked_interval = None
        after = self._state()
        assert after is not None and after.trip_level == 0 and after.intent is None
        old, new = s.ack, after.ack
        assert new is not None
        if old is not None and old.acked_through_interval is not None and \
                old.acked_through_interval == new.acked_through_interval:
            # A second revive of the same interval never weakens the ack.
            event("revive again in the same interval" +
                  (" after 100" if old.tripped_level == 100 else ""))
            if old.mode == st.MODE_RAISE_BUDGET and new.mode == st.MODE_REARM:
                # A raised ack's level plays no part in `level()`, so a rearm after
                # it records the trip level now (the hard 100 % stays absolute after a 50 %).
                event("rearm after raise in the same interval")
                assert new.tripped_level == s.trip_level, (old, new, s.trip_level)
            else:
                assert new.tripped_level >= old.tripped_level, (old, new)
            assert all(k in new.cost_at_ack and new.cost_at_ack[k] >= v
                       for k, v in old.cost_at_ack.items()), (old, new)
        assert self.w.run.services[OWN].labels[st.LABEL_KS_LEVEL] == "0"
        self.level_floor = 0
        self.ack_window = True
        self.reset_window = False
        self._tick(5)

    @precondition(lambda self: (s := self._state()) is not None and s.restore_pending is not None
                  and s.trip_level == 0)
    @rule(count=hs.integers(1, 8))
    def restore_some(self, count: int) -> None:
        """`zcd revive --resume`: a few items per step, so messages land mid-restore."""
        for _ in range(count):
            if self.cli.restore_next():
                self._tick(1)
                continue
            break
        if self.cli.pending_items():
            return
        self.cli.revive_finish()
        s = self._state()
        if s is not None and s.trip_level == 0 and not self.damaged:
            event("revive completed: restore checked")
            assert self.desired <= self.w.open_services(), self.desired - self.w.open_services()
            assert self.w.open_sites() == set(self.w.hosting.sites)
            assert self.w.running_vms() == set(self.w.compute.vms)

    @precondition(lambda self: (s := self._state()) is not None
                  and s.ack is not None and s.ack.mode == st.MODE_RAISE_BUDGET)
    @rule()
    def budget_reset(self) -> None:
        self.old_budget, self.budget_changed_at = self.w.budget, self.w.clock.now()
        self.cli.budget_reset()
        s = self._state()
        assert s is not None and s.ack is not None and s.ack.mode == st.MODE_REARM
        assert s.ack.budget_amount is None and s.ack.raised_at is None
        event("budget reset")
        self.reset_window = True
        self._tick(5)

    @precondition(lambda self: self.w.billing.account is None
                  and (s := self._state()) is not None and s.intent is not None
                  and s.intent.status == st.STATUS_DONE)
    @rule()
    def relink_billing(self) -> None:
        """A human re-links billing (revive step 1 before its ack, or by hand): queued messages of
        the same interval must not unlink it again."""
        s = self._state()
        assert s is not None and s.trip_interval is not None
        self.w.billing.link("billingAccounts/000000-000000-000000")
        self.relinked_interval = st.parse_ts(s.trip_interval)
        event("billing re-linked by a human")
        self._tick(5)

    @rule(kind=hs.sampled_from(["deploy", "deploy-during-message", "open-manually",
                                "deploy-foreign-sa"]),
          data=hs.data())
    def concurrent_humans(self, kind: str, data: hs.DataObject) -> None:
        """Concurrent deploys (also while the kill switch lists services), manual opening, and a
        hand-made service on a runtime SA the kill switch may not act as."""
        if kind == "open-manually":
            closed = sorted(n for n, r in self.w.run.services.items()
                            if n != OWN and r.ingress == st.INGRESS_INTERNAL)
            if closed:
                name = data.draw(hs.sampled_from(closed))
                self.cli.open_manually(name)
                self.desired.add(name)
            return
        if self.deploys >= 4:
            return
        self.deploys += 1
        name = f"new-{self.deploys}"
        if kind == "deploy":
            self.desired.add(self.cli.deploy(name))
            return
        if kind == "deploy-foreign-sa":
            full = self.cli.deploy(name, service_account=COMPUTE_SA)
            self.desired.add(full)
            self.unclosable.add(full)
            return

        def deploy_during_listing() -> None:
            # Only happens if the kill switch lists services (it does not at level 0).
            self.desired.add(self.cli.deploy(name))

        self.w.run.on_list = deploy_during_listing
        interval = INTERVALS[self.month]
        m = self._make(interval, self.spend[interval], False)
        state_before = self._state()
        n_timeline = len(self.w.timeline)
        self.current = m
        out = self.w.deliver(m.body)
        self.current = None
        self.w.run.on_list = None
        self.delivered.append(m)
        ops = self.w.timeline[n_timeline:]
        assert not [x for x in ops if x[0] == "ks" and x[1].startswith("open-")]
        after = self._state()
        assert after is not None and after.trip_level >= self.level_floor
        if out.status == 200 and after.trip_level >= 50:
            assert self.w.open_services() <= self.unclosable
        if state_before is not None and after.trip_level > state_before.trip_level:
            self.ack_window = self.reset_window = False
        self.level_floor = after.trip_level
        self._note_fired(after)

    @rule(kind=hs.sampled_from(["delete", "corrupt", "412-race", "garbage-message"]),
          garbage=hs.sampled_from([b"", b"{", b'{"schema": 9}', b"\xff"]))
    def damage(self, kind: str, garbage: bytes) -> None:
        """Missing / corrupt state, a concurrent CAS writer, and malformed push bodies."""
        if kind == "delete":
            self.w.store.delete(st.STATE_OBJECT)
            self.ack_window = False  # the ack is gone: base level applies (fail closed)
            self.damaged = True
            self.relinked_interval = None  # a rebuilt intent no longer knows about the unlink
            self.fired_100.clear()  # nor does a rebuilt state know what fired (fail closed)
        elif kind == "corrupt":
            self.w.store.put(st.STATE_OBJECT, garbage)
            self.ack_window = False
            self.damaged = True
            self.relinked_interval = None
            self.fired_100.clear()
        elif kind == "412-race":
            def bump(name: str) -> None:
                obj = self.w.store.objects.get(name)
                if name == st.STATE_OBJECT and obj is not None:
                    self.w.store.put(name, obj.data)

            self.w.store.before_next_write = bump
        else:
            n_timeline = len(self.w.timeline)
            out = self.w.deliver(garbage)
            assert out.status == 200 or out.status >= 500
            ops = self.w.timeline[n_timeline:]
            assert not [x for x in ops if x[0] == "ks" and x[1].startswith("open-")]
            s = self._state()
            if s is not None:
                assert s.trip_level >= self.level_floor
                self.level_floor = s.trip_level

    @invariant()
    def kill_switch_never_opened_anything(self) -> None:
        assert not [x for x in self.w.timeline if x[0] == "ks" and x[1].startswith("open-")]

    @invariant()
    def own_service_never_touched(self) -> None:
        own_ops = [x for x in self.w.timeline if x[0] == "ks" and x[2] == OWN
                   and x[1] in ("set-ingress", "set-labels")]
        assert not own_ops


KillSwitchMachine.TestCase.settings = settings(
    max_examples=200,
    stateful_step_count=40,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
TestKillSwitchStateful = KillSwitchMachine.TestCase
