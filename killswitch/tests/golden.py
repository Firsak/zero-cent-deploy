"""Deterministic scenarios that produce the golden states in `tests/fixtures/state/`.

`test_golden.py` checks that running the real reconciler (and the test-side revive) reproduces
every golden file byte for byte. Regenerate after an intended format change with
`ZCD_UPDATE_GOLDEN=1 python -m pytest tests/test_golden.py --no-cov`.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from zcd_killswitch import state as st
from zcd_killswitch.ports import RELEASE_SITE_DISABLE, PortError, Release, TrafficSample

from .fakes import (
    EXPOSED,
    NOTES,
    NOV,
    OCT,
    OWN,
    PROJECT,
    WORKER,
    Cli,
    World,
    incident_push,
    svc,
    ts,
)

GOLDEN_DIR = Path(__file__).parent / "fixtures" / "state"


def _state_bytes(w: World) -> bytes:
    return w.store.objects[st.STATE_OBJECT].data


def tripped50_world() -> World:
    w = World.standard(now="2026-10-30T12:00:00Z")
    w.send("0.12", interval=OCT)  # October spend → history for the previous interval
    w.clock.current = ts("2026-11-20T10:02:11Z")
    w.send("0.55", interval=NOV)
    return w


def fresh() -> bytes:
    return _state_bytes(World.standard())


def tripped50() -> bytes:
    return _state_bytes(tripped50_world())


def tripped100_unlinking() -> bytes:
    w = tripped50_world()
    w.clock.current = ts("2026-11-21T08:15:00Z")
    # The Billing API goes down during the unlink: the call fails, and so does the getBillingInfo
    # right after it, so nothing confirms the failure and `unlink_requested_at` stays.
    w.billing.unlink_error = PortError("503 from updateBillingInfo")
    w.billing.on_unlink = lambda: setattr(w.billing, "info_error",
                                          PortError("503 from getBillingInfo"))
    w.send("1.05")
    return _state_bytes(w)


def revived_rearm_world() -> World:
    w = tripped50_world()
    w.clock.current = ts("2026-11-20T18:30:00Z")
    Cli(w).revive_begin()
    return w


def revived_rearm() -> bytes:
    return _state_bytes(revived_rearm_world())


def revived_raise_budget() -> bytes:
    w = tripped50_world()
    w.clock.current = ts("2026-11-21T08:15:00Z")
    w.send("1.05")  # 100%, hard stop on: billing unlinked, intent done
    w.clock.current = ts("2026-11-21T09:00:00Z")
    Cli(w).revive_begin(mode=st.MODE_RAISE_BUDGET, amount="3")
    return _state_bytes(w)


def history_lost_world() -> World:
    """0 → 1.05 in ONE message with the hard stop on (unlink, intent done), and the history write
    of that message is lost (GCS refused it): the history has no record of the trip."""
    w = World.standard(now="2026-11-21T08:15:00Z")

    def history_refused(name: str, data: bytes) -> Exception | None:
        if name.startswith(st.HISTORY_PREFIX):
            return PortError("503 from GCS", status=503)
        return None

    w.store.write_error = history_refused
    w.send("1.05")
    w.store.write_error = None
    return w


def revived_floor() -> bytes:
    """`zcd revive` (rearm) after `history_lost_world`: no record reaches the trip threshold, so
    `cost_at_ack` of the trip interval is the floor 1.00·B = 1 (the
    Budgets API reports B = 1)."""
    w = history_lost_world()
    w.clock.current = ts("2026-11-21T09:00:00Z")
    Cli(w).revive_begin()
    return _state_bytes(w)


def restore_pending_midway() -> bytes:
    w = revived_rearm_world()
    Cli(w).restore_next()
    return _state_bytes(w)


def tripped50_scaling_world() -> World:
    """`tripped50_world` with instances kept at the service level: a minimum on an open service,
    manual scaling on an internal one. The intent records both prior settings, and the service
    whose revision template keeps an instance as reported (`alerted`)."""
    w = World.standard(now="2026-10-30T12:00:00Z")
    w.run.services[EXPOSED].scaling = st.PriorScaling(st.SCALING_AUTOMATIC, 2, 20, None)
    w.run.services[WORKER].scaling = st.PriorScaling(st.SCALING_MANUAL, 0, None, 3)
    w.run.services[NOTES].template_min = 1
    w.send("0.12", interval=OCT)
    w.clock.current = ts("2026-11-20T10:02:11Z")
    w.send("0.55", interval=NOV)
    return w


def tripped50_scaling() -> bytes:
    return _state_bytes(tripped50_scaling_world())


def restore_pending_scaling() -> bytes:
    """Revive of `tripped50_scaling_world` after its first item (`my-blog`: scaling and
    ingress restored); the internal service's scaling is still pending."""
    w = tripped50_scaling_world()
    w.clock.current = ts("2026-11-20T18:30:00Z")
    cli = Cli(w)
    cli.revive_begin()
    cli.restore_next()
    return _state_bytes(w)


def rebuilt() -> bytes:
    """Object missing; mirrors say the project is closed at 50%."""
    w = World.standard(with_state=False, now="2026-11-22T06:00:00Z")
    exposed = w.run.services[svc("my-blog")]
    exposed.ingress = st.INGRESS_INTERNAL
    exposed.labels[st.LABEL_PREV_INGRESS] = "all"
    notes = w.run.services[svc("notes-api", "us-central1")]
    notes.ingress = st.INGRESS_INTERNAL
    notes.labels[st.LABEL_PREV_INGRESS] = "internal-and-cloud-load-balancing"
    # A forged or stale `internal` mirror must never end up in the intent.
    w.run.services[svc("private-worker", "us-central1")].labels[st.LABEL_PREV_INGRESS] = "internal"
    w.hosting.sites["zcd-home"].release = Release(RELEASE_SITE_DISABLE, None)
    w.run.services[OWN].labels[st.LABEL_KS_LEVEL] = "50"
    w.send("0.55")
    return next(d for n, _, d in w.store.writes if n == st.STATE_OBJECT)


# 2 GiB of Hosting egress in the last hour: about 0.27 per hour, over 10 % of the budget.
HEAVY_TRAFFIC = TrafficSample(hosting_bytes=2 * 1024**3)


def tripped50_tripwire_world() -> World:
    """A budget message with a tiny spend while Hosting serves 2 GiB an hour: the traffic
    tripwire trips at 50 (`tripwire.tripped`, source `metrics`)."""
    w = World.standard(now="2026-11-20T10:02:11Z")
    w.metrics.sample = HEAVY_TRAFFIC
    w.send("0.01")
    return w


def tripped50_tripwire() -> bytes:
    return _state_bytes(tripped50_tripwire_world())


def revived_tripwire() -> bytes:
    """`zcd revive` after `tripped50_tripwire_world`: no cost floor, `tripwire.acked_at` set."""
    w = tripped50_tripwire_world()
    w.clock.current = ts("2026-11-20T10:40:00Z")
    Cli(w).revive_begin()
    return _state_bytes(w)


def tripped50_alert() -> bytes:
    """An opened incident of zcd's alert policy (`zcd init --fast-alerts`): trip at 50, source
    `alert`, no rate; settings from `zcd init` kept (percent 25, fast alerts on)."""
    w = World.standard(now="2026-11-20T10:05:00Z")
    w.init_state(tripwire=st.Tripwire(25, True))
    w.send("0.01")
    w.clock.current = ts("2026-11-20T10:07:30Z")
    w.deliver(incident_push("open", project=PROJECT))
    return _state_bytes(w)


def fresh_tripwire_off() -> bytes:
    """`zcd init --tripwire off`: the settings object with percent 0."""
    w = World.standard()
    w.init_state(tripwire=st.Tripwire(0, False))
    return _state_bytes(w)


SCENARIOS: dict[str, Callable[[], bytes]] = {
    "fresh": fresh,
    "tripped50": tripped50,
    "tripped100_unlinking": tripped100_unlinking,
    "revived_rearm": revived_rearm,
    "revived_raise_budget": revived_raise_budget,
    "revived_floor": revived_floor,
    "restore_pending_midway": restore_pending_midway,
    "rebuilt": rebuilt,
    "tripped50_scaling": tripped50_scaling,
    "restore_pending_scaling": restore_pending_scaling,
    "tripped50_tripwire": tripped50_tripwire,
    "revived_tripwire": revived_tripwire,
    "tripped50_alert": tripped50_alert,
    "fresh_tripwire_off": fresh_tripwire_off,
}
