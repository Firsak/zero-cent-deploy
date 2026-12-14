"""Deterministic scenarios that produce the golden states in `tests/fixtures/state/`.

`test_golden.py` checks that running the real reconciler (and the test-side revive) reproduces
every golden file byte for byte. Regenerate after an intended format change with
`ZCD_UPDATE_GOLDEN=1 python -m pytest tests/test_golden.py --no-cov`.
"""

from __future__ import annotations

import copy
import json
import random
from collections.abc import Callable
from decimal import Decimal
from pathlib import Path

from zcd_killswitch import prices as pr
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
PRICES_DIR = Path(__file__).parent / "fixtures" / "prices"
# `<sha256>  <file>` of every valid prices golden; the Rust test checks its hashes against it.
PRICES_SUMS = PRICES_DIR / "SHA256SUMS"
# Golden files that both readers must refuse start with this prefix.
CORRUPT_PREFIX = "corrupt_"
# Seeded random schema 2 states, valid and broken, one JSON line each; the Rust reader must
# accept and refuse exactly the same ones and write the valid ones back byte for byte.
GRADUATE_CORPUS = Path(__file__).parent / "fixtures" / "graduate_states.jsonl"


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


# ---------------------------------------------------------------------------------------------
# Graduated app: prices objects and schema 2 states
# ---------------------------------------------------------------------------------------------
# Test data only: the SKU IDs are made up and the prices are rounded examples, not a quote.

def prices_eur() -> bytes:
    """Cloud Run and Hosting only (an app without a database)."""
    return pr.dumps(pr.GraduatePrices("EUR", "2026-12-11T09:00:00Z", Decimal(1), {
        "0000-0000-0001": pr.PriceItem(pr.KIND_RUN_CPU_ACTIVE, "s", Decimal("0.000021853")),
        "0000-0000-0002": pr.PriceItem(pr.KIND_RUN_MEMORY_ACTIVE, "GiBy.s", Decimal("0.000002276")),
        "0000-0000-0003": pr.PriceItem(pr.KIND_RUN_CPU_IDLE, "s", Decimal("0.000002276")),
        "0000-0000-0004": pr.PriceItem(pr.KIND_RUN_MEMORY_IDLE, "GiBy.s", Decimal("0.000002276")),
        "0000-0000-0005": pr.PriceItem(pr.KIND_RUN_REQUESTS, "count", Decimal("0.00000037")),
        "0000-0000-0006": pr.PriceItem(pr.KIND_HOSTING_EGRESS, "GiBy", Decimal("0.1347")),
    }))


def prices_usd_full() -> bytes:
    """Every kind: Cloud Run, Hosting, Firestore and Cloud SQL, in USD."""
    kinds = {
        pr.KIND_RUN_CPU_ACTIVE: ("s", "0.000024"),
        pr.KIND_RUN_MEMORY_ACTIVE: ("GiBy.s", "0.0000025"),
        pr.KIND_RUN_CPU_IDLE: ("s", "0.0000025"),
        pr.KIND_RUN_MEMORY_IDLE: ("GiBy.s", "0.0000025"),
        pr.KIND_RUN_REQUESTS: ("count", "0.0000004"),
        pr.KIND_HOSTING_EGRESS: ("GiBy", "0.15"),
        pr.KIND_FIRESTORE_READS: ("count", "0.0000003"),
        pr.KIND_FIRESTORE_WRITES: ("count", "0.0000009"),
        pr.KIND_FIRESTORE_DELETES: ("count", "0.0000001"),
        pr.KIND_FIRESTORE_STORAGE: ("GiBy.mo", "0.15"),
        pr.KIND_SQL_INSTANCE: ("h", "0.0105"),
        pr.KIND_SQL_STORAGE: ("GiBy.mo", "0.09"),
        pr.KIND_SQL_BACKUP: ("GiBy.mo", "0"),
    }
    return pr.dumps(pr.GraduatePrices("USD", "2026-12-11T09:30:00Z", Decimal("1.18"), {
        f"1000-0000-{index:04d}": pr.PriceItem(kind, unit, Decimal(price))
        for index, (kind, (unit, price)) in enumerate(kinds.items(), start=1)
    }))


def _mutated_prices(change: Callable[[dict], None]) -> bytes:
    doc = json.loads(prices_eur())
    change(doc)
    return st.canonical_json(doc)


PRICES_SCENARIOS: dict[str, Callable[[], bytes]] = {
    "eur": prices_eur,
    "usd_full": prices_usd_full,
}

CORRUPT_PRICES: dict[str, Callable[[], bytes]] = {
    # The same kind under two SKUs: the tripwire could not tell which price applies.
    "corrupt_duplicate_kind": lambda: _mutated_prices(
        lambda d: d["items"].update({"0000-0000-0099": d["items"]["0000-0000-0001"]})),
    "corrupt_float_price": lambda: _mutated_prices(
        lambda d: d["items"]["0000-0000-0006"].update(price=0.1347)),
    "corrupt_lower_currency": lambda: _mutated_prices(lambda d: d.update(currency="eur")),
    "corrupt_negative_price": lambda: _mutated_prices(
        lambda d: d["items"]["0000-0000-0006"].update(price="-0.1347")),
    "corrupt_schema_1": lambda: _mutated_prices(lambda d: d.update(schema=1)),
    "corrupt_schema_3": lambda: _mutated_prices(lambda d: d.update(schema=3)),
    # Schema 2 needs the smallest reserve: without it, or with 0, the CLI cannot plan.
    "corrupt_no_reserve_min": lambda: _mutated_prices(lambda d: d.pop("reserve_min")),
    "corrupt_zero_reserve_min": lambda: _mutated_prices(lambda d: d.update(reserve_min="0")),
}

# Budget ID of the guard budget in the graduate goldens (the `budgetId` attribute).
GRADUATE_BUDGET_ID = "3f6c2a1e-8b4d-4c1a-9e2f-5a7b6c8d9e0f"


def graduate_settings(on_ceiling: str, *, ceiling: str = "10",
                      fixed: str = "8") -> st.GraduateState:
    """Settings `zcd graduate` writes for `my-blog`: ceiling 10 EUR, fixed cost 8 EUR (a
    database), the guard budget, the hash of the `eur` prices golden."""
    return st.GraduateState(
        app="my-blog",
        ceiling=Decimal(ceiling),
        currency="EUR",
        fixed_monthly=Decimal(fixed),
        on_ceiling=on_ceiling,
        budget_id=GRADUATE_BUDGET_ID,
        prices_sha256=pr.sha256(prices_eur()),
    )


def graduate_world(on_ceiling: str, *, now: str = "2026-11-20T10:00:00Z",
                   **settings: str) -> World:
    """The standard project as the paid project of `my-blog`: the state `zcd graduate` writes
    (schema 2), hard stop on exactly with `unlink`, a guard budget equal to the ceiling."""
    hard_stop = "on" if on_ceiling == st.ON_CEILING_UNLINK else "off"
    w = World.standard(hard_stop=hard_stop, now=now)
    state = w.state()
    state.graduate = graduate_settings(on_ceiling, **settings)
    w.store.objects.pop(st.STATE_OBJECT, None)
    w.store.write(st.STATE_OBJECT, st.dumps(state), if_generation_match=0)
    w.budget = state.graduate.ceiling
    return w


def graduate_fresh() -> bytes:
    return _state_bytes(graduate_world(st.ON_CEILING_STOP))


def graduate_tripped50() -> bytes:
    """`on_ceiling = stop`: 9 of the ceiling 10 spent on Nov 20, with a fixed cost of 8 the
    month still has to pay. Level 50 under the plain budget rule and under the ceiling rule (the
    spend plus the fixed cost still due reaches the ceiling, the spend alone does not)."""
    w = graduate_world(st.ON_CEILING_STOP, now="2026-10-30T12:00:00Z")
    w.send("0.12", interval=OCT)
    w.clock.current = ts("2026-11-20T10:02:11Z")
    w.send("9", interval=NOV)
    return _state_bytes(w)


def graduate_alert() -> bytes:
    """`on_ceiling = alert`: nothing is closed; the kill switch recorded the message that
    reached the ceiling in `ceiling_alert` (a CAS write)."""
    w = graduate_world(st.ON_CEILING_ALERT, fixed="0")
    state = w.state()
    assert state.graduate is not None
    state.graduate.ceiling_alert = st.CeilingAlert(NOV, Decimal("10.25"), "2026-11-20T10:02:12Z")
    state.last_interval_seen = NOV
    generation = w.store.objects[st.STATE_OBJECT].generation
    w.store.write(st.STATE_OBJECT, st.dumps(state), if_generation_match=generation)
    return _state_bytes(w)


def graduate_unlink() -> bytes:
    """`on_ceiling = unlink` (hard stop on), no fixed cost: the spend reaches the ceiling, the
    kill switch closes everything and unlinks billing (intent `done`)."""
    w = graduate_world(st.ON_CEILING_UNLINK, fixed="0", now="2026-10-30T12:00:00Z")
    w.send("0.12", interval=OCT)
    w.clock.current = ts("2026-11-21T08:15:00Z")
    w.send("10.5", interval=NOV)
    return _state_bytes(w)


def _mutated_state(source: Callable[[], bytes], change: Callable[[dict], None]) -> bytes:
    doc = json.loads(source())
    change(doc)
    return st.canonical_json(doc)


SCENARIOS.update({
    "graduate_fresh": graduate_fresh,
    "graduate_tripped50": graduate_tripped50,
    "graduate_alert": graduate_alert,
    "graduate_unlink": graduate_unlink,
})

# Objects both readers must refuse (`corrupt_*.json` next to the valid goldens).
CORRUPT_SCENARIOS: dict[str, Callable[[], bytes]] = {
    "corrupt_v1_with_graduate": lambda: _mutated_state(graduate_fresh,
                                                       lambda d: d.update(schema=1)),
    "corrupt_v2_without": lambda: _mutated_state(fresh, lambda d: d.update(schema=2)),
}


# ---------------------------------------------------------------------------------------------
# Seeded corpus of schema 2 states for the cross-language agreement test
# ---------------------------------------------------------------------------------------------

def _money(rng: random.Random, *, low: int, high: int) -> str:
    return st.money_str(Decimal(rng.randint(low, high)) / Decimal(10) ** rng.randint(0, 6))


def random_graduate(rng: random.Random) -> dict:
    """The `graduate` object of a valid schema 2 state."""
    alert = None
    if rng.random() < 0.4:
        alert = {
            "interval": rng.choice([OCT, NOV, "2026-12-01T08:00:00Z", "2026-11-01T00:00:00-07:00"]),
            "cost": _money(rng, low=0, high=10**7),
            "at": f"2026-11-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:"
                  f"{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}Z",
        }
    return {
        "app": rng.choice(["my-blog", "a", "exam-civic", "x" * 40, "café"]),
        "ceiling": _money(rng, low=1, high=10**7),
        "currency": rng.choice(["EUR", "USD", "JPY", "GBP", "CHF"]),
        "fixed_monthly": _money(rng, low=0, high=10**6),
        "on_ceiling": rng.choice(st.ON_CEILING_VALUES),
        "budget_id": "%08x-%04x-%04x-%04x-%012x" % tuple(
            rng.getrandbits(bits) for bits in (32, 16, 16, 16, 48)),
        "prices_sha256": "%064x" % rng.getrandbits(256),
        "ceiling_alert": alert,
    }


def _drop_graduate_key(doc: dict, rng: random.Random) -> None:
    del doc["graduate"][rng.choice(sorted(doc["graduate"]))]


def _flip_hard_stop(doc: dict, rng: random.Random) -> None:
    doc["hard_stop"]["mode"] = "off" if doc["hard_stop"]["mode"] == "on" else "on"


def _set(path: tuple[str, ...], value: object) -> Callable[[dict, random.Random], None]:
    def change(doc: dict, rng: random.Random) -> None:
        target = doc
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
    return change


def _bad_alert(doc: dict, rng: random.Random) -> None:
    doc["graduate"]["ceiling_alert"] = rng.choice([
        {"interval": "soon", "cost": "1", "at": "2026-11-20T10:00:00Z"},
        {"interval": NOV, "at": "2026-11-20T10:00:00Z"},
        {"interval": NOV, "cost": 1, "at": "2026-11-20T10:00:00Z"},
        {"interval": NOV, "cost": "1", "at": "2026-11-20T10:00:00Z", "extra": 1},
        "yesterday",
    ])


# Each one breaks a valid schema 2 state; every reader must refuse the result.
BREAKAGES: list[Callable[[dict, random.Random], None]] = [
    _set(("schema",), 1),
    _set(("schema",), 3),
    _set(("schema",), 2.0),
    _set(("schema",), True),
    _set(("graduate",), None),
    lambda doc, rng: doc.pop("graduate"),
    _flip_hard_stop,
    _set(("graduate", "ceiling"), "0"),
    _set(("graduate", "ceiling"), "-1"),
    _set(("graduate", "ceiling"), 10.5),
    _set(("graduate", "ceiling"), "10.50"),
    _set(("graduate", "fixed_monthly"), "-0.5"),
    _set(("graduate", "currency"), "eur"),
    _set(("graduate", "currency"), "EURO"),
    _set(("graduate", "on_ceiling"), "halt"),
    _set(("graduate", "prices_sha256"), "A" * 64),
    _set(("graduate", "prices_sha256"), "a" * 63),
    _set(("graduate", "app"), ""),
    _set(("graduate", "budget_id"), None),
    _set(("graduate", "extra"), 1),
    _drop_graduate_key,
    _bad_alert,
]


def graduate_corpus() -> bytes:
    rng = random.Random(20261213)
    # Small bases keep the file small; the goldens cover intents and acks under schema 2.
    bases = [json.loads(make()) for make in (fresh, fresh_tripwire_off, rebuilt)]
    lines = []
    for index in range(3 * len(BREAKAGES)):
        doc = copy.deepcopy(rng.choice(bases))
        doc["schema"] = st.SCHEMA_GRADUATE
        doc["graduate"] = random_graduate(rng)
        unlink = doc["graduate"]["on_ceiling"] == st.ON_CEILING_UNLINK
        doc["hard_stop"]["mode"] = "on" if unlink else "off"
        lines.append({"ok": True, "text": st.canonical_json(doc).decode()})
        broken = copy.deepcopy(doc)
        BREAKAGES[index % len(BREAKAGES)](broken, rng)
        lines.append({"ok": False, "text": json.dumps(broken, sort_keys=True, ensure_ascii=False)})
    return "".join(json.dumps(line, sort_keys=True, ensure_ascii=False) + "\n"
                   for line in lines).encode()
