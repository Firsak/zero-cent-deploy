"""Authoritative kill switch state `gs://zcd-state-<projnum>/killswitch/state.json`.

This module is pure: model, canonical JSON (shared with the Rust CLI through
`killswitch/schema/state.schema.json` and the golden files), rebuild from mirror labels, and the
spend history objects. No I/O and no Google imports.

Encoding rules (the Rust side must match them byte for byte, see `schema/README.md`):
- canonical JSON = sorted keys, 2-space indent, `": "` / `","` separators, UTF-8, trailing newline;
- every field is always present; absent values are `null`;
- money is a decimal string without exponent or trailing zeros ("0.55", "1", "0.02"), `Decimal`
  in Python, never a float;
- interval keys are the raw `costIntervalStart` strings of budget messages;
- timestamps written by the kill switch are UTC `YYYY-MM-DDTHH:MM:SSZ`; readers accept RFC 3339;
- the exceptions to "always present": `scaling` of an intent (and of `restore_pending`) and
  `alerted` of an intent are written only when they hold an entry, and readers take a missing
  key as empty, so objects without them, from before they existed, stay valid both ways. The
  top-level `tripwire` is written only when it is set; a missing key means the defaults
  (traffic tripwire at `DEFAULT_TRIPWIRE_PERCENT`, no fast alerts, never tripped);
- schema 1 has no `graduate`; schema 2 (the paid project of a graduated app) always has one.
  The written `schema` follows `graduate`, so the two never disagree; a reader that sees them
  disagree treats the object as corrupt.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any
from zoneinfo import ZoneInfo

SCHEMA_VERSION = 1
# The state of the paid project of a graduated app: schema 1 plus `graduate`.
SCHEMA_GRADUATE = 2

# Object names in the state bucket.
STATE_OBJECT = "killswitch/state.json"
CORRUPT_PREFIX = "killswitch/state.corrupt-"  # + <ts>.json
TRIPS_PREFIX = "killswitch/trips/"  # revive archive (written by the CLI)
HISTORY_PREFIX = "history/"  # + <YYYY-MM>.jsonl
REJECTED_PREFIX = "rejected/"  # + <YYYY-MM-DDTHH>Z.json

LEVELS = (0, 50, 100)

# Cloud Run v2 ingress enum.
INGRESS_ALL = "INGRESS_TRAFFIC_ALL"
INGRESS_INTERNAL = "INGRESS_TRAFFIC_INTERNAL_ONLY"
INGRESS_INTERNAL_LB = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
# Values an intent may hold: a prior ingress is never `internal`.
PRIOR_INGRESS_VALUES = (INGRESS_ALL, INGRESS_INTERNAL_LB)

# Cloud Run v2 service-level scaling (`Service.scaling.scalingMode`).
SCALING_AUTOMATIC = "AUTOMATIC"
SCALING_MANUAL = "MANUAL"
SCALING_MODES = (SCALING_AUTOMATIC, SCALING_MANUAL)
INT32_MAX = 2**31 - 1

# Label mirrors. Same codec as `crates/zcd-gcp/src/labels.rs` (the CLI only removes
# `zcd-prev-scaling`; only the kill switch reads it back).
LABEL_KS_LEVEL = "zcd-ks-level"
LABEL_PREV_INGRESS = "zcd-prev-ingress"
LABEL_PREV_SCALING = "zcd-prev-scaling"
# On a VM the kill switch stopped while the state refused writes, next to `zcd-ks-degraded`: the
# status it had (always `running`: only running VMs are stopped).
LABEL_PREV_STATUS = "zcd-prev-status"
PREV_STATUS_RUNNING = "running"
LABEL_HARD_STOP = "zcd-hard-stop"
# On the own service, next to `zcd-ks-level`: when the kill switch first closed the project
# while its state object refused every write (`encode_degraded_label`). The labels are then the
# only record of the trip; only `zcd revive` removes this one.
LABEL_KS_DEGRADED = "zcd-ks-degraded"
# Project label mirrors of the traffic tripwire settings (`zcd init` writes both after the state):
# `zcd-tripwire=<percent>|off`, `zcd-fast-alerts=on|off`.
LABEL_TRIPWIRE = "zcd-tripwire"
LABEL_FAST_ALERTS = "zcd-fast-alerts"
# Labels of a graduated app; the same names as `crates/zcd-core/src/reconcile/graduate/labels.rs`.
# On the paid project: the app it was made for, and the mirrors of its ceiling settings, from
# which the kill switch rebuilds `graduate` when the state object is lost.
LABEL_GRADUATE = "zcd-graduate"
# On the old service: the paid project the app moved to (deploys refused).
LABEL_GRADUATED_TO = "zcd-graduated-to"
# On the new service until the switch stage: no `allUsers`.
LABEL_GRADUATE_PRIVATE = "zcd-graduate-private"
# On a service in maintenance mode, value `MAINTENANCE_ON`.
LABEL_MAINTENANCE = "zcd-maintenance"
MAINTENANCE_ON = "on"
LABEL_GRAD_CEILING = "zcd-grad-ceiling"  # minor units of the currency
LABEL_GRAD_FIXED = "zcd-grad-fixed"  # minor units of the currency
LABEL_GRAD_CURRENCY = "zcd-grad-currency"  # ISO 4217, lower case
LABEL_GRAD_ON_CEILING = "zcd-grad-on-ceiling"  # alert | stop | unlink
LABEL_GRAD_BUDGET = "zcd-grad-budget"  # budget ID
LABEL_GRAD_PRICES = "zcd-grad-prices"  # first 12 hex digits of the prices sha256
GRADUATE_MIRROR_LABELS = (LABEL_GRAD_CEILING, LABEL_GRAD_FIXED, LABEL_GRAD_CURRENCY,
                          LABEL_GRAD_ON_CEILING, LABEL_GRAD_BUDGET, LABEL_GRAD_PRICES)

# `graduate.on_ceiling`: what the kill switch does at the ceiling.
ON_CEILING_ALERT = "alert"  # closes nothing, records `ceiling_alert`
ON_CEILING_STOP = "stop"  # reversible stop (the default)
ON_CEILING_UNLINK = "unlink"  # reversible stop, billing unlink at 100 % (hard stop on)
ON_CEILING_VALUES = (ON_CEILING_ALERT, ON_CEILING_STOP, ON_CEILING_UNLINK)

_INGRESS_TO_LABEL = {
    INGRESS_ALL: "all",
    INGRESS_INTERNAL: "internal",
    INGRESS_INTERNAL_LB: "internal-and-cloud-load-balancing",
}
_LABEL_TO_INGRESS = {v: k for k, v in _INGRESS_TO_LABEL.items()}

MODE_REARM = "rearm"
MODE_RAISE_BUDGET = "raise_budget"
STATUS_ACTING = "acting"
STATUS_UNLINKING = "unlinking"
STATUS_DONE = "done"

# Traffic tripwire. The threshold is a share of the budget per hour; 0 turns the tripwire off.
DEFAULT_TRIPWIRE_PERCENT = 10
MAX_TRIPWIRE_PERCENT = 100
# What raised the level: Cloud Monitoring metrics read by the kill switch, or an alert policy
# incident `zcd init --fast-alerts` created.
TRIPWIRE_METRICS = "metrics"
TRIPWIRE_ALERT = "alert"
TRIPWIRE_SOURCES = (TRIPWIRE_METRICS, TRIPWIRE_ALERT)
MAX_DETAIL_CHARS = 300

# Billing months start at midnight America/Los_Angeles (seen in real budget messages: costIntervalStart 2026-11-01T07:00:00Z).
BILLING_TZ = ZoneInfo("America/Los_Angeles")
# After `revive --raise-budget`, a message published within this long may still carry the old
# budgetAmount.
RAISE_BUDGET_GRACE = timedelta(hours=1)

_SCALING_LABEL_RE = re.compile(r"(auto|manual)-min(\d{1,10})(?:-max(\d{1,10}))?(?:-manual(\d{1,10}))?")
_MONEY_RE = re.compile(r"^(0|-?(0\.[0-9]*[1-9]|[1-9][0-9]*(\.[0-9]*[1-9])?))$")
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
_CURRENCY_RE = re.compile(r"[A-Z]{3}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")


class StateCorrupt(ValueError):
    """The state object is not valid JSON or does not match schema 1 or 2."""


# ---------------------------------------------------------------------------------------------
# Scalars
# ---------------------------------------------------------------------------------------------


def money_str(value: Decimal) -> str:
    """Canonical decimal string: no exponent, no trailing zeros, no `-0`."""
    if not value.is_finite():
        raise ValueError(f"money must be finite, got {value}")
    if value == 0:
        return "0"
    # `normalize()` drops trailing zeros, so the fixed-point form has none either.
    return format(value.normalize(), "f")


def parse_money(text: object, what: str = "money") -> Decimal:
    if not isinstance(text, str) or not _MONEY_RE.fullmatch(text):
        raise StateCorrupt(f"{what}: expected a canonical decimal string, got {text!r}")
    return Decimal(text)  # the regex admits only valid decimals


def parse_ts(text: str) -> datetime:
    """Parses an RFC 3339 timestamp into an aware UTC datetime; `ValueError` otherwise."""
    if not isinstance(text, str) or not _TS_RE.fullmatch(text):
        raise ValueError(f"not an RFC 3339 timestamp: {text!r}")
    return datetime.fromisoformat(text).astimezone(UTC)  # the regex requires an offset


def format_ts(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def billing_month(interval: str) -> str:
    """`YYYY-MM` of a `costIntervalStart` in Pacific time: the history file name."""
    return parse_ts(interval).astimezone(BILLING_TZ).strftime("%Y-%m")


def billing_interval_start(moment: datetime) -> datetime:
    """Start of the billing month (midnight America/Los_Angeles) containing `moment`, in UTC."""
    local = moment.astimezone(BILLING_TZ)
    return datetime(local.year, local.month, 1, tzinfo=BILLING_TZ).astimezone(UTC)


def previous_interval_start(interval: str) -> str:
    """`costIntervalStart` of the billing month before `interval` (UTC, canonical format).

    `zcd revive` records `cost_at_ack` for the current and this previous interval.
    """
    local = parse_ts(interval).astimezone(BILLING_TZ)
    year, month = (local.year, local.month - 1) if local.month > 1 else (local.year - 1, 12)
    start = datetime(year, month, 1, tzinfo=BILLING_TZ)
    return format_ts(start)


def encode_ingress_label(ingress: str) -> str:
    return _INGRESS_TO_LABEL.get(ingress, "all")


def decode_ingress_label(value: str | None) -> str | None:
    return _LABEL_TO_INGRESS.get(value or "")


def encode_scaling_label(scaling: PriorScaling) -> str:
    """`auto-min2`, `auto-min0-max20`, `manual-min0-manual3`: a label value (lower case, digits,
    `-`, at most 51 characters) that keeps every field of the prior scaling."""
    mode = "manual" if scaling.scaling_mode == SCALING_MANUAL else "auto"
    text = f"{mode}-min{scaling.min_instance_count}"
    if scaling.max_instance_count is not None:
        text += f"-max{scaling.max_instance_count}"
    if scaling.manual_instance_count is not None:
        text += f"-manual{scaling.manual_instance_count}"
    return text


def decode_scaling_label(value: str | None) -> PriorScaling | None:
    match = _SCALING_LABEL_RE.fullmatch(value or "")
    if match is None:
        return None
    counts = [None if g is None else int(g) for g in match.groups()[1:]]
    if any(c is not None and c > INT32_MAX for c in counts):
        return None
    mode, (low, high, manual) = match.group(1), counts
    assert low is not None  # the regex requires it
    return PriorScaling(SCALING_MANUAL if mode == "manual" else SCALING_AUTOMATIC, low, high,
                        manual)


def encode_degraded_label(moment: datetime) -> str:
    """`zcd-ks-degraded` value: the UTC time in the characters a label value allows (lower-case
    letters and digits), e.g. `20261114t161500z`. Same format as the CLI reads."""
    return moment.astimezone(UTC).strftime("%Y%m%dt%H%M%Sz")


def decode_degraded_label(value: str | None) -> datetime | None:
    """The time a `zcd-ks-degraded` value names, `None` if it is not one."""
    if not value or not re.fullmatch(r"\d{8}t\d{6}z", value):
        return None
    try:
        return datetime.strptime(value, "%Y%m%dt%H%M%Sz").replace(tzinfo=UTC)
    except ValueError:
        return None


def degraded_release_message(episode: str) -> str:
    """`message` of a `SITE_DISABLE` release made while the state refused writes: names the
    episode (the `zcd-ks-degraded` value of the kill switch), so only sites disabled in this
    episode are taken from the release history."""
    return f"{LABEL_KS_DEGRADED}={episode}"


# Narrowest first: a recorded prior ingress is never wider than the ingress it replaced.
INGRESS_WIDTH = {INGRESS_INTERNAL: 0, INGRESS_INTERNAL_LB: 1, INGRESS_ALL: 2}


def narrowest_ingress(*values: str) -> str:
    return min(values, key=lambda value: INGRESS_WIDTH.get(value, 2))


def decode_level_label(value: str | None) -> int | None:
    if value in ("0", "50", "100"):
        return int(value)
    return None


def encode_tripwire_label(percent: int) -> str:
    """`zcd-tripwire` value: the percent of the budget per hour, `off` for 0."""
    return "off" if percent == 0 else str(percent)


def decode_tripwire_label(value: str | None) -> int | None:
    """Percent of a `zcd-tripwire` value (`off` = 0); `None` for anything else."""
    if value == "off":
        return 0
    if value is not None and re.fullmatch(r"[1-9][0-9]{0,2}", value) \
            and int(value) <= MAX_TRIPWIRE_PERCENT:
        return int(value)
    return None


def normalize_prior_ingress(ingress: str) -> str:
    """Prior ingress as stored in the intent. Unknown or unspecified values become
    `INGRESS_TRAFFIC_ALL`, the Cloud Run default, so the state stays schema-valid."""
    return ingress if ingress in PRIOR_INGRESS_VALUES else INGRESS_ALL


# ---------------------------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------------------------


@dataclass
class HardStop:
    """Single authority for the hard stop mode; the project label is only a mirror."""

    mode: str = "off"
    consented_by: str | None = None
    consented_at: str | None = None
    project_id: str = ""


@dataclass
class TripwireTrip:
    """The traffic tripwire raised the current trip: `source` is `metrics` (Cloud Monitoring
    read on a budget message) or `alert` (an incident of zcd's alert policy). `rate` and
    `threshold` are spend per hour in the budget's currency (`null` for an alert)."""

    source: str
    at: str
    rate: Decimal | None
    threshold: Decimal | None
    detail: str


@dataclass
class Tripwire:
    """Traffic tripwire settings and its last trip. `percent_per_hour`: the threshold as a
    percent of the budget per hour, `None` = `DEFAULT_TRIPWIRE_PERCENT`, 0 = off (written by
    `zcd init`). `fast_alerts`: zcd's alert policies exist (`zcd init --fast-alerts`).
    `acked_at`: the last `zcd revive`; the tripwire counts only traffic after it. `tripped`:
    set when the tripwire raised the level, cleared when a budget message raises it."""

    percent_per_hour: int | None = None
    fast_alerts: bool = False
    acked_at: str | None = None
    tripped: TripwireTrip | None = None

    def percent(self) -> int:
        return DEFAULT_TRIPWIRE_PERCENT if self.percent_per_hour is None \
            else self.percent_per_hour


@dataclass
class SiteIntent:
    prior_version: str | None
    config_json: dict[str, Any] | None


@dataclass(frozen=True)
class PriorScaling:
    """Service-level scaling (`Service.scaling`) of a service before the kill switch set it to
    keep no instance. Counts the API left out are 0 (`min_instance_count`) or
    `None` (the other two, never sent back on restore)."""

    scaling_mode: str = SCALING_AUTOMATIC
    min_instance_count: int = 0
    max_instance_count: int | None = None
    manual_instance_count: int | None = None

    def always_on(self) -> int:
        """Instances this setting keeps running without traffic (same rule as the CLI's
        `ServiceScaling::always_on`)."""
        if self.scaling_mode == SCALING_MANUAL:
            return max(self.manual_instance_count or 0, self.min_instance_count)
        return self.min_instance_count


@dataclass
class Intent:
    """What the kill switch closed and how to restore it.

    `status`: `acting` = reversible stops; `unlinking` = billing unlink started; `done` = unlinked.
    `unlink_requested_at`: when the kill switch last wrote `unlinking`, right before calling the
    unlink (billing is still on, so this write lands). Cleared again when the call failed and
    `getBillingInfo` right after it still shows billing enabled; moved to "now" by
    every attempt that cannot read `getBillingInfo` while `unlinking`. Long after it,
    `unlinking` with billing enabled means the unlink went through and a human re-linked it
    (`done` was lost).
    """

    billing_account: str | None = None
    services: dict[str, str] = field(default_factory=dict)
    sites: dict[str, SiteIntent] = field(default_factory=dict)
    vms: list[str] = field(default_factory=list)
    status: str = STATUS_ACTING
    unlink_requested_at: str | None = None
    # Services whose service-level scaling kept instances running: the prior scaling. Restored
    # by `zcd revive` with the service's ingress (one item in `restored.services`).
    scaling: dict[str, PriorScaling] = field(default_factory=dict)
    # Services already reported (ALERT) in this trip as left running: a template that keeps
    # instances or CPU, or a service the kill switch may not change. Reported once per trip;
    # never copied into `restore_pending` (a `RestorePending` keeps it empty).
    alerted: list[str] = field(default_factory=list)


@dataclass
class Restored:
    services: list[str] = field(default_factory=list)
    sites: list[str] = field(default_factory=list)
    vms: list[str] = field(default_factory=list)


@dataclass
class RestorePending(Intent):
    """Copy of the intent during `zcd revive`, plus the items already restored."""

    restored: Restored = field(default_factory=Restored)


@dataclass
class Ack:
    """Written by `zcd revive`."""

    mode: str = MODE_REARM
    acked_through_interval: str | None = None
    tripped_level: int = 0
    cost_at_ack: dict[str, Decimal] = field(default_factory=dict)
    budget_amount: Decimal | None = None
    raised_at: str | None = None


@dataclass
class CeilingAlert:
    """`on_ceiling = alert`: the last message that reached the ceiling."""

    interval: str
    cost: Decimal
    at: str


@dataclass
class GraduateState:
    """Ceiling settings of a graduated app, written by `zcd graduate` (schema 2 only).

    `ceiling` (> 0) and `fixed_monthly` (>= 0) are in `currency`, the billing account's
    (ISO 4217, upper case). `budget_id`: the guard budget; its messages carry it as the
    `budgetId` attribute. `prices_sha256`: hash of the prices object (`prices.py`).
    `hard_stop.mode` is `on` exactly when `on_ceiling` is `unlink`; `hard_stop` is the
    authority."""

    app: str
    ceiling: Decimal
    currency: str
    fixed_monthly: Decimal
    on_ceiling: str
    budget_id: str
    prices_sha256: str
    ceiling_alert: CeilingAlert | None = None


@dataclass
class KillSwitchState:
    rebuilt: bool = False
    trip_level: int = 0
    tripped_at: str | None = None
    trip_key: str | None = None
    trip_interval: str | None = None
    intent: Intent | None = None
    restore_pending: RestorePending | None = None
    ack: Ack | None = None
    last_interval_seen: str | None = None
    hard_stop: HardStop = field(default_factory=HardStop)
    # `None`: the defaults (module docstring); written only when set.
    tripwire: Tripwire | None = None
    # Schema 2 only: the paid project of a graduated app.
    graduate: GraduateState | None = None

    @property
    def schema(self) -> int:
        """The format version this state is written with: 2 with `graduate`, else 1."""
        return SCHEMA_GRADUATE if self.graduate is not None else SCHEMA_VERSION

    def tripwire_percent(self) -> int:
        return DEFAULT_TRIPWIRE_PERCENT if self.tripwire is None else self.tripwire.percent()

    def tripped_by_tripwire(self) -> bool:
        return self.trip_level >= 50 and self.tripwire is not None \
            and self.tripwire.tripped is not None


def fresh_state(project_id: str, *, hard_stop: str = "off", consented_by: str | None = None,
                consented_at: str | None = None,
                graduate: GraduateState | None = None) -> KillSwitchState:
    """Initial object written by `zcd init` (with `graduate`: by `zcd graduate`)."""
    return KillSwitchState(
        hard_stop=HardStop(mode=hard_stop, consented_by=consented_by, consented_at=consented_at,
                           project_id=project_id),
        graduate=graduate,
    )


def trip_key(interval: str, level: int) -> str:
    return f"{interval}/{level}"


# ---------------------------------------------------------------------------------------------
# Serialisation
# ---------------------------------------------------------------------------------------------


def _scaling_body(scaling: PriorScaling) -> dict[str, Any]:
    return {
        "scaling_mode": scaling.scaling_mode,
        "min_instance_count": scaling.min_instance_count,
        "max_instance_count": scaling.max_instance_count,
        "manual_instance_count": scaling.manual_instance_count,
    }


def _intent_body(intent: Intent) -> dict[str, Any]:
    body: dict[str, Any] = {
        "billing_account": intent.billing_account,
        "services": dict(sorted(intent.services.items())),
        "sites": {
            site: {"prior_version": s.prior_version, "config_json": s.config_json}
            for site, s in sorted(intent.sites.items())
        },
        "vms": sorted(set(intent.vms)),
        "status": intent.status,
        "unlink_requested_at": intent.unlink_requested_at,
    }
    if intent.scaling:  # only when it holds an entry (module docstring)
        body["scaling"] = {name: _scaling_body(prior)
                           for name, prior in sorted(intent.scaling.items())}
    if intent.alerted:  # the same
        body["alerted"] = sorted(set(intent.alerted))
    return body


def to_dict(state: KillSwitchState) -> dict[str, Any]:
    restore: dict[str, Any] | None = None
    if state.restore_pending is not None:
        rp = state.restore_pending
        restore = _intent_body(rp)
        restore.pop("alerted", None)  # per trip: never part of a revive
        restore["restored"] = {
            "services": sorted(set(rp.restored.services)),
            "sites": sorted(set(rp.restored.sites)),
            "vms": sorted(set(rp.restored.vms)),
        }
    ack: dict[str, Any] | None = None
    if state.ack is not None:
        a = state.ack
        ack = {
            "mode": a.mode,
            "acked_through_interval": a.acked_through_interval,
            "tripped_level": a.tripped_level,
            "cost_at_ack": {k: money_str(v) for k, v in sorted(a.cost_at_ack.items())},
            "budget_amount": None if a.budget_amount is None else money_str(a.budget_amount),
            "raised_at": a.raised_at,
        }
    hs = state.hard_stop
    body: dict[str, Any] = {
        "schema": state.schema,
        "rebuilt": state.rebuilt,
        "trip_level": state.trip_level,
        "tripped_at": state.tripped_at,
        "trip_key": state.trip_key,
        "trip_interval": state.trip_interval,
        "intent": None if state.intent is None else _intent_body(state.intent),
        "restore_pending": restore,
        "ack": ack,
        "last_interval_seen": state.last_interval_seen,
        "hard_stop": {
            "mode": hs.mode,
            "consented_by": hs.consented_by,
            "consented_at": hs.consented_at,
            "project_id": hs.project_id,
        },
    }
    if state.tripwire is not None:  # only when set (module docstring)
        body["tripwire"] = _tripwire_body(state.tripwire)
    if state.graduate is not None:  # schema 2 only
        body["graduate"] = _graduate_body(state.graduate)
    return body


def _graduate_body(g: GraduateState) -> dict[str, Any]:
    alert = g.ceiling_alert
    return {
        "app": g.app,
        "ceiling": money_str(g.ceiling),
        "currency": g.currency,
        "fixed_monthly": money_str(g.fixed_monthly),
        "on_ceiling": g.on_ceiling,
        "budget_id": g.budget_id,
        "prices_sha256": g.prices_sha256,
        "ceiling_alert": None if alert is None else {
            "interval": alert.interval,
            "cost": money_str(alert.cost),
            "at": alert.at,
        },
    }


def _tripwire_body(tw: Tripwire) -> dict[str, Any]:
    trip = tw.tripped
    return {
        "percent_per_hour": tw.percent_per_hour,
        "fast_alerts": tw.fast_alerts,
        "acked_at": tw.acked_at,
        "tripped": None if trip is None else {
            "source": trip.source,
            "at": trip.at,
            "rate": None if trip.rate is None else money_str(trip.rate),
            "threshold": None if trip.threshold is None else money_str(trip.threshold),
            "detail": trip.detail,
        },
    }


def canonical_json(obj: Any) -> bytes:
    """The one serialisation used for state objects and golden files."""
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def dumps(state: KillSwitchState) -> bytes:
    """Canonical bytes of `state`. A state `loads` would refuse raises `StateCorrupt` instead, so
    no writer leaves an object both readers reject."""
    body = to_dict(state)
    from_dict(body)
    return canonical_json(body)


def loads(data: bytes) -> KillSwitchState:
    """Parses and validates a state object. Anything unexpected raises `StateCorrupt`, which the
    reconciler treats as "corrupt": move aside, rebuild, act on the base level."""
    try:
        raw = json.loads(data.decode("utf-8"), parse_constant=_reject_constant)
    except ValueError as exc:  # UnicodeDecodeError and JSONDecodeError included
        raise StateCorrupt(f"state is not valid JSON: {exc}") from exc
    return from_dict(raw)


def _reject_constant(text: str) -> Any:
    raise ValueError(f"non-finite number in state: {text}")


def _obj(value: Any, keys: tuple[str, ...], what: str,
         optional: tuple[str, ...] = ()) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise StateCorrupt(f"{what}: expected an object")
    if not set(keys) <= set(value) <= set(keys) | set(optional):
        raise StateCorrupt(f"{what}: keys {sorted(value)} != {sorted(keys)}")
    return value


def _opt_str(value: Any, what: str) -> str | None:
    if value is None or (isinstance(value, str) and value):
        return value
    raise StateCorrupt(f"{what}: expected a non-empty string or null")


def _opt_ts(value: Any, what: str) -> str | None:
    value = _opt_str(value, what)
    if value is not None:
        try:
            parse_ts(value)
        except ValueError as exc:
            raise StateCorrupt(f"{what}: {exc}") from exc
    return value


def _level(value: Any, what: str) -> int:
    if type(value) is not int or value not in LEVELS:
        raise StateCorrupt(f"{what}: expected 0, 50 or 100")
    return value


def _str_list(value: Any, what: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise StateCorrupt(f"{what}: expected a list of strings")
    return list(value)


_INTENT_KEYS = ("billing_account", "services", "sites", "vms", "status", "unlink_requested_at")
_INTENT_OPTIONAL = ("scaling", "alerted")
_RESTORE_OPTIONAL = ("scaling",)
_SCALING_KEYS = ("scaling_mode", "min_instance_count", "max_instance_count",
                 "manual_instance_count")


def _count(value: Any, what: str, *, nullable: bool) -> int | None:
    if value is None and nullable:
        return None
    if type(value) is not int or not 0 <= value <= INT32_MAX:
        raise StateCorrupt(f"{what}: expected an integer 0..{INT32_MAX}"
                           f"{' or null' if nullable else ''}")
    return value


def _scaling_map(value: Any, what: str) -> dict[str, PriorScaling]:
    if not isinstance(value, dict):
        raise StateCorrupt(f"{what}: expected {{name: prior scaling}}")
    out: dict[str, PriorScaling] = {}
    for name, body in value.items():
        if not isinstance(name, str) or not name:
            raise StateCorrupt(f"{what}: empty service name")
        body = _obj(body, _SCALING_KEYS, f"{what}.{name}")
        if body["scaling_mode"] not in SCALING_MODES:
            raise StateCorrupt(f"{what}.{name}.scaling_mode: unknown value "
                               f"{body['scaling_mode']!r}")
        out[name] = PriorScaling(
            scaling_mode=body["scaling_mode"],
            min_instance_count=_count(body["min_instance_count"], f"{what}.{name}.min",
                                      nullable=False) or 0,
            max_instance_count=_count(body["max_instance_count"], f"{what}.{name}.max",
                                      nullable=True),
            manual_instance_count=_count(body["manual_instance_count"],
                                         f"{what}.{name}.manual", nullable=True),
        )
    return out


def _intent_fields(raw: dict[str, Any], what: str) -> dict[str, Any]:
    services = raw["services"]
    if not isinstance(services, dict) or not all(
        isinstance(k, str) and k and v in PRIOR_INGRESS_VALUES for k, v in services.items()
    ):
        raise StateCorrupt(f"{what}.services: expected {{name: prior non-internal ingress}}")
    sites_raw = raw["sites"]
    if not isinstance(sites_raw, dict):
        raise StateCorrupt(f"{what}.sites: expected an object")
    sites: dict[str, SiteIntent] = {}
    for site, body in sites_raw.items():
        body = _obj(body, ("prior_version", "config_json"), f"{what}.sites.{site}")
        cfg = body["config_json"]
        if cfg is not None and not isinstance(cfg, dict):
            raise StateCorrupt(f"{what}.sites.{site}.config_json: expected an object or null")
        sites[site] = SiteIntent(_opt_str(body["prior_version"], f"{what}.sites.{site}"), cfg)
    if raw["status"] not in (STATUS_ACTING, STATUS_UNLINKING, STATUS_DONE):
        raise StateCorrupt(f"{what}.status: unknown value {raw['status']!r}")
    return {
        "billing_account": _opt_str(raw["billing_account"], f"{what}.billing_account"),
        "services": dict(services),
        "sites": sites,
        "vms": _str_list(raw["vms"], f"{what}.vms"),
        "status": raw["status"],
        "unlink_requested_at": _opt_ts(raw["unlink_requested_at"],
                                       f"{what}.unlink_requested_at"),
        "scaling": _scaling_map(raw.get("scaling", {}), f"{what}.scaling"),
        "alerted": _str_list(raw.get("alerted", []), f"{what}.alerted"),
    }


def _opt_money(value: Any, what: str) -> Decimal | None:
    return None if value is None else parse_money(value, what)


def _tripwire(raw: Any) -> Tripwire:
    tw = _obj(raw, ("percent_per_hour", "fast_alerts", "acked_at", "tripped"), "tripwire")
    percent = tw["percent_per_hour"]
    if percent is not None and (type(percent) is not int
                                or not 0 <= percent <= MAX_TRIPWIRE_PERCENT):
        raise StateCorrupt(f"tripwire.percent_per_hour: expected 0..{MAX_TRIPWIRE_PERCENT} "
                           "or null")
    if not isinstance(tw["fast_alerts"], bool):
        raise StateCorrupt("tripwire.fast_alerts: expected a boolean")
    trip = None
    if tw["tripped"] is not None:
        t = _obj(tw["tripped"], ("source", "at", "rate", "threshold", "detail"),
                 "tripwire.tripped")
        if t["source"] not in TRIPWIRE_SOURCES:
            raise StateCorrupt(f"tripwire.tripped.source: unknown value {t['source']!r}")
        at = _opt_ts(t["at"], "tripwire.tripped.at")
        if at is None:
            raise StateCorrupt("tripwire.tripped.at: expected a timestamp")
        detail = _opt_str(t["detail"], "tripwire.tripped.detail")
        if detail is None or len(detail) > MAX_DETAIL_CHARS:
            raise StateCorrupt(f"tripwire.tripped.detail: expected 1..{MAX_DETAIL_CHARS} "
                               "characters")
        trip = TripwireTrip(t["source"], at, _opt_money(t["rate"], "tripwire.tripped.rate"),
                            _opt_money(t["threshold"], "tripwire.tripped.threshold"), detail)
    return Tripwire(percent, tw["fast_alerts"], _opt_ts(tw["acked_at"], "tripwire.acked_at"),
                    trip)


_GRADUATE_KEYS = ("app", "ceiling", "currency", "fixed_monthly", "on_ceiling", "budget_id",
                  "prices_sha256", "ceiling_alert")


def _graduate(raw: Any) -> GraduateState:
    g = _obj(raw, _GRADUATE_KEYS, "graduate")
    app = _opt_str(g["app"], "graduate.app")
    budget_id = _opt_str(g["budget_id"], "graduate.budget_id")
    if app is None or budget_id is None:
        raise StateCorrupt("graduate: app and budget_id must be non-empty strings")
    ceiling = parse_money(g["ceiling"], "graduate.ceiling")
    if ceiling <= 0:
        raise StateCorrupt("graduate.ceiling: must be positive")
    fixed = parse_money(g["fixed_monthly"], "graduate.fixed_monthly")
    if fixed < 0:
        raise StateCorrupt("graduate.fixed_monthly: must not be negative")
    currency = g["currency"]
    if not isinstance(currency, str) or not _CURRENCY_RE.fullmatch(currency):
        raise StateCorrupt(f"graduate.currency: expected an upper-case ISO 4217 code, got "
                           f"{currency!r}")
    if g["on_ceiling"] not in ON_CEILING_VALUES:
        raise StateCorrupt(f"graduate.on_ceiling: unknown value {g['on_ceiling']!r}")
    digest = g["prices_sha256"]
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        raise StateCorrupt("graduate.prices_sha256: expected 64 lower-case hex digits")
    alert = None
    if g["ceiling_alert"] is not None:
        a = _obj(g["ceiling_alert"], ("interval", "cost", "at"), "graduate.ceiling_alert")
        interval = _opt_ts(a["interval"], "graduate.ceiling_alert.interval")
        at = _opt_ts(a["at"], "graduate.ceiling_alert.at")
        if interval is None or at is None:
            raise StateCorrupt("graduate.ceiling_alert: interval and at must be timestamps")
        alert = CeilingAlert(interval, parse_money(a["cost"], "graduate.ceiling_alert.cost"), at)
    return GraduateState(app, ceiling, currency, fixed, g["on_ceiling"], budget_id, digest, alert)


def from_dict(raw: Any) -> KillSwitchState:
    top = _obj(
        raw,
        ("schema", "rebuilt", "trip_level", "tripped_at", "trip_key", "trip_interval", "intent",
         "restore_pending", "ack", "last_interval_seen", "hard_stop"),
        "state",
        ("tripwire", "graduate"),
    )
    # Integers 1 and 2 only, like the Rust reader: `1.0` and `true` are not schema 1.
    if type(top["schema"]) is not int or top["schema"] not in (SCHEMA_VERSION, SCHEMA_GRADUATE):
        raise StateCorrupt(f"state.schema: unsupported version {top['schema']!r}")
    graduate = None if top.get("graduate") is None else _graduate(top["graduate"])
    if (graduate is not None) != (top["schema"] == SCHEMA_GRADUATE):
        raise StateCorrupt(f"state.schema: {top['schema']} "
                           f"{'with' if graduate is not None else 'without'} graduate")
    if not isinstance(top["rebuilt"], bool):
        raise StateCorrupt("state.rebuilt: expected a boolean")

    intent = None
    if top["intent"] is not None:
        intent = Intent(**_intent_fields(_obj(top["intent"], _INTENT_KEYS, "intent",
                                              _INTENT_OPTIONAL), "intent"))

    restore = None
    if top["restore_pending"] is not None:
        rp = _obj(top["restore_pending"], (*_INTENT_KEYS, "restored"), "restore_pending",
                  _RESTORE_OPTIONAL)
        done = _obj(rp["restored"], ("services", "sites", "vms"), "restore_pending.restored")
        restore = RestorePending(
            **_intent_fields(rp, "restore_pending"),
            restored=Restored(
                services=_str_list(done["services"], "restored.services"),
                sites=_str_list(done["sites"], "restored.sites"),
                vms=_str_list(done["vms"], "restored.vms"),
            ),
        )

    ack = None
    if top["ack"] is not None:
        a = _obj(top["ack"], ("mode", "acked_through_interval", "tripped_level", "cost_at_ack",
                              "budget_amount", "raised_at"), "ack")
        if a["mode"] not in (MODE_REARM, MODE_RAISE_BUDGET):
            raise StateCorrupt(f"ack.mode: unknown value {a['mode']!r}")
        if not isinstance(a["cost_at_ack"], dict):
            raise StateCorrupt("ack.cost_at_ack: expected an object")
        costs = {}
        for interval, cost in a["cost_at_ack"].items():
            _opt_ts(interval, "ack.cost_at_ack key")
            costs[interval] = parse_money(cost, f"ack.cost_at_ack[{interval}]")
        budget = None if a["budget_amount"] is None else parse_money(a["budget_amount"],
                                                                     "ack.budget_amount")
        if budget is not None and budget <= 0:
            raise StateCorrupt("ack.budget_amount: must be positive")
        if a["mode"] == MODE_RAISE_BUDGET and (budget is None or a["raised_at"] is None):
            raise StateCorrupt("ack: raise_budget needs budget_amount and raised_at")
        ack = Ack(
            mode=a["mode"],
            acked_through_interval=_opt_ts(a["acked_through_interval"], "ack.acked_through"),
            tripped_level=_level(a["tripped_level"], "ack.tripped_level"),
            cost_at_ack=costs,
            budget_amount=budget,
            raised_at=_opt_ts(a["raised_at"], "ack.raised_at"),
        )

    hs = _obj(top["hard_stop"], ("mode", "consented_by", "consented_at", "project_id"),
              "hard_stop")
    if hs["mode"] not in ("on", "off"):
        raise StateCorrupt(f"hard_stop.mode: unknown value {hs['mode']!r}")
    if not isinstance(hs["project_id"], str) or not hs["project_id"]:
        raise StateCorrupt("hard_stop.project_id: expected a non-empty string")

    if graduate is not None and (hs["mode"] == "on") != (graduate.on_ceiling == ON_CEILING_UNLINK):
        raise StateCorrupt(f"hard_stop.mode {hs['mode']!r} does not match graduate.on_ceiling "
                           f"{graduate.on_ceiling!r} (on exactly with unlink)")

    trip_level = _level(top["trip_level"], "trip_level")
    if trip_level >= 50 and intent is None:
        # The intent is always written before trip_level rises.
        raise StateCorrupt("trip_level >= 50 without an intent")

    return KillSwitchState(
        rebuilt=top["rebuilt"],
        trip_level=trip_level,
        tripped_at=_opt_ts(top["tripped_at"], "tripped_at"),
        trip_key=_opt_str(top["trip_key"], "trip_key"),
        trip_interval=_opt_ts(top["trip_interval"], "trip_interval"),
        intent=intent,
        restore_pending=restore,
        ack=ack,
        last_interval_seen=_opt_ts(top["last_interval_seen"], "last_interval_seen"),
        hard_stop=HardStop(
            mode=hs["mode"],
            consented_by=_opt_str(hs["consented_by"], "hard_stop.consented_by"),
            consented_at=_opt_ts(hs["consented_at"], "hard_stop.consented_at"),
            project_id=hs["project_id"],
        ),
        tripwire=None if top.get("tripwire") is None else _tripwire(top["tripwire"]),
        graduate=graduate,
    )


# ---------------------------------------------------------------------------------------------
# Rebuild from mirrors
# ---------------------------------------------------------------------------------------------


def rebuild_state(
    *,
    project_id: str,
    ks_level_label: str | None,
    hard_stop_label: str | None,
    prev_ingress_labels: dict[str, str],
    disabled_sites: list[str],
    prev_scaling_labels: dict[str, str] | None = None,
    tripwire_label: str | None = None,
    fast_alerts_label: str | None = None,
    site_priors: dict[str, str] | None = None,
    stopped_vms: list[str] | None = None,
) -> KillSwitchState:
    """State reconstructed from live resources and mirror labels, `rebuilt=true`.

    Fail-closed choices (never open anything):
    - `trip_level` = max(`zcd-ks-level` when valid, 50 if services still carry `zcd-prev-ingress`
      or `zcd-prev-scaling`, or a zcd site is `SITE_DISABLE`): closed resources mean the project
      was closed, even when the mirror says 0 (its update may have failed);
    - the intent holds what the mirrors know (prior ingress and prior service-level scaling per
      service, disabled sites with the version they served before, from `site_priors` when
      the release history names one, never a config; only the VMs of `stopped_vms`, those the
      current degraded episode stopped and labelled) and NO billing account, so unlink needs a
      fresh intent record;
    - `hard_stop.mode` follows the project mirror (`on` only if the label says exactly `on`);
      the consent fields are unknown (`null`);
    - the tripwire percent follows the `zcd-tripwire` mirror; without a valid one the default
      applies (never off by accident); `fast_alerts` follows `zcd-fast-alerts=on`;
    - no ack: the current message is judged by the base level.
    """
    scaling_labels = prev_scaling_labels or {}
    level = max(decode_level_label(ks_level_label) or 0,
                50 if (prev_ingress_labels or scaling_labels or disabled_sites) else 0)
    intent = None
    if level >= 50:
        services = {}
        for name, raw in prev_ingress_labels.items():
            ingress = decode_ingress_label(raw)
            if ingress is not None and ingress != INGRESS_INTERNAL:
                services[name] = ingress
        scaling = {}
        for name, raw in scaling_labels.items():
            prior = decode_scaling_label(raw)
            if prior is not None:
                scaling[name] = prior
        priors = site_priors or {}
        intent = Intent(
            services=services,
            sites={site: SiteIntent(priors.get(site), None) for site in disabled_sites},
            vms=sorted(set(stopped_vms or [])),
            scaling=scaling,
        )
    percent = decode_tripwire_label(tripwire_label)
    fast = fast_alerts_label == "on"
    tripwire = Tripwire(percent, fast) if percent is not None or fast else None
    return KillSwitchState(
        rebuilt=True,
        trip_level=level,
        intent=intent,
        hard_stop=HardStop(mode="on" if hard_stop_label == "on" else "off", project_id=project_id),
        tripwire=tripwire,
    )


def corrupt_object_name(moment: datetime) -> str:
    return f"{CORRUPT_PREFIX}{moment.astimezone(UTC).strftime('%Y%m%dT%H%M%S%fZ')}.json"


def rejected_object_name(moment: datetime) -> str:
    """One object per UTC hour, so rejected messages are stored at most once an hour."""
    return f"{REJECTED_PREFIX}{moment.astimezone(UTC).strftime('%Y-%m-%dT%HZ')}.json"


# ---------------------------------------------------------------------------------------------
# Spend history
# ---------------------------------------------------------------------------------------------


def history_object_name(interval: str) -> str:
    return f"{HISTORY_PREFIX}{billing_month(interval)}.jsonl"


def history_key(interval: str, cost: Decimal, test: bool = False) -> str:
    """Content key: one record per new spend value of an interval. Repeated or reordered
    messages with a value already recorded do not grow the file. Synthetic test messages get
    their own key, so a made-up cost never hides a real record with the same value."""
    base = f"{interval}|{money_str(cost)}"
    return f"{base}|test" if test else base


@dataclass(frozen=True)
class HistoryRecord:
    interval: str
    cost: Decimal
    budget: Decimal
    threshold: Decimal | None
    currency: str | None
    message_id: str
    publish_time: str
    level: int
    test: bool
    recorded_at: str
    # A graduated app: the spend rate per hour at list prices the kill switch estimated for the
    # ceiling threshold of this message (`zcd revive` checks the same threshold with it). Absent
    # when none was estimated; old lines have none either.
    rate: Decimal | None = None

    @property
    def key(self) -> str:
        return history_key(self.interval, self.cost, self.test)

    def to_line(self) -> bytes:
        body = {
            "key": self.key,
            "interval": self.interval,
            "cost": money_str(self.cost),
            "budget": money_str(self.budget),
            "threshold": None if self.threshold is None else money_str(self.threshold),
            "currency": self.currency,
            "message_id": self.message_id,
            "publish_time": self.publish_time,
            "level": self.level,
            "test": self.test,
            "recorded_at": self.recorded_at,
        }
        if self.rate is not None:
            body["rate"] = money_str(self.rate)
        return (json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                + "\n").encode("utf-8")


def tripwire_line(interval: str, trip: TripwireTrip, *, message_id: str, publish_time: str,
                  test: bool) -> bytes:
    """History line of a trip the traffic tripwire raised: `"source": "tripwire"` and no
    `cost`, so readers that look for spend values (`max_cost`, revive, the spend chart) skip it.
    Key `<interval>|tripwire|<at>`: one line per trip."""
    body = {
        "key": f"{interval}|tripwire|{trip.at}",
        "interval": interval,
        "source": "tripwire",
        "trigger": trip.source,
        "rate": None if trip.rate is None else money_str(trip.rate),
        "threshold": None if trip.threshold is None else money_str(trip.threshold),
        "detail": trip.detail,
        "message_id": message_id,
        "publish_time": publish_time,
        "level": 50,
        "test": test,
        "recorded_at": trip.at,
    }
    return (json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            + "\n").encode("utf-8")


def history_append_line(existing: bytes, line: bytes) -> bytes | None:
    """New object bytes with `line` appended, or `None` when its key is already there."""
    key = json.loads(line)["key"]
    if any(e["key"] == key for e in history_entries(existing)):
        return None
    prefix = existing if not existing or existing.endswith(b"\n") else existing + b"\n"
    return prefix + line


def history_entries(data: bytes) -> list[dict[str, Any]]:
    """Parsed history lines; unreadable lines are skipped (the raw bytes are kept on append)."""
    entries = []
    for line in data.decode("utf-8", errors="replace").splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(entry, dict) and isinstance(entry.get("key"), str):
            entries.append(entry)
    return entries


def history_append(existing: bytes, record: HistoryRecord) -> bytes | None:
    """New object bytes, or `None` when the spend value is already recorded."""
    return history_append_line(existing, record.to_line())


def max_cost(entries: list[dict[str, Any]], interval: str) -> Decimal | None:
    """Highest recorded real spend of an interval; used by `zcd revive` for `cost_at_ack`.

    Records of synthetic `zcd killswitch test` messages (`"test": true`) are skipped: their
    cost is made up, and an ack based on it would make the next real or test message look like
    a bigger trip than it is (a second 50% test would read as 100%).
    """
    target = parse_ts(interval)
    best: Decimal | None = None
    for entry in entries:
        if entry.get("test") is True:
            continue
        try:
            if parse_ts(entry["interval"]) != target:
                continue
            cost = parse_money(entry["cost"])
        except (KeyError, ValueError):
            continue
        best = cost if best is None else max(best, cost)
    return best
