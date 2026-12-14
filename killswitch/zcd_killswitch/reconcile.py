"""One-way kill switch reconciler.

Every budget notification drives the project towards `trip_level`, idempotently. So does the
traffic tripwire (`tripwire.py`): on a budget message that does not raise the level itself, the
kill switch reads the project's Cloud Monitoring metrics of the last hour and trips at 50 when
the estimated spend per hour reaches its threshold; an opened incident of zcd's alert policy
(`zcd init --fast-alerts`, same topic) trips at 50 too. Neither ever unlinks billing.
Reconcile only ever CLOSES: ingress → internal and service-level scaling → no instance kept
(automatic with minimum 0, or manual with 0 instances), Hosting `SITE_DISABLE`, VM stop and, as the very last
step with a hard stop, billing unlink. A revision template that keeps instances (min instances,
CPU always allocated) is only reported (ALERT, once per trip): changing it would create a
revision. So is a service running as `zcd-dispatch@`, which the kill switch may not act as,
and the guard of a graduated app's paid project. `trip_level` never drops here; only the human
`zcd revive` lowers it.

In the paid project of a graduated app (`graduate` in the state) only messages of its guard
budget count, the level comes from the monthly ceiling (`ceiling_level`: the spend plus the fixed
cost still due plus 14 hours of the spend rate at list prices), and settings it cannot trust
(another currency, no prices object, no spend rate) fall back to the base levels of the ceiling,
never below the ceiling threshold without a spend rate.
With `on_ceiling = alert` nothing closes: the message that reached the ceiling is recorded.

The handler never raises: every outcome is an `Outcome` whose `status` the HTTP layer (`main.py`)
returns to Pub/Sub. 2xx acks the message; anything else makes Pub/Sub redeliver it, which is safe
because every step is idempotent. One message gets at most `DEADLINE_S` (checked between steps,
and the rest of it caps every LRO wait), well inside the 600 s Cloud Run request timeout; only the
billing unlink may still start until `UNLINK_DEADLINE_S`.
"""

from __future__ import annotations

import base64
import copy
import dataclasses
import hashlib
import json
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import ROUND_CEILING, Context, Decimal, localcontext
from typing import Any

from . import mirrors as mr
from . import prices as pr
from . import state as st
from . import tripwire as tw
from .ports import (
    RELEASE_SITE_DISABLE,
    BillingPort,
    Clock,
    ComputePort,
    HostingPort,
    Logger,
    MetricsPort,
    MirrorPort,
    ObjectStore,
    PortError,
    PreconditionFailed,
    Release,
    RunPort,
    Service,
    TrafficSample,
)

MAX_ATTEMPTS = 6  # full re-reads after a 412 before answering "retry" to Pub/Sub
MAX_WORKERS = 16  # parallel closing calls (all services must close within 60 s)
REJECTED_MAX_BYTES = 64 * 1024
# Per-message deadline from the start of `handle`. The Cloud Run request timeout is
# 600 s; the rest is headroom for the last call in flight (an unlink PUT) and the answer.
DEADLINE_S = 480.0
# The billing unlink is the most important action: it may still START after `DEADLINE_S`, until
# this many seconds after the start of `handle`.
UNLINK_DEADLINE_S = 540.0
# The traffic tripwire's metrics reading gets at most this long, and only while this much of
# the per-message deadline stays for closing everything should it trip.
TRIPWIRE_TIMEOUT_S = 30.0
TRIPWIRE_RESERVE_S = 120.0
# `status=unlinking` older than this with billing enabled: the unlink went through, the `done`
# write was lost (GCS answers 403 without billing) and a human re-linked billing. Inside the
# window an unconfirmed unlink is simply retried. A call known to have failed clears
# `unlink_requested_at`, so the window only matters when even the check after the
# failure could not run; every attempt that cannot read billing restarts it. It must
# exceed the worst gap between two attempts that reach the unlink: max backoff (600 s) + the
# unlink deadline of the next attempt (540 s) + the PUT itself (~100 s).
UNLINK_RETRY_WINDOW = timedelta(minutes=30)
# A listing refused with HTTP 400/403/404 is retried (500) while the same refusal
# lasts less than this, in case it is a permission that is not effective yet; after that the
# message is acked as `refused` (ALERT), redelivering would only repeat it. The 404 of a whole
# missing API (no Hosting, Compute disabled) never gets here: the adapters list nothing then.
LISTING_REFUSAL_RETRY = timedelta(minutes=30)
# A state write refused for good (HTTP 400/403/404, never 412: the kill switch lost its role on
# the bucket, a retention policy or a hold forbids the overwrite, or the bucket is gone) is
# answered 503 while the same refusal lasts less than this (`zcd init` may be restoring the
# bucket or the role right now); after that the message is acked as `refused`, so Pub/Sub stops
# redelivering it for 7 days. Every message still closes what it can (`_unrecorded`).
STATE_REFUSAL_RETRY = timedelta(minutes=30)
# How long after its last degraded message the instance keeps that episode's tag
# (`_episode_memo`): budget messages come every 20 minutes or so while the episode lasts.
EPISODE_MEMO_MAX_AGE = timedelta(hours=2)
# Runtime service accounts made by `zcd init` (apps, previews, the kill switch itself): the kill
# switch has actAs on each, so a 400/403 on a service running as one of them is transient.
ZCD_SERVICE_ACCOUNTS = ("zcd-run", "zcd-run-preview", "zcd-killswitch")
# The own runtime account of an app whose service reads a database secret: `zcd-run-` and the
# first 22 hex characters of the SHA-256 of the app name (the same function as zcd's Rust code,
# pinned by tests/fixtures/app_accounts.json). `zcd neon link` creates it and gives the kill
# switch actAs on it, so a refusal right after that is propagation too.
APP_ACCOUNT_PREFIX = "zcd-run-"
APP_ACCOUNT_HASH_CHARS = 22


def app_account_id(app: str) -> str:
    """The own runtime account ID of `app`."""
    digest = hashlib.sha256(app.encode("utf-8")).hexdigest()
    return APP_ACCOUNT_PREFIX + digest[:APP_ACCOUNT_HASH_CHARS]
# Runtime service account of the dispatch service (scheduled rebuilds). The kill switch is given
# no actAs on it on purpose: acting as it would let the kill switch read the GitHub token it
# holds. A service running as it is internal and keeps no instance when zcd made it; the kill
# switch leaves it as it is and reports it if it is open or keeps instances.
DISPATCH_SERVICE_ACCOUNT = "zcd-dispatch"
# Runtime service account of a graduated app's guard, a kill switch in this project that guards
# the app's paid project: `zcd-ksg-` and the first 22 hex characters of the SHA-256 of the app
# name, like an app's own account. A kill switch leaves the guard service (`_is_guard`: its name
# and this account) as it is, as it leaves itself: closing it would leave the paid project
# unguarded. It reports it, like a `zcd-dispatch@` service, if it is open or keeps instances.
GUARD_ACCOUNT_PREFIX = "zcd-ksg-"
# The guard's Cloud Run service: `zcd-ks-<app>` in us-central1 (`ks_guard::guard_service` of
# the CLI).
GUARD_SERVICE_PREFIX = "zcd-ks-"
GUARD_REGION = "us-central1"


def guard_account_id(app: str) -> str:
    """The guard account ID of `app`."""
    digest = hashlib.sha256(app.encode("utf-8")).hexdigest()
    return GUARD_ACCOUNT_PREFIX + digest[:APP_ACCOUNT_HASH_CHARS]



def no_instance_kept(scaling: st.PriorScaling) -> st.PriorScaling:
    """The service-level scaling the kill switch sets: no instance kept, in the same mode. A
    manual service stays manual with 0 instances (switching it to automatic could start the
    instances its revision template asks for, which manual mode ignores); an automatic one keeps
    its maximum. Verified live with `validateOnly`: `{"scalingMode": "MANUAL",
    "manualInstanceCount": 0}` and `{"scalingMode": "AUTOMATIC", "minInstanceCount": 0}`."""
    if scaling.scaling_mode == st.SCALING_MANUAL:
        return st.PriorScaling(st.SCALING_MANUAL, 0, None, 0)
    return st.PriorScaling(st.SCALING_AUTOMATIC, 0, scaling.max_instance_count, None)


# ---------------------------------------------------------------------------------------------
# Message
# ---------------------------------------------------------------------------------------------


class MalformedMessage(ValueError):
    """The push envelope or the budget JSON inside it cannot be used."""


@dataclass(frozen=True)
class BudgetMessage:
    """A budget notification. Money is `Decimal`; `threshold` is `alertThresholdExceeded`,
    absent until a threshold is crossed."""

    message_id: str
    publish_time: datetime
    publish_time_raw: str
    interval_raw: str
    interval: datetime
    cost: Decimal
    budget: Decimal
    threshold: Decimal | None
    currency: str | None
    is_test: bool
    # The `budgetId` attribute Google sets on budget messages; `None` when absent.
    budget_id: str | None = None


def _reject_constant(text: str) -> Any:
    raise ValueError(f"non-finite number {text}")


def _number(payload: dict[str, Any], key: str) -> Decimal | None:
    value = payload.get(key)
    if value is None:
        return None
    if not isinstance(value, Decimal) or not value.is_finite():
        raise MalformedMessage(f"{key} is not a number: {value!r}")
    return value


def _required_number(payload: dict[str, Any], key: str) -> Decimal:
    value = _number(payload, key)
    if value is None:
        raise MalformedMessage(f"budget message has no {key}")
    return value


@dataclass(frozen=True)
class IncidentMessage:
    """A Cloud Monitoring incident notification of an alert policy (`zcd init --fast-alerts`
    publishes them to the budget topic). Told apart from a budget message by its payload: an
    `incident` object, which budget messages never have."""

    message_id: str
    publish_time: datetime
    publish_time_raw: str
    incident: tw.Incident


Message = BudgetMessage | IncidentMessage


def parse_push(body: bytes) -> Message:
    """Pub/Sub push envelope → `BudgetMessage` or `IncidentMessage`; `MalformedMessage` for
    anything unusable."""
    try:
        envelope = json.loads(body, parse_constant=_reject_constant)
    except ValueError as exc:  # UnicodeDecodeError included
        raise MalformedMessage(f"envelope is not JSON: {exc}") from exc
    message = envelope.get("message") if isinstance(envelope, dict) else None
    if not isinstance(message, dict):
        raise MalformedMessage("envelope has no message object")

    message_id = message.get("messageId") or message.get("message_id")
    publish_raw = message.get("publishTime") or message.get("publish_time")
    if not isinstance(message_id, str) or not message_id:
        raise MalformedMessage("message has no messageId")
    try:
        publish_time = st.parse_ts(publish_raw)
    except ValueError as exc:
        raise MalformedMessage(f"bad publishTime: {exc}") from exc
    attributes = message.get("attributes")
    attributes = {} if attributes is None else attributes
    if not isinstance(attributes, dict):
        raise MalformedMessage("attributes is not an object")

    data = message.get("data")
    if not isinstance(data, str) or not data:
        raise MalformedMessage("message has no data")
    try:
        decoded = base64.b64decode(data, validate=True)
        payload = json.loads(decoded, parse_float=Decimal, parse_int=Decimal,
                             parse_constant=_reject_constant)
    except ValueError as exc:  # binascii.Error and UnicodeDecodeError included
        raise MalformedMessage(f"data is not base64 JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise MalformedMessage("budget payload is not an object")
    if tw.is_incident(payload):
        try:
            incident = tw.parse_incident(payload)
        except ValueError as exc:
            raise MalformedMessage(f"incident notification: {exc}") from exc
        return IncidentMessage(message_id, publish_time, publish_raw, incident)

    cost = _required_number(payload, "costAmount")
    budget = _required_number(payload, "budgetAmount")
    threshold = _number(payload, "alertThresholdExceeded")
    interval_raw = payload.get("costIntervalStart")
    try:
        interval = st.parse_ts(interval_raw)
    except ValueError as exc:
        raise MalformedMessage(f"bad costIntervalStart: {exc}") from exc
    currency = payload.get("currencyCode")
    budget_id = attributes.get("budgetId")
    return BudgetMessage(
        message_id=message_id,
        publish_time=publish_time,
        publish_time_raw=publish_raw,
        interval_raw=interval_raw,
        interval=interval,
        cost=cost,
        budget=budget,
        threshold=threshold,
        currency=currency if isinstance(currency, str) else None,
        # Synthetic `zcd killswitch test` message. Processed exactly like a real one; the CLI
        # only lets you publish it in `zcd-purpose=test` projects.
        is_test=attributes.get("zcd_test") == "1",
        budget_id=budget_id if isinstance(budget_id, str) and budget_id else None,
    )


# ---------------------------------------------------------------------------------------------
# level(msg) with ack
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Level:
    level: int
    rule: str  # base | invalid-budget | raise-budget | rearm-relative | acked-old-interval | ...


def _ratio_level(spend: Decimal, budget: Decimal) -> int:
    if spend >= budget:
        return 100
    if spend * 2 >= budget:
        return 50
    return 0


def _spend(msg: BudgetMessage) -> Decimal:
    """Spend implied by the message: `costAmount`, or `alertThresholdExceeded`·budgetAmount when
    that is higher. `c ≥ x·B or threshold ≥ x` ⇔ `max(c, threshold·B) ≥ x·B` for B > 0, and the
    product form keeps the threshold meaningful when another B is used (raise_budget)."""
    if msg.threshold is None:
        return msg.cost
    return max(msg.cost, msg.threshold * msg.budget)


def base_level(msg: BudgetMessage) -> Level:
    """100 if c ≥ 1.0·B or threshold ≥ 1.0; 50 if c ≥ 0.5·B or threshold ≥ 0.5; else 0.

    B ≤ 0 is an invalid budget (`nanos=1` produced `budgetAmount: 0`): never trip on it."""
    if msg.budget <= 0:
        return Level(0, "invalid-budget")
    return Level(_ratio_level(_spend(msg), msg.budget), "base")


@dataclass(frozen=True)
class Ceiling:
    """What the threshold of a graduated app needs besides the message: the monthly ceiling P
    and the fixed monthly cost F (from `graduate` in the state), and the spend rate per hour r
    (the tripwire's estimate at list prices)."""

    ceiling: Decimal
    fixed: Decimal
    rate: Decimal


def graduate_level(msg: BudgetMessage, ceiling: Ceiling) -> Level:
    """`ceiling_level` of the message: its spend against P instead of `budgetAmount`."""
    return Level(ceiling_level(_spend(msg), ceiling.fixed, msg.interval, msg.publish_time,
                               ceiling.rate, ceiling.ceiling), "graduate")


# Rules of `level` with a ceiling that read no spend rate: they never trip whatever it is.
NO_RATE_RULES = ("acked-old-interval", "raise-budget-no-growth", "rearm-prior-no-growth")


def level(msg: BudgetMessage, ack: st.Ack | None, ceiling: Ceiling | None = None) -> Level:
    """Message level after the ack written by `zcd revive`.

    With `ceiling` (a graduated app) only the base level changes: `graduate_level` instead of
    the thresholds of `budgetAmount`. The rules that keep acknowledged intervals from closing
    again stay; the thresholds relative to the acknowledged spend become the ceiling threshold
    of the current spend (`zcd revive` refuses while that threshold is reached), except that a
    late message of an older acknowledged interval without spend growth never closes."""
    if ceiling is None and msg.budget <= 0:
        return Level(0, "invalid-budget")
    base = base_level(msg) if ceiling is None else graduate_level(msg, ceiling)
    if ack is None:
        return base

    if ack.mode == st.MODE_RAISE_BUDGET:
        # An acknowledged interval never closes again without spend growth over what revive
        # recorded (invariant 4). This matters for late messages of the PREVIOUS interval: the
        # CLI refusal rule only looks at the current costAmount.
        if ack.acked_through_interval is not None and \
                msg.interval <= st.parse_ts(ack.acked_through_interval):
            costs = {st.parse_ts(k): v for k, v in ack.cost_at_ack.items()}
            if costs and msg.interval < min(costs):
                return Level(0, "acked-old-interval")
            if msg.interval in costs and msg.cost <= costs[msg.interval]:
                return Level(0, "raise-budget-no-growth")
        if ceiling is not None:
            return Level(base.level, "raise-budget")
        # Thresholds from scratch against the raised budget. Within an hour of the raise a late
        # message may still carry the old budgetAmount: use the larger one so it cannot close the
        # project again. Later messages use their own budgetAmount, so a budget reset applies.
        budget = msg.budget
        if ack.raised_at is not None and ack.budget_amount is not None:
            if msg.publish_time <= st.parse_ts(ack.raised_at) + st.RAISE_BUDGET_GRACE:
                budget = max(budget, ack.budget_amount)
        return Level(_ratio_level(_spend(msg), budget), "raise-budget")

    # rearm (default): only for intervals the revive acknowledged.
    if ack.acked_through_interval is None or msg.interval > st.parse_ts(ack.acked_through_interval):
        return base
    costs = {st.parse_ts(k): v for k, v in ack.cost_at_ack.items()}
    if msg.interval in costs and ceiling is not None:
        if msg.interval < max(costs) and msg.cost <= costs[msg.interval]:
            return Level(0, "rearm-prior-no-growth")
        return Level(base.level, "graduate-rearm")
    if msg.interval in costs:
        acked_cost = costs[msg.interval]
        half, full = acked_cost + msg.budget / 2, acked_cost + msg.budget
        if ack.tripped_level == 100:
            # Both thresholds fired before revive: both become relative to the acked spend.
            if msg.cost >= full:
                return Level(100, "rearm-relative")
            return Level(50 if msg.cost >= half else 0, "rearm-relative")
        if ack.tripped_level == 50:
            # Only 50% fired: it is relative; the hard 100% stays ABSOLUTE (after a revive at
            # 50%, the unlink still happens at 1.00·B).
            if _spend(msg) >= msg.budget:
                return Level(100, "rearm-absolute-100")
            return Level(50 if msg.cost >= half else 0, "rearm-relative")
        return base  # nothing had fired: plain base thresholds
    if costs and msg.interval < min(costs):
        # Acknowledged interval older than any recorded cost: log only.
        return Level(0, "acked-old-interval")
    # Acknowledged interval with no recorded cost (a revive never writes this; a hand-edited or
    # truncated ack could). Fail closed: base thresholds.
    return Level(base.level, "acked-interval-without-cost")


def ceiling_fallback_level(msg: BudgetMessage, ack: st.Ack | None, ceiling: Decimal,
                           fixed: Decimal) -> Level:
    """Level of a graduated app's message when the spend rate cannot be estimated (no usable
    prices object, or no reading): the higher of the base levels against the smaller of the
    ceiling and `budgetAmount`, and the ceiling threshold with a spend rate of 0. Never below
    what the spend and the fixed cost still due alone reach (fail closed)."""
    budget = min(msg.budget, ceiling) if msg.budget > 0 else ceiling
    base = level(dataclasses.replace(msg, budget=budget), ack)
    without_rate = level(msg, ack, Ceiling(ceiling, fixed, Decimal(0)))
    return without_rate if without_rate.level > base.level else base


# ---------------------------------------------------------------------------------------------
# Graduated app: the ceiling threshold (the same arithmetic as the Rust CLI, pinned by
# `tests/fixtures/graduate_levels.json`)
# ---------------------------------------------------------------------------------------------

# Hours of spend the threshold adds for the delay of billing data (up to about 12, measured).
BILLING_DELAY_HOURS = 14
# Seconds in the 730-hour month the fixed monthly cost is priced for.
MONTH_SECONDS = 730 * 3600
# Decimal digits the CLI keeps in amounts; the share of F still due is rounded up to them.
AMOUNT_DIGITS = 18
# The CLI computes the share of F in signed 128-bit integers of 10^-18; a product beyond them
# counts as the threshold reached there, and so it does here.
_I128_MAX = 2**127 - 1
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_EXACT = Context(prec=200, rounding=ROUND_CEILING)


def _unix(moment: datetime) -> int:
    """Whole Unix seconds of `moment`, rounded down."""
    return (moment - _EPOCH) // timedelta(seconds=1)


def _month_bounds(interval: datetime) -> tuple[int, int]:
    """Unix seconds of the start of the Pacific billing month of `interval` and of the next."""
    start = st.billing_interval_start(interval)
    local = start.astimezone(st.BILLING_TZ)
    year, month = (local.year + 1, 1) if local.month == 12 else (local.year, local.month + 1)
    return _unix(start), _unix(datetime(year, month, 1, tzinfo=st.BILLING_TZ))


def projected_spend(cost: Decimal, fixed: Decimal, interval: datetime, at: datetime,
                    rate: Decimal) -> Decimal | None:
    """Spend the month is heading for at `at`: `cost + fixed · L / 730 h + 14 h · rate`, the
    share of `fixed` rounded up to 10^-18. `fixed` is a cost per 730-hour month; L is the time
    from `at` to the end of the billing month of `interval` plus the 14 hours of billing data
    `cost` does not show yet, clipped to the length of that month: before the month all of it,
    from 14 hours after its end none. `None` when the share of `fixed` overflows the CLI's
    arithmetic (the threshold counts as reached)."""
    start, end = _month_bounds(interval)
    remaining = min(max(end - _unix(at) + BILLING_DELAY_HOURS * 3600, 0), end - start)
    with localcontext(_EXACT):
        units = int(fixed.scaleb(AMOUNT_DIGITS).to_integral_value())
        product = units * remaining
        if abs(product) > _I128_MAX:
            return None
        share = Decimal(-(-product // MONTH_SECONDS)).scaleb(-AMOUNT_DIGITS)
        return cost + share + rate * BILLING_DELAY_HOURS


def stop_threshold(cost: Decimal, fixed: Decimal, interval: datetime, at: datetime,
                   rate: Decimal, ceiling: Decimal) -> bool:
    """The stop threshold of a graduated app (level 50): the projected spend reaches the
    ceiling."""
    projected = projected_spend(cost, fixed, interval, at, rate)
    return projected is None or projected >= ceiling


def ceiling_level(cost: Decimal, fixed: Decimal, interval: datetime, at: datetime,
                  rate: Decimal, ceiling: Decimal) -> int:
    """100 when the spend reached the ceiling, 50 at the stop threshold, else 0."""
    if cost >= ceiling:
        return 100
    return 50 if stop_threshold(cost, fixed, interval, at, rate, ceiling) else 0


# ---------------------------------------------------------------------------------------------
# Reconciler
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Config:
    # The guarded project: the own one, or a graduated app's paid project for its guard.
    project_id: str
    # Full name `projects/<p>/locations/<region>/services/<K_SERVICE>`. The kill switch excludes
    # itself from enforcement by this identity only, never by a label anyone could forge.
    own_service: str


@dataclass
class Ports:
    store: ObjectStore
    run: RunPort
    hosting: HostingPort
    compute: ComputePort
    billing: BillingPort
    mirror: MirrorPort
    clock: Clock
    logger: Logger
    # Cloud Monitoring for the traffic tripwire; `None` turns the metrics reading off.
    metrics: MetricsPort | None = None


@dataclass
class Outcome:
    """`status` is the HTTP status for the push endpoint. `result`: ok | refused | rejected |
    partial | retry | error. `refused` (status 200): every closing action succeeded or was
    refused for good, and every listing succeeded or has been refused for
    `LISTING_REFUSAL_RETRY`; `refused` lists those (what they cover may stay open)."""

    status: int
    result: str
    message_id: str | None = None
    level: int | None = None
    rule: str | None = None
    trip_level: int | None = None
    errors: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)


def message_severity(status: int, result: str) -> str:
    """Log severity of a finished message: something left open for good is an ALERT even though
    the message is acked."""
    if status >= 300:
        return "ERROR"
    return "ALERT" if result == "refused" else "INFO"


@dataclass
class _Inventory:
    # Every service except our own and the ones in `left`.
    services: list[Service] | None = None
    # Services the kill switch may not change (runtime account `zcd-dispatch@`, the guard of a
    # graduated app): only reported.
    left: list[Service] = field(default_factory=list)
    sites: dict[str, Release | None] | None = None  # sites whose release could be read
    vms: list[str] | None = None
    errors: list[str] = field(default_factory=list)  # transient listing failures
    # Listings refused with HTTP 400/403/404: (reason key, error text).
    refusals: list[tuple[str, str]] = field(default_factory=list)

    def failed(self, source: str, exc: PortError) -> None:
        text = f"{source}: {exc}"
        if exc.permanent:
            self.refusals.append((f"{source} HTTP {exc.status}", text))
        else:
            self.errors.append(text)


class _StateIOError(Exception):
    """A non-412 failure reading or writing the state object mid-attempt."""


class _StateUnwritable(_StateIOError):
    """The state object refused a write for good: HTTP 400/403/404, but neither a 412 nor the
    403 of a project whose billing is off (that one also fails every read and passes when
    billing is linked again). Nothing that needs a state write can happen in this attempt."""

    def __init__(self, text: str, status: int | None) -> None:
        super().__init__(text)
        self.status = status

    @property
    def reason(self) -> str:
        """The key of the 30-minute clock: the same refusal keeps the same key."""
        return f"state write HTTP {self.status}"


def _billing_off(exc: PortError) -> bool:
    """The 403 Google answers for a project without billing (`accountDisabled`, or the message
    "The billing account for the owning project is disabled"): not a refusal of the bucket."""
    reasons = getattr(exc, "reasons", ())
    if "accountDisabled" in reasons or "BILLING_DISABLED" in reasons:
        return True
    return re.search(r"billing\b.*\bdisabled", str(exc), re.IGNORECASE) is not None


class _DeadlineExceeded(Exception):
    """The per-message deadline passed between two steps."""

    def __init__(self, stage: str, errors: list[str], limit: float | None = None) -> None:
        super().__init__(stage)
        self.stage = stage
        self.errors = list(errors)
        self.limit = limit  # seconds; None = the per-message deadline


class Reconciler:
    def __init__(self, ports: Ports, config: Config, *, max_workers: int = MAX_WORKERS,
                 deadline_s: float = DEADLINE_S,
                 unlink_deadline_s: float = UNLINK_DEADLINE_S) -> None:
        self.p = ports
        self.cfg = config
        self.max_workers = max_workers
        self.deadline_s = deadline_s
        self.unlink_deadline_s = unlink_deadline_s
        self._rejected_hour: str | None = None
        # Monotonic; both set at the start of every `handle`.
        self._started = 0.0
        self._deadline = float("inf")
        # (trip `tripped_at`, listing refusal reason) → when it started, kept while it repeats on
        # every listing. A new trip starts the clock again. In memory only: a new instance
        # starts the 30 minutes again (more retries, never fewer).
        self._refusing_since: dict[tuple[str | None, str], datetime] = {}
        # State write refusal reason → when it started, the same way (`STATE_REFUSAL_RETRY`).
        # Any state write that lands clears it. At level 50 or more the `zcd-ks-degraded` label
        # is the durable clock: a recycled instance does not retry for another 30 minutes.
        self._unwritable_since: dict[str, datetime] = {}
        # Per-attempt CAS context.
        self._state: st.KillSwitchState = st.KillSwitchState()
        self._gen = 0
        # Set once a state write of this attempt was refused for good: every later `_cas` of the
        # attempt raises it without another request.
        self._unwritable: _StateUnwritable | None = None
        # The level this attempt enforces: the state's, or the one it is raising to.
        self._wanted = 0
        # VMs degraded mode stopped without being able to label them (`_stop_unrecorded`).
        self._vms_unlabelled: list[str] = []
        # `zcd-ks-degraded` of the own service, read at most once per attempt
        # (`_episode_label`); `_episode_tag` is the value degraded mode tags its records with.
        self._episode: str | None = None
        self._episode_read = False
        self._episode_tag: str | None = None
        # The episode `_intent_merge` folded in this attempt: its label goes once that CAS lands.
        self._folded: str | None = None
        # The last tag degraded mode used in this instance, until the episode ends: a message
        # whose own label write failed tagged its services with it, so the next message writes
        # the same value instead of a new one (a new instance cannot know it: see `zcd revive`).
        self._episode_memo: str | None = None
        self._episode_memo_at: datetime | None = None
        # The state's ack, with the tripwire's `acked_at`, when the memo and the refusal clock
        # started: a revive since ended that episode, so both are dropped
        # (`_forget_ended_episode`). Two revives in one interval at the same spend write equal
        # acks; every revive stamps `tripwire.acked_at`, so the pair still tells them apart.
        self._refusal_ack: tuple[st.Ack | None, str | None] | None = None
        self._refusal_ack_known = False
        # Metrics readings of the current message by window (`_reading`).
        self._traffic: dict[tuple[datetime, datetime], TrafficSample | Exception] = {}
        # Set by `_reading`: the window since the last revive is too short to read.
        self._short_window = False
        # Per attempt, graduated app: the prices object and the spend rate estimate.
        self._prices_read = False
        self._prices: pr.GraduatePrices | None = None
        self._estimate_done = False
        self._estimate: tuple[tw.Estimate, tuple[datetime, datetime] | None] | None = None
        # The level `_decide` computed for the message of this attempt.
        self._msg_level: Level | None = None

    # ------------------------------------------------------------------ entry point

    def handle(self, body: bytes) -> Outcome:
        started = self.p.clock.monotonic()
        self._started = started
        self._deadline = started + self.deadline_s
        try:
            outcome = self._handle(body)
        except Exception as exc:  # never crash the handler; Pub/Sub will redeliver
            outcome = Outcome(500, "error", errors=[f"unexpected: {exc!r}"])
        self._log(
            "message",
            outcome.result,
            severity=message_severity(outcome.status, outcome.result),
            latency_ms=self._elapsed_ms(started),
            message_id=outcome.message_id,
            level=outcome.level,
            rule=outcome.rule,
            trip_level=outcome.trip_level,
            errors=outcome.errors or None,
            refused=outcome.refused or None,
        )
        return outcome

    def _handle(self, body: bytes) -> Outcome:
        msg: Message | None = None
        bad: MalformedMessage | None = None
        # One metrics reading per message, whatever the number of CAS attempts.
        self._traffic = {}
        try:
            msg = parse_push(body)
        except MalformedMessage as exc:
            bad = exc
        message_id = msg.message_id if msg is not None else None
        try:
            for attempt in range(MAX_ATTEMPTS):
                try:
                    return self._attempt(body, msg, bad)
                except PreconditionFailed as exc:
                    # 412: someone (zcd revive, zcd init, a redelivery) wrote state meanwhile.
                    # Re-read and RECOMPUTE: a decision taken on a stale state could ignore a
                    # fresh ack.
                    self._log("state-cas", "conflict", severity="WARNING", attempt=attempt + 1,
                              error=str(exc))
        except _StateIOError as exc:
            self._log("state-io", "error", severity="ERROR", error=str(exc))
            return Outcome(503, "retry", message_id=message_id, errors=[str(exc)])
        except _DeadlineExceeded as exc:
            limit = self.deadline_s if exc.limit is None else exc.limit
            reason = f"deadline of {limit:g} s exceeded before {exc.stage}"
            self._log("deadline", "exceeded", severity="ERROR", stage=exc.stage)
            return Outcome(503, "retry", message_id=message_id,
                           trip_level=self._state.trip_level, errors=[*exc.errors, reason])
        return Outcome(503, "retry", message_id=message_id,
                       errors=["state CAS attempts exhausted"])

    # ------------------------------------------------------------------ one attempt (steps 0–9)

    def _attempt(self, body: bytes, msg: Message | None,
                 bad: MalformedMessage | None) -> Outcome:
        self._check_deadline("state read", [])
        self._unwritable = None
        self._episode, self._episode_read, self._episode_tag = None, False, None
        self._folded = None
        self._prices_read, self._prices = False, None
        self._estimate_done, self._estimate = False, None
        self._msg_level = None
        # Step 0: read state; missing or corrupt → rebuild (fail closed).
        try:
            self._load_state()
        except PreconditionFailed:
            raise
        except PortError as exc:
            # A transient read error is not "missing": nothing is decided without state and
            # Pub/Sub redelivers with backoff (retry instead of acting blind on a stale view).
            self._log("state-read", "error", severity="ERROR", error=str(exc))
            return Outcome(503, "retry", errors=[f"state read: {exc}"])
        self._forget_ended_episode()
        self._wanted = self._state.trip_level
        try:
            return self._decide(body, msg, bad)
        except _StateUnwritable as exc:
            # Step 5, degraded mode: no intent can be recorded, close without it.
            return self._unrecorded(msg, exc)

    def _decide(self, body: bytes, msg: Message | None,
                bad: MalformedMessage | None) -> Outcome:
        """Steps 1–9 on the state just read."""
        # Step 1: malformed envelope → log, `rejected/` at most once an hour, 2xx.
        if msg is None:
            reason = str(bad)
            self._reject(body, reason)
            return Outcome(200, "rejected", errors=[reason])
        if isinstance(msg, IncidentMessage):
            return self._attempt_incident(body, msg)

        errors: list[str] = []
        s = self._state
        g = s.graduate

        # A graduated app's state names its guard budget: a message of another budget sent to
        # this topic changes nothing. A message without the attribute counts as its own (closing
        # is the safe side).
        if g is not None and msg.budget_id is not None and \
                _budget_key(msg.budget_id) != _budget_key(g.budget_id):
            self._log("foreign-budget", "ignored", severity="WARNING", message_id=msg.message_id,
                      budget_id=msg.budget_id, expected=g.budget_id)
            return Outcome(200, "ok", message_id=msg.message_id, level=0, rule="foreign-budget",
                           trip_level=s.trip_level)

        # Step 2: level with ack. A rebuilt state has no ack: the base level applies. A graduated
        # app uses its ceiling; synthetic test messages keep the base level (their cost is the
        # requested share of `budgetAmount`).
        if g is None or msg.is_test:
            lvl = level(msg, s.ack)
        else:
            lvl = self._ceiling_level(msg, g)
        self._msg_level = lvl
        if lvl.rule == "invalid-budget":
            self._log("budget", "invalid", severity="ERROR", message_id=msg.message_id,
                      budget=st.money_str(msg.budget),
                      error="budgetAmount <= 0: thresholds cannot be computed, nothing trips")

        # Step 3: interval bookkeeping. A late message of an older interval may only cause
        # reversible stops (≤ 50), never an unlink. With no interval seen yet (fresh or
        # rebuilt state) the billing month of the clock is the reference, so a late message of
        # the previous month right after a rebuild cannot pass for the current interval.
        last = st.parse_ts(s.last_interval_seen) if s.last_interval_seen else None
        reference = last if last is not None else st.billing_interval_start(self.p.clock.now())
        late = msg.interval < reference
        newer = last is None or msg.interval > last
        effective = lvl.level
        if late and effective >= 50:
            self._log("late-prior-interval", "alert", severity="ALERT", message_id=msg.message_id,
                      interval=msg.interval_raw, level=effective)
            effective = 50

        # `on_ceiling = alert`: nothing closes, neither the ceiling nor the tripwire; a message
        # that reached the ceiling is recorded in `graduate.ceiling_alert`.
        alerting = g is not None and g.on_ceiling == st.ON_CEILING_ALERT
        record_alert = (alerting and effective >= 50 and not late and not msg.is_test
                        and lvl.rule != "graduate-currency")
        if alerting:
            if effective >= 50:
                self._log("ceiling", "alert-only", severity="ALERT", message_id=msg.message_id,
                          level=effective, rule=lvl.rule, cost=st.money_str(msg.cost),
                          hint="on_ceiling = alert: the kill switch closes nothing")
            effective = 0

        def mark_seen(x: st.KillSwitchState) -> None:
            if newer:
                x.last_interval_seen = msg.interval_raw
            if record_alert and x.graduate is not None:
                last = x.graduate.ceiling_alert
                if last is None or (last.interval, last.cost) != (msg.interval_raw, msg.cost):
                    x.graduate.ceiling_alert = st.CeilingAlert(
                        msg.interval_raw, msg.cost, st.format_ts(self.p.clock.now()))

        # Step 4.
        new_level = max(s.trip_level, effective)
        # Traffic tripwire: only when this message does not raise the level itself (a budget
        # trip is never delayed by the metrics reading), for a current interval. Never above 50.
        trip: st.TripwireTrip | None = None
        if new_level < 50 and not late and not alerting:
            try:
                trip = self._traffic_trip(msg)
            except Exception as exc:  # noqa: BLE001 - the tripwire never fails a budget message
                self._log("tripwire", "error", severity="WARNING", message_id=msg.message_id,
                          error=_error_text(exc))
                trip = None
            if trip is not None:
                new_level = 50
        self._wanted = new_level

        if new_level > s.trip_level:
            # Step 5: intent FIRST (CAS), only then trip_level / trip_interval.
            self._raise(new_level, msg.interval_raw, mark_seen, trip, errors,
                        message_id=msg.message_id,
                        rule="traffic-tripwire" if trip is not None else lvl.rule)
        elif (s.trip_level == 100 and effective == 100 and not late
              and (s.trip_interval is None or msg.interval > st.parse_ts(s.trip_interval))):
            # Level 100 reached again in a newer interval: remember it, so the unlink condition
            # "100 in the current interval" (step 8) can be read from state.
            def move_trip_interval(x: st.KillSwitchState) -> None:
                mark_seen(x)
                x.trip_interval = msg.interval_raw
                x.trip_key = st.trip_key(msg.interval_raw, 100)
                if x.intent is not None:
                    # A new interval reached 100 %: the unlink of the old one does not block a new
                    # one (the "no second unlink" rule of step 8 is per trip interval).
                    x.intent.status = st.STATUS_ACTING
                    x.intent.unlink_requested_at = None

            self._cas(move_trip_interval)
        else:
            self._cas(mark_seen)

        # Step 9, moved BEFORE steps 6–8: after an unlink GCS may answer 403, and a
        # lost record of the triggering message would make `zcd revive` ack a lower spend.
        # Non-fatal, one record per new spend value.
        self._history(msg, lvl.level)
        if trip is not None and self._state.tripped_by_tripwire():
            self._tripwire_history(msg.interval_raw, trip, msg.message_id, msg.publish_time_raw,
                                   msg.is_test)

        # Steps 6–7.
        refused = self._mirror_and_enforce(errors)

        # Step 8: unlink, only with hard_stop=on (consented for THIS project) + level 100 in the
        # CURRENT interval + intent.
        s = self._state
        if (s.hard_stop.mode == "on" and s.trip_level == 100 and not late
                and s.trip_interval is not None
                and st.parse_ts(s.trip_interval) == msg.interval):
            if s.hard_stop.project_id != self.cfg.project_id:
                # The consent was given for another project (a copied or hand-edited state
                # object): never unlink on it.
                self._log("unlink-billing", "refused-foreign-consent", severity="ALERT",
                          consent_project=s.hard_stop.project_id, project=self.cfg.project_id)
            else:
                # Its own, later deadline: slow reversible stops must not push the most important
                # action to the next delivery.
                if self.p.clock.monotonic() - self._started >= self.unlink_deadline_s:
                    raise _DeadlineExceeded("unlink", errors, self.unlink_deadline_s)
                self._unlink(errors)

        status, result = self._result(errors, refused)
        return Outcome(
            status=status,
            result=result,
            message_id=msg.message_id,
            level=lvl.level,
            rule="traffic-tripwire" if trip is not None else lvl.rule,
            trip_level=self._state.trip_level,
            errors=errors,
            refused=refused,
        )

    @staticmethod
    def _result(errors: list[str], refused: list[str]) -> tuple[int, str]:
        if errors:
            return 500, "partial"
        if refused:
            return 200, "refused"
        return 200, "ok"

    def _raise(self, new_level: int, interval: str, mark_seen: Callable[[st.KillSwitchState], None],
               trip: st.TripwireTrip | None, errors: list[str], *, message_id: str,
               rule: str) -> None:
        """Step 5: the intent FIRST (CAS), only then `trip_level` / `trip_interval`. A trip the
        traffic tripwire raised is recorded in `tripwire.tripped`; a budget trip clears it."""
        trip_inventory = self._inventory()
        self._check_deadline("intent write", errors)
        billing_account = None
        if new_level == 100:
            billing_account = self._billing_account(errors)
        intent_mut = self._intent_merge(trip_inventory, billing_account)

        def write_intent(x: st.KillSwitchState) -> None:
            mark_seen(x)
            intent_mut(x)

        self._cas(write_intent)
        now = st.format_ts(self.p.clock.now())

        def raise_level(x: st.KillSwitchState) -> None:
            x.trip_level = new_level
            x.trip_interval = interval
            x.tripped_at = now
            x.trip_key = st.trip_key(interval, new_level)
            if trip is not None:
                x.tripwire = copy.deepcopy(x.tripwire) or st.Tripwire()
                x.tripwire.tripped = copy.deepcopy(trip)
            elif x.tripwire is not None:
                x.tripwire.tripped = None

        self._cas(raise_level)
        self._log("trip", "raised", severity="ALERT", message_id=message_id, level=new_level,
                  rule=rule, source=None if trip is None else trip.source,
                  detail=None if trip is None else trip.detail)

    def _mirror_and_enforce(self, errors: list[str]) -> list[str]:
        """Steps 6–7; returns what was refused for good."""
        # Step 6: mirror `zcd-ks-level` BEFORE enforcement: CI must never read 0 while tripped.
        s = self._state
        self._sync_mirror(s.trip_level, errors)

        # Step 7: enforcement on every message while trip_level ≥ 50, even if nothing changed.
        refused: list[str] = []
        if s.trip_level >= 50:
            # A listing taken AFTER the level was raised and the mirror set: a revive racing
            # with the step-5 CAS may have opened something the step-5 listing saw closed.
            self._check_deadline("inventory", errors)
            inventory = self._inventory()
            errors.extend(inventory.errors)
            refused.extend(self._listing_refusals(inventory.refusals, errors))
            # Reported before the write that records them: at least once per trip, never lost.
            alerted = self._report_left(inventory)
            merge = self._intent_merge(inventory, None)

            def merge_and_mark(x: st.KillSwitchState) -> None:
                merge(x)
                if x.intent is not None and not alerted <= set(x.intent.alerted):
                    x.intent.alerted = sorted(set(x.intent.alerted) | alerted)

            self._cas(merge_and_mark)  # new / manually opened: intent first
            if not inventory.errors and not inventory.refusals:
                self._end_episode()  # all a degraded episode closed is in the intent now
            # Right before touching anything, even if this attempt wrote state: a revive
            # that landed during the (slow) listing restarts the attempt with its fresh ack.
            self._recheck_generation()
            self._check_deadline("enforcement", errors)
            failed, refused_actions = self._enforce(inventory)
            errors.extend(failed)
            refused.extend(refused_actions)
        return refused

    # ------------------------------------------------------------------ degraded mode

    def _unrecorded(self, msg: Message | None, exc: _StateUnwritable) -> Outcome:
        """Step 5, degraded mode: the state object refused a write for good, so no intent can be
        recorded first. At level 50 or more the kill switch still makes every reversible stop,
        recording on labels instead: one patch of its own service sets the `zcd-ks-level` mirror
        and `zcd-ks-degraded`, each service gets its restore labels before its patches, sites
        are disabled (their release history keeps the prior version), VMs are labelled with the
        episode and their prior status, then stopped (an ALERT names a VM whose labels failed:
        nothing records it). It does not unlink billing while the state refuses
        writes (the unlink needs its intent written first): the rule against a second
        unlink lives in the state. The same refusal is answered 503 for
        `STATE_REFUSAL_RETRY`, then the message is acked as `refused`."""
        enforced = self._wanted
        message_id = msg.message_id if msg is not None else None
        errors: list[str] = []
        refused: list[str] = []
        if not self._refusal_ack_known:
            self._refusal_ack, self._refusal_ack_known = self._ack_key(), True
        self._log("state-write", "refused", severity="ALERT", error=str(exc),
                  http_status=exc.status, level=enforced,
                  hint="the state object refuses writes for good: the kill switch closes what it "
                       "can without recording it in the state (labels on the services and on "
                       "the kill switch are the record) and does not unlink billing while the "
                       "state refuses writes. The state "
                       "bucket must exist, give the kill switch roles/storage.objectAdmin, and "
                       "have no retention policy and no hold on killswitch/state.json; "
                       "`zcd init` restores the bucket and the role, then run "
                       "`zcd doctor --repair-state` and `zcd revive`")
        msg_level: Level | None = None
        if isinstance(msg, BudgetMessage):
            msg_level = self._msg_level or level(msg, self._state.ack)
            self._history(msg, msg_level.level)  # best effort: another object may still be writable
        if enforced >= 50:
            self._mark_degraded(enforced, errors)
            self._check_deadline("inventory", errors)
            inventory = self._inventory()
            errors.extend(inventory.errors)
            refused.extend(self._listing_refusals(inventory.refusals, errors))
            self._report_left(inventory)
            self._check_deadline("enforcement", errors)
            self._vms_unlabelled = []
            failed, refused_actions = self._enforce(inventory, recorded=False)
            errors.extend(failed)
            refused.extend(refused_actions)
            if self._vms_unlabelled:
                self._log("stop-vm-unrecorded", "alert", severity="ALERT",
                          vms=sorted(self._vms_unlabelled),
                          hint="these VMs are stopped and their labels could not be written, so "
                               "nothing records them: `zcd revive` cannot start them; start "
                               "them by hand after the revive")
            if enforced == 100 and self._state.hard_stop.mode == "on":
                self._log("hard-stop-skipped-state-unwritable", "alert", severity="ALERT",
                          hint="level 100 with the hard stop on, but billing is not unlinked: "
                               "the unlink needs its intent written first. Everything that can "
                               "be stopped reversibly is closed")
        now = self.p.clock.now()
        self._unwritable_since = {k: v for k, v in self._unwritable_since.items()
                                  if k == exc.reason}
        since = self._unwritable_since.setdefault(exc.reason, now)
        # The episode label outlives this instance: its time counts as the start too.
        started = st.decode_degraded_label(self._episode_tag) if enforced >= 50 else None
        if started is not None and started < since:
            since = started
        given_up = now - since >= STATE_REFUSAL_RETRY
        if not given_up:
            status, result = 503, "retry"
            errors = [str(exc), *errors]
        elif errors:
            status, result = 500, "partial"
        else:
            status, result = 200, "refused"
            refused = [str(exc), *refused]
        return Outcome(status=status, result=result, message_id=message_id,
                       level=msg_level.level if msg_level is not None else None,
                       rule=msg_level.rule if msg_level is not None else None,
                       trip_level=enforced, errors=errors, refused=refused)

    def _mark_degraded(self, level: int, errors: list[str]) -> None:
        """One patch of the own service: `zcd-ks-level` (never lowered) and `zcd-ks-degraded`
        (its first time kept). CI reads the mirror, so it goes before any other patch. The
        `zcd-ks-degraded` value names the episode every record of this mode is tagged with; if
        the label cannot be read, a tag of this moment is used (it matches no label: what it tags
        stays closed until a human acts)."""
        now = self.p.clock.now()
        self._episode_tag = self._episode_memo or st.encode_degraded_label(now)
        self._episode_memo, self._episode_memo_at = self._episode_tag, now
        try:
            raw, since = self.p.mirror.get_ks_labels()
            self._episode, self._episode_read = since, True
            if since is not None:
                self._episode_tag = self._episode_memo = since
            current = st.decode_level_label(raw) or 0
            wanted = max(current, level)
            if raw == str(wanted) and since is not None:
                return
            since = self._episode_tag
            self.p.mirror.set_degraded(wanted, since, timeout=self._remaining())
            self._episode = since
            self._log("mirror-ks-level", "degraded", severity="ALERT", level=wanted,
                      previous=raw, degraded=since)
        except PortError as exc:
            errors.append(f"mirror {st.LABEL_KS_LEVEL}: {exc}")
            self._log("mirror-ks-level", "error", severity="ERROR", error=str(exc))

    def _episode_label(self) -> str | None:
        """`zcd-ks-degraded` of the own service, read at most once per attempt (`PortError` if
        it cannot be read): the current degraded episode, `None` outside one."""
        if not self._episode_read:
            _, self._episode = self.p.mirror.get_ks_labels()
            self._episode_read = True
        return self._episode

    def _forget_ended_episode(self) -> None:
        """The memo and the refusal clock belong to one episode. A revive since (the state's
        ack is not the one they started under) ended it, and a memo older than
        `EPISODE_MEMO_MAX_AGE` is not trusted: a new refusal then gets a fresh tag and a fresh
        `STATE_REFUSAL_RETRY`."""
        memo_at = self._episode_memo_at
        if memo_at is not None and self.p.clock.now() - memo_at >= EPISODE_MEMO_MAX_AGE:
            self._episode_memo = self._episode_memo_at = None
        if self._refusal_ack_known and self._ack_key() != self._refusal_ack:
            self._episode_memo = self._episode_memo_at = None
            self._unwritable_since.clear()
            self._refusal_ack_known = False

    def _ack_key(self) -> tuple[st.Ack | None, str | None]:
        """What a revive changes every time: the ack and the tripwire's `acked_at`."""
        tw = self._state.tripwire
        return copy.deepcopy(self._state.ack), tw.acked_at if tw is not None else None

    @staticmethod
    def _in_episode(rel: Release | None, episode: str | None) -> bool:
        """A `SITE_DISABLE` release degraded `episode` made (its message names it)."""
        return (rel is not None and rel.kind == RELEASE_SITE_DISABLE and episode is not None
                and rel.message == st.degraded_release_message(episode))

    def _episode_vms(self, episode: str | None) -> list[str]:
        """VMs `episode` stopped and labelled (`_stop_unrecorded`). Another tag, or a VM a person
        stopped, is not part of it. A listing that fails keeps the episode open
        (`_folded`), so its label stays until a message reads them."""
        if episode is None:
            return []
        try:
            tagged = self.p.compute.list_tagged_instances()
        except PortError as exc:
            self._folded = None
            self._log("episode-vms", "error", severity="WARNING", error=str(exc),
                      hint="VMs stopped while the state refused writes are recorded later")
            return []
        return sorted(inst.name for inst in tagged
                      if inst.labels.get(st.LABEL_KS_DEGRADED) == episode
                      and inst.labels.get(st.LABEL_PREV_STATUS) == st.PREV_STATUS_RUNNING)

    def _end_episode(self) -> None:
        """Writes work again and the CAS that folded the episode into the intent landed: the
        episode is over. Its label goes, so the normal rules apply again (the mirror follows the
        state, a 100 % message with the hard stop on unlinks). A failure only leaves the label
        for the next message: the intent already holds what the episode closed."""
        episode, self._folded = self._folded, None
        if episode is None:
            return
        self._episode_memo, self._refusal_ack_known = None, False
        if self._episode != episode:
            return  # the label holds another value (or none): not this instance's to clear
        try:
            self.p.mirror.clear_degraded(episode, timeout=self._remaining())
        except PortError as exc:
            self._log("degraded-episode", "error", severity="WARNING", degraded=episode,
                      error=str(exc), hint="retried by the next message")
            return
        self._episode = None
        self._log("degraded-episode", "ended", severity="ALERT", degraded=episode,
                  hint="the state object takes writes again and records what was closed while it "
                       "refused them; the hard stop applies again")

    # ------------------------------------------------------------------ traffic tripwire

    def _attempt_incident(self, body: bytes, msg: IncidentMessage) -> Outcome:
        """An alert policy incident: an opened incident of zcd's policy for this project trips
        at 50 like the metrics reading does; a closed one changes nothing. Never an unlink: the
        hard stop stays the budget's. A notification of another policy or project is rejected."""
        inc = msg.incident
        if not inc.zcd or inc.project != self.cfg.project_id:
            reason = (f"incident {inc.incident_id} of policy {inc.policy!r} in project "
                      f"{inc.project!r} is not zcd's tripwire alert of {self.cfg.project_id}")
            self._reject(body, reason)
            return Outcome(200, "rejected", message_id=msg.message_id, errors=[reason])
        s = self._state
        if inc.state != "open":
            self._log("incident", "closed", message_id=msg.message_id,
                      incident=inc.incident_id, policy=inc.policy)
            return Outcome(200, "ok", message_id=msg.message_id, level=0,
                           rule="incident-closed", trip_level=s.trip_level)
        if s.graduate is not None and s.graduate.on_ceiling == st.ON_CEILING_ALERT:
            self._log("incident", "alert-only", severity="ALERT", message_id=msg.message_id,
                      incident=inc.incident_id, policy=inc.policy,
                      hint="on_ceiling = alert: the kill switch closes nothing")
            return Outcome(200, "ok", message_id=msg.message_id, level=0,
                           rule="ceiling-alert-only", trip_level=s.trip_level)
        errors: list[str] = []
        rule = "incident-open"
        if s.trip_level < 50:
            rule = "traffic-tripwire"
            trip = st.TripwireTrip(st.TRIPWIRE_ALERT, st.format_ts(self.p.clock.now()), None,
                                   None, tw.incident_detail(inc))
            interval = self._current_interval()
            self._wanted = 50
            self._raise(50, interval, lambda x: None, trip, errors, message_id=msg.message_id,
                        rule=rule)
            self._tripwire_history(interval, trip, msg.message_id, msg.publish_time_raw, False)
        refused = self._mirror_and_enforce(errors)
        status, result = self._result(errors, refused)
        return Outcome(status=status, result=result, message_id=msg.message_id, level=50,
                       rule=rule, trip_level=self._state.trip_level, errors=errors,
                       refused=refused)

    def _current_interval(self) -> str:
        """`costIntervalStart` of the billing month of the clock: the last one a budget message
        named when it is that month, else computed (an incident carries none)."""
        current = st.billing_interval_start(self.p.clock.now())
        seen = self._state.last_interval_seen
        if seen is not None and st.parse_ts(seen) == current:
            return seen
        return st.format_ts(current)

    def _traffic_trip(self, msg: BudgetMessage) -> st.TripwireTrip | None:
        """Reads the project's traffic of the last hour (`tripwire.window`) and returns a trip
        when the estimated spend per hour reaches the threshold. Never raises and never fails the
        message: an unreadable metric is a WARNING, and the budget handling goes on. A graduated
        app prices the reading with its prices object and compares it with a share of its
        ceiling; without usable prices it does not trip (its levels are the base ones then)."""
        s = self._state
        percent = s.tripwire_percent()
        if self.p.metrics is None or percent == 0:
            return None
        g = s.graduate
        if g is not None:
            got = self._graduate_estimate(msg, g)
            if got is None or got[1] is None:
                return None
            estimate, span = got[0], got[1]
            limit = tw.graduate_threshold(g.ceiling, percent)
        else:
            reading = self._reading(msg)
            if reading is None:
                return None
            sample, span = reading
            estimate = tw.estimate(sample, int((span[1] - span[0]).total_seconds()))
            limit = tw.threshold(msg.budget, percent)
        tripped = estimate.rate >= limit
        self._log("tripwire", "over-threshold" if tripped else "below-threshold",
                  severity="ALERT" if tripped else "INFO", message_id=msg.message_id,
                  rate=st.money_str(estimate.rate), threshold=st.money_str(limit),
                  percent=percent, window_start=st.format_ts(span[0]),
                  window_end=st.format_ts(span[1]), detail=estimate.detail)
        if not tripped:
            return None
        return st.TripwireTrip(st.TRIPWIRE_METRICS, st.format_ts(self.p.clock.now()),
                               estimate.rate, limit, estimate.detail)

    def _reading(self, msg: BudgetMessage) -> \
            tuple[TrafficSample, tuple[datetime, datetime]] | None:
        """The metrics of the last hour and their window, read at most once per message;
        `None` (logged) when there is no reading: no metrics port, less than `tw.MIN_WINDOW`
        since the last revive (`self._short_window` is then set), not enough of the deadline left,
        or the reading failed."""
        self._short_window = False
        if self.p.metrics is None:
            return None
        s = self._state
        acked = s.tripwire.acked_at if s.tripwire is not None else None
        span = tw.window(self.p.clock.now(), st.parse_ts(acked) if acked else None)
        if span is None:
            self._short_window = True
            self._log("tripwire", "skipped", message_id=msg.message_id,
                      reason=f"less than {tw.MIN_WINDOW} since the last revive")
            return None
        if span not in self._traffic:
            budget = self._remaining() - TRIPWIRE_RESERVE_S
            if budget <= 0:
                self._log("tripwire", "skipped", severity="WARNING", message_id=msg.message_id,
                          reason="not enough of the message deadline left")
                return None
            try:
                self._traffic[span] = self.p.metrics.traffic(
                    *span, timeout=min(TRIPWIRE_TIMEOUT_S, budget),
                    firestore=s.graduate is not None)
            except Exception as exc:  # noqa: BLE001 - a malformed answer is a failed reading
                self._traffic[span] = exc
        reading = self._traffic[span]
        if isinstance(reading, Exception):
            hint = ("Cloud Monitoring could not be read; budget messages still work. Check that "
                    "the kill switch role has monitoring.timeSeries.list (`zcd init`)"
                    if isinstance(reading, PortError) else
                    "Cloud Monitoring sent an answer the kill switch cannot read; budget "
                    "messages still work")
            self._log("tripwire", "unreadable", severity="WARNING", message_id=msg.message_id,
                      error=_error_text(reading), hint=hint)
            return None
        return reading, span

    # ------------------------------------------------------------------ graduated app

    def _ceiling_level(self, msg: BudgetMessage, g: st.GraduateState) -> Level:
        """Level of a real budget message for a graduated app. The ceiling threshold needs
        trusted settings: a message in another currency is level 50 (ALERT); without a usable
        prices object or a spend rate `ceiling_fallback_level` applies (50 % of the ceiling, or
        the threshold without a spend rate, closes; ALERT). The spend rate is read only when the spend and the fixed cost alone do not
        decide."""
        if msg.currency != g.currency:
            self._log("graduate-currency", "mismatch", severity="ALERT",
                      message_id=msg.message_id, message_currency=msg.currency,
                      state_currency=g.currency,
                      hint="the budget reports another currency than the ceiling: the ceiling "
                           "cannot be compared, the kill switch stops at level 50")
            return Level(50, "graduate-currency")
        if abs(msg.budget - g.ceiling) * 100 > g.ceiling:
            self._log("graduate-budget", "mismatch", severity="WARNING",
                      message_id=msg.message_id, budget=st.money_str(msg.budget),
                      ceiling=st.money_str(g.ceiling),
                      hint="the guard budget differs from the ceiling by more than 1 %; the "
                           "kill switch uses the ceiling. `zcd graduate --stage create` sets "
                           "the budget again")
        prices = self._graduate_prices(g)
        if prices is None:
            return self._ceiling_fallback(msg, g)
        lvl = level(msg, self._state.ack, Ceiling(g.ceiling, g.fixed_monthly, Decimal(0)))
        if lvl.level >= 50 or lvl.rule in NO_RATE_RULES:
            return lvl
        got = self._graduate_estimate(msg, g)
        if got is None:
            self._log("graduate-rate", "unknown", severity="ALERT", message_id=msg.message_id,
                      hint="the spend rate of the last hour could not be estimated: the base "
                           "levels apply (half of the ceiling, or the spend and the fixed cost "
                           "still due, closes)")
            return self._ceiling_fallback(msg, g)
        return level(msg, self._state.ack, Ceiling(g.ceiling, g.fixed_monthly, got[0].rate))

    def _ceiling_fallback(self, msg: BudgetMessage, g: st.GraduateState) -> Level:
        """`ceiling_fallback_level` of the message under the state's ack and settings."""
        return ceiling_fallback_level(msg, self._state.ack, g.ceiling, g.fixed_monthly)

    def _graduate_prices(self, g: st.GraduateState) -> pr.GraduatePrices | None:
        """The prices object the state names, read once per attempt; `None` (ALERT
        `graduate-prices-missing`) when it is missing, unreadable, or does not match the state."""
        if self._prices_read:
            return self._prices
        self._prices_read, self._prices = True, None
        try:
            obj = self.p.store.read(pr.PRICES_OBJECT)
            self._prices = pr.checked(None if obj is None else obj.data,
                                      expected_sha256=g.prices_sha256, currency=g.currency)
        except (PortError, pr.PricesInvalid) as exc:
            self._log("graduate-prices-missing", "alert", severity="ALERT", error=str(exc),
                      hint="the traffic tripwire does not estimate spend and the base levels "
                           "apply (half of the ceiling, or the spend and the fixed cost still "
                           "due, closes). `zcd graduate --stage create` "
                           "writes the prices object again")
        return self._prices

    def _graduate_estimate(self, msg: BudgetMessage, g: st.GraduateState) -> \
            tuple[tw.Estimate, tuple[datetime, datetime] | None] | None:
        """The spend rate per hour at the app's list prices and the window it was read over,
        once per attempt. Right after a revive (window shorter than `tw.MIN_WINDOW`) the rate is
        0 without a window: the revive just acknowledged the traffic. `None` when it cannot be
        estimated: no usable prices, no reading, or a price the reading needs is missing."""
        if self._estimate_done:
            return self._estimate
        self._estimate_done, self._estimate = True, None
        prices = self._graduate_prices(g)
        if prices is None:
            return None
        reading = self._reading(msg)
        if reading is None:
            if self._short_window:
                self._estimate = (tw.Estimate(Decimal(0), "no reading yet after the revive"),
                                  None)
            return self._estimate
        sample, span = reading
        try:
            estimate = tw.graduate_estimate(sample, int((span[1] - span[0]).total_seconds()),
                                            prices)
        except pr.PricesInvalid as exc:
            self._log("graduate-prices-missing", "alert", severity="ALERT", error=str(exc),
                      hint="the traffic tripwire does not estimate spend and the base levels "
                           "apply (half of the ceiling, or the spend and the fixed cost still "
                           "due, closes)")
            return None
        self._estimate = (estimate, span)
        return self._estimate

    def _tripwire_history(self, interval: str, trip: st.TripwireTrip, message_id: str,
                          publish_time: str, test: bool) -> None:
        """One history line per tripwire trip; best effort, like `_history`. Never raises: the
        trip is already in the state, and enforcement must still run."""
        name = st.history_object_name(interval)
        try:
            self._append_tripwire_line(name, interval, trip, message_id, publish_time, test)
        except Exception as exc:  # noqa: BLE001 - a lost history line never blocks enforcement
            self._log("history", "error", severity="WARNING", target=name, source="tripwire",
                      error=_error_text(exc))

    def _append_tripwire_line(self, name: str, interval: str, trip: st.TripwireTrip,
                              message_id: str, publish_time: str, test: bool) -> None:
        line = st.tripwire_line(interval, trip, message_id=message_id,
                                publish_time=publish_time, test=test)
        for _ in range(3):
            try:
                obj = self.p.store.read(name)
                updated = st.history_append_line(obj.data if obj else b"", line)
                if updated is None:
                    return
                self.p.store.write(name, updated,
                                   if_generation_match=obj.generation if obj else 0)
                self._log("history", "appended", target=name, source="tripwire")
                return
            except PreconditionFailed:
                continue
            except PortError as exc:
                self._log("history", "error", severity="WARNING", target=name, error=str(exc))
                return

    # ------------------------------------------------------------------ state I/O

    def _load_state(self) -> None:
        """A state write refused for good here (a missing bucket answers the read like a missing
        object, and the create with 404) keeps the rebuilt state in memory only, and marks the
        attempt unwritable: the first `_cas` then takes the degraded path."""
        obj = self.p.store.read(st.STATE_OBJECT)
        if obj is None:
            rebuilt = self._rebuild()
            self._state = rebuilt
            self._gen = self._write_rebuilt(rebuilt, 0)
            self._log("state", "rebuilt-missing", severity="ERROR", trip_level=rebuilt.trip_level,
                      written=self._unwritable is None)
            return
        try:
            self._state = st.loads(obj.data)
            self._gen = obj.generation
            return
        except st.StateCorrupt as exc:
            reason = str(exc)
        # Corrupt: FIRST keep the bytes aside, then rebuild over exactly that generation.
        aside: str | None = None
        try:
            aside = self._copy_aside(obj.data)
        except PreconditionFailed:
            raise
        except PortError as exc:
            self._refuse_write(exc)
        rebuilt = self._rebuild()
        self._state = rebuilt
        self._gen = obj.generation if self._unwritable is not None else \
            self._write_rebuilt(rebuilt, obj.generation)
        self._log("state", "rebuilt-corrupt", severity="ERROR", error=reason, moved_to=aside,
                  trip_level=rebuilt.trip_level, written=self._unwritable is None)

    def _write_rebuilt(self, rebuilt: st.KillSwitchState, generation: int) -> int:
        """Writes the rebuilt state over `generation`; the generation the attempt continues
        from (unchanged when the write was refused for good)."""
        try:
            written = self.p.store.write(st.STATE_OBJECT, st.dumps(rebuilt),
                                         if_generation_match=generation)
        except PreconditionFailed:
            raise
        except PortError as exc:
            self._refuse_write(exc)
            return generation
        self._unwritable_since.clear()
        return written

    def _refuse_write(self, exc: PortError) -> _StateUnwritable:
        """A failed state write: refused for good → remembered for the rest of the attempt and
        returned; anything else (429, 5xx, a timeout, no billing) → `_StateIOError`, today's
        retry."""
        if not exc.permanent or _billing_off(exc):
            raise _StateIOError(f"state write: {exc}") from exc
        self._unwritable = _StateUnwritable(f"state write: {exc}", exc.status)
        return self._unwritable

    def _copy_aside(self, data: bytes) -> str:
        base = st.corrupt_object_name(self.p.clock.now())
        for n in range(100):
            name = base if n == 0 else base.replace(".json", f"-{n}.json")
            try:
                self.p.store.write(name, data, if_generation_match=0)
                return name
            except PreconditionFailed:
                continue
        raise PortError("could not find a free state.corrupt-<ts> name")

    def _rebuild(self) -> st.KillSwitchState:
        """State from the mirrors. Only `zcd-ks-level` is required (without it the level is
        unknown: `PortError`, 503). Every evidence source is optional: one that cannot be read
        adds no evidence instead of blocking the rebuild, so a broken Hosting API cannot keep the
        kill switch from closing everything else."""
        try:
            ks_level, self._episode = self.p.mirror.get_ks_labels()
        except PortError as exc:
            raise PortError(f"rebuild needs {st.LABEL_KS_LEVEL}: {exc}") from exc
        self._episode_read = True
        unreadable: list[str] = []
        prev: dict[str, str] = {}
        prev_scaling: dict[str, str] = {}
        try:
            for svc in self._other_services():
                if self._is_guard(svc):
                    continue
                if st.LABEL_PREV_INGRESS in svc.labels:
                    prev[svc.name] = svc.labels[st.LABEL_PREV_INGRESS]
                if st.LABEL_PREV_SCALING in svc.labels:
                    prev_scaling[svc.name] = svc.labels[st.LABEL_PREV_SCALING]
        except PortError as exc:
            unreadable.append(f"list services: {exc}")
        try:
            sites = self.p.hosting.list_zcd_sites()
        except PortError as exc:
            unreadable.append(f"list sites: {exc}")
            sites = []
        releases, failures = self._site_releases(sites)
        unreadable.extend(f"{source}: {exc}" for source, exc in failures)
        disabled = [site for site, rel in releases.items()
                    if rel is not None and rel.kind == RELEASE_SITE_DISABLE]
        # Only a site this degraded episode disabled gets its prior version from the history:
        # one disabled by hand stays disabled.
        episode = self._episode or self._episode_memo
        priors, failures = self._prior_versions(
            [site for site in disabled if self._in_episode(releases[site], episode)])
        stopped_vms = self._episode_vms(episode)
        unreadable.extend(f"{source}: {exc}" for source, exc in failures)
        try:
            hard_stop = self.p.mirror.get_hard_stop()
        except PortError as exc:
            # Consent unknown: rebuild with the hard stop OFF. Reversible stops still happen;
            # the irreversible unlink waits for `zcd doctor --repair-state`.
            hard_stop = None
            self._log("rebuild-hard-stop", "unreadable", severity="ALERT", error=str(exc))
        try:
            tripwire_label, fast_alerts_label = self.p.mirror.get_tripwire_labels()
        except PortError as exc:
            # Unknown: the default tripwire (on) applies, never "off" by accident.
            tripwire_label = fast_alerts_label = None
            unreadable.append(f"tripwire labels: {exc}")
        for what in unreadable:
            self._log("rebuild-evidence", "unreadable", severity="ERROR", error=what)
        rebuilt = st.rebuild_state(
            project_id=self.cfg.project_id,
            ks_level_label=ks_level,
            hard_stop_label=hard_stop,
            prev_ingress_labels=prev,
            disabled_sites=disabled,
            prev_scaling_labels=prev_scaling,
            tripwire_label=tripwire_label,
            fast_alerts_label=fast_alerts_label,
            site_priors=priors,
            stopped_vms=stopped_vms,
        )
        rebuilt.graduate = self._rebuild_graduate(rebuilt.hard_stop.mode)
        return rebuilt

    def _rebuild_graduate(self, hard_stop_mode: str) -> st.GraduateState | None:
        """`graduate` of a graduated app's paid project (label `zcd-graduate`), from the ceiling
        mirrors and the prices object they pin (`mirrors.py`). Without them (labels unreadable,
        mirrors missing or not parsing, no valid prices object, another currency or hash, or an
        `on_ceiling` the hard stop mirror contradicts: unlink exactly with `zcd-hard-stop=on`)
        the state stays schema 1 and the base levels apply (half of the budget closes): ALERT."""
        try:
            labels = self.p.mirror.get_graduate_labels()
        except PortError as exc:
            self._log("rebuild-graduate", "base-levels", severity="ALERT", error=str(exc),
                      hint="the project labels could not be read; if this is a graduated app's "
                           "project, the base levels apply until its state is written again")
            return None
        app = labels.get(st.LABEL_GRADUATE)
        if not app:
            return None
        reason: str | None = None
        graduate: st.GraduateState | None = None
        mirrors = mr.parse_mirrors(labels)
        if mirrors is None:
            reason = "the zcd-grad-* mirror labels are missing or do not parse"
        else:
            try:
                obj = self.p.store.read(pr.PRICES_OBJECT)
                if obj is None:
                    raise pr.PricesInvalid(f"{pr.PRICES_OBJECT} is missing")
                graduate = mr.rebuild_graduate(mirrors, app, pr.loads(obj.data))
                if graduate is None:
                    reason = (f"{pr.PRICES_OBJECT} is not the one the mirrors name (currency "
                              "or hash)")
            except (PortError, pr.PricesInvalid) as exc:
                reason = str(exc)
        if graduate is not None and \
                (hard_stop_mode == "on") != (graduate.on_ceiling == st.ON_CEILING_UNLINK):
            reason = (f"zcd-grad-on-ceiling={graduate.on_ceiling} does not match "
                      f"zcd-hard-stop={hard_stop_mode}")
            graduate = None
        if graduate is None:
            self._log("rebuild-graduate", "base-levels", severity="ALERT", app=app, error=reason,
                      hint="the ceiling settings could not be rebuilt: the base levels apply "
                           "(half of the budget closes). `zcd graduate --stage create` writes "
                           "the state, the mirrors and the prices again")
            return None
        self._log("rebuild-graduate", "rebuilt", severity="WARNING", app=app,
                  ceiling=st.money_str(graduate.ceiling), currency=graduate.currency,
                  on_ceiling=graduate.on_ceiling)
        return graduate

    def _prior_versions(self, sites: list[str]) -> tuple[dict[str, str],
                                                         list[tuple[str, PortError]]]:
        """The version each disabled site served before, from its release history; a site
        whose history cannot be read is returned as a failure, one without a version is left
        out."""
        priors: dict[str, str] = {}
        failures: list[tuple[str, PortError]] = []
        for site in sites:
            try:
                prior = self.p.hosting.prior_version(site)
            except PortError as exc:
                failures.append((f"release history of site {site}", exc))
                continue
            if prior is not None:
                priors[site] = prior
        return priors, failures

    def _cas(self, mutate: Callable[[st.KillSwitchState], None]) -> None:
        """Applies `mutate` to a copy of the current snapshot and writes it with
        `ifGenerationMatch`. A 412 propagates and restarts the whole attempt. Once a write of
        the attempt was refused for good, every call raises `_StateUnwritable`, even one that
        would write nothing: the attempt has no state to compare against."""
        if self._unwritable is not None:
            raise self._unwritable
        new = copy.deepcopy(self._state)
        mutate(new)
        data = st.dumps(new)
        if data == st.dumps(self._state):
            return
        try:
            self._gen = self.p.store.write(st.STATE_OBJECT, data, if_generation_match=self._gen)
        except PreconditionFailed:
            raise
        except PortError as exc:
            raise self._refuse_write(exc) from exc
        self._state = new
        self._unwritable_since.clear()  # a write landed: any refusal is over

    def _best_effort_cas(self, mutate: Callable[[st.KillSwitchState], None], what: str) -> None:
        """For writes after the billing unlink: GCS may already be failing. Never raises."""
        for _ in range(3):
            try:
                self._cas(mutate)
                return
            except PreconditionFailed:
                try:
                    obj = self.p.store.read(st.STATE_OBJECT)
                    if obj is None:
                        break
                    self._state, self._gen = st.loads(obj.data), obj.generation
                except (PortError, st.StateCorrupt):
                    break
            except Exception as exc:  # noqa: BLE001 - best effort by design
                self._log(what, "error", severity="WARNING", error=repr(exc))
                return
        self._log(what, "skipped", severity="WARNING")

    def _recheck_generation(self) -> None:
        try:
            obj = self.p.store.read(st.STATE_OBJECT)
        except PortError as exc:
            raise _StateIOError(f"state read: {exc}") from exc
        if obj is None or obj.generation != self._gen:
            raise PreconditionFailed("state changed before enforcement")

    # ------------------------------------------------------------------ inventory and intent

    def _other_services(self) -> list[Service]:
        """Every service but the kill switch itself (the guards of graduated apps included)."""
        return [s for s in self.p.run.list_services() if s.name != self.cfg.own_service]

    def _site_releases(self, sites: list[str]) -> tuple[dict[str, Release | None],
                                                       list[tuple[str, PortError]]]:
        """Current release of every site, read in parallel. A site whose release cannot be
        read is left out and returned as a failure; the other sites still count."""
        if not sites:
            return {}, []

        def read(site: str) -> tuple[str, Release | None, PortError | None]:
            try:
                return site, self.p.hosting.current_release(site), None
            except PortError as exc:
                return site, None, exc

        with ThreadPoolExecutor(max_workers=min(self.max_workers, len(sites))) as pool:
            results = list(pool.map(read, sites))
        releases: dict[str, Release | None] = {}
        failures: list[tuple[str, PortError]] = []
        for site, rel, exc in results:
            if exc is None:
                releases[site] = rel
            else:
                failures.append((f"release of site {site}", exc))
        return releases, failures

    def _inventory(self) -> _Inventory:
        inv = _Inventory()
        try:
            listed = self._other_services()
        except PortError as exc:
            inv.failed("list services", exc)
        else:
            inv.services = []
            for svc in listed:
                (inv.left if self._is_dispatch(svc) or self._is_guard(svc)
                 else inv.services).append(svc)
        try:
            sites = self.p.hosting.list_zcd_sites()
        except PortError as exc:
            inv.failed("list sites", exc)
        else:
            inv.sites, failures = self._site_releases(sites)
            for source, exc in failures:
                inv.failed(source, exc)
        try:
            inv.vms = list(self.p.compute.list_running_instances())
        except PortError as exc:
            inv.failed("list instances", exc)
        return inv

    def _listing_refusals(self, refusals: list[tuple[str, str]],
                          errors: list[str]) -> list[str]:
        """A listing refused with 400/403/404 is an ALERT. It stays a failure (500,
        redelivery: it may be a permission not effective yet) until the same refusal has lasted
        `LISTING_REFUSAL_RETRY` in a row; then it is returned as refused (the message is acked).
        A listing that succeeds, another reason, or a new trip starts the clock again."""
        now = self.p.clock.now()
        trip = self._state.tripped_at
        current = {(trip, reason) for reason, _ in refusals}
        self._refusing_since = {k: v for k, v in self._refusing_since.items() if k in current}
        acked: list[str] = []
        for reason, text in refusals:
            since = self._refusing_since.setdefault((trip, reason), now)
            given_up = now - since >= LISTING_REFUSAL_RETRY
            self._log("inventory", "refused", severity="ALERT", error=text,
                      refused_since=st.format_ts(since), retried=not given_up,
                      hint="refused for 30 min in a row: acked, what this listing covers may "
                           "stay open; check the kill switch's roles" if given_up else
                           "retried for up to 30 min: a permission may not be effective yet")
            (acked if given_up else errors).append(text)
        return acked

    def _billing_account(self, errors: list[str]) -> str | None:
        try:
            info = self.p.billing.get_billing_info()
        except PortError as exc:
            errors.append(f"getBillingInfo: {exc}")
            return None
        return info.account or None

    def _intent_merge(self, inv: _Inventory,
                      billing_account: str | None) -> Callable[[st.KillSwitchState], None]:
        """Mutator adding everything that is open now to the intent, without overwriting what is
        already recorded (the first recorded prior value is the one to restore).

        Also what the current degraded episode closed without a record, so that the first write
        after a time without state writes keeps it: a service tagged `zcd-ks-degraded=<episode>`
        that is internal (or keeps no instance) and carries the `zcd-prev-ingress`
        (`zcd-prev-scaling`) label the kill switch wrote before closing it, and a site whose
        `SITE_DISABLE` release names the episode, with the version its release history names
        before. Nothing else is taken from labels or history: a stale label, or a service or site
        a person closed, stays as it is. Recorded values always win over labels."""
        open_services = [s for s in inv.services or [] if s.ingress != st.INGRESS_INTERNAL]
        kept_instances = [s for s in inv.services or [] if s.scaling.always_on() > 0]
        try:
            episode = self._episode_label() or self._episode_memo
        except PortError as exc:
            episode = None
            self._log("degraded-episode", "unreadable", severity="WARNING", error=str(exc),
                      hint="what was closed on labels only is recorded by a later message")
        self._folded = episode
        tagged_vms = self._episode_vms(episode)
        labelled: dict[str, str] = {}
        labelled_scaling: dict[str, st.PriorScaling] = {}
        for svc in inv.services or []:
            if episode is None or svc.labels.get(st.LABEL_KS_DEGRADED) != episode:
                continue
            prior = st.decode_ingress_label(svc.labels.get(st.LABEL_PREV_INGRESS))
            if prior is not None and prior != st.INGRESS_INTERNAL:
                # Opened again by a person since the close: never wider than either value.
                labelled[svc.name] = prior if svc.ingress == st.INGRESS_INTERNAL else \
                    st.narrowest_ingress(prior, st.normalize_prior_ingress(svc.ingress))
            prior_scaling = st.decode_scaling_label(svc.labels.get(st.LABEL_PREV_SCALING))
            if svc.scaling.always_on() == 0 and prior_scaling is not None:
                labelled_scaling[svc.name] = prior_scaling
        new_sites: dict[str, st.SiteIntent] = {}
        disabled: list[str] = []
        for site, rel in (inv.sites or {}).items():
            if rel is None:
                continue
            if rel.kind == RELEASE_SITE_DISABLE:
                if self._in_episode(rel, episode):
                    disabled.append(site)
                continue
            new_sites[site] = st.SiteIntent(rel.version, None)
        vms = list(inv.vms or [])
        known_sites = set(self._state.intent.sites) if self._state.intent else set()
        rp_known = self._state.restore_pending
        if rp_known is not None:
            known_sites |= {s for s in rp_known.sites if s not in rp_known.restored.sites}
        priors, failures = self._prior_versions([s for s in disabled if s not in known_sites])
        for source, exc in failures:
            self._log("site-history", "error", severity="WARNING", target=source, error=str(exc))
        if failures:
            self._folded = None  # not all of the episode is folded: its label stays
        for site, prior in priors.items():
            new_sites[site] = st.SiteIntent(prior, None)
        for site, site_intent in new_sites.items():
            if site in known_sites or site_intent.prior_version is None:
                continue
            try:
                # Full config for `zcd route --rebuild` if the version disappears.
                site_intent.config_json = self.p.hosting.version_config(site_intent.prior_version)
            except PortError as exc:
                self._log("site-config", "error", severity="WARNING", target=site, error=str(exc))

        def mutate(x: st.KillSwitchState) -> None:
            intent = x.intent if x.intent is not None else st.Intent()
            rp = x.restore_pending
            pending = ({n for n in rp.services if n not in rp.restored.services}
                       if rp is not None else set())
            # Closed without a record (degraded mode): after the recorded values, before the
            # current ingress of a service a person opened again.
            for name, prior in labelled.items():
                if name not in pending:
                    intent.services.setdefault(name, prior)
            for svc in open_services:
                intent.services.setdefault(svc.name, st.normalize_prior_ingress(svc.ingress))
            for svc in kept_instances:
                intent.scaling.setdefault(svc.name, svc.scaling)
            for site, site_intent in new_sites.items():
                intent.sites.setdefault(site, site_intent)
            for vm in vms:
                if vm not in intent.vms:
                    intent.vms.append(vm)
            if billing_account and not intent.billing_account:
                intent.billing_account = billing_account
            # Items of an unfinished revive that are still closed would otherwise be lost when the
            # next revive copies the intent into restore_pending: carry them over.
            if rp is not None:
                for name, ingress in rp.services.items():
                    if name not in rp.restored.services:
                        intent.services.setdefault(name, ingress)
                for name, prior in rp.scaling.items():
                    if name not in rp.restored.services:
                        intent.scaling.setdefault(name, prior)
                for site, site_intent in rp.sites.items():
                    if site not in rp.restored.sites:
                        intent.sites.setdefault(site, copy.deepcopy(site_intent))
                for vm in rp.vms:
                    if vm not in rp.restored.vms and vm not in intent.vms:
                        intent.vms.append(vm)
            for name, prior_scaling in labelled_scaling.items():
                intent.scaling.setdefault(name, prior_scaling)
            for vm in tagged_vms:
                if vm not in intent.vms:
                    intent.vms.append(vm)
            x.intent = intent  # called at a trip (step 5) or while tripped (step 7)

        return mutate

    # ------------------------------------------------------------------ actions

    def _elapsed_ms(self, started: float) -> int:
        return int((self.p.clock.monotonic() - started) * 1000)

    def _remaining(self) -> float:
        """Seconds left of the per-message deadline (never negative): caps every LRO wait."""
        return max(0.0, self._deadline - self.p.clock.monotonic())

    def _check_deadline(self, stage: str, errors: list[str]) -> None:
        if self._remaining() <= 0:
            raise _DeadlineExceeded(stage, errors)

    def _sync_mirror(self, trip_level: int, errors: list[str]) -> None:
        """Mirrors `trip_level`, but never lowers a mirror that carries `zcd-ks-degraded`: the
        kill switch closed the project without recording it, so the state's level is too low
        and only `zcd revive` (which removes the label) may lower it."""
        try:
            raw, degraded = self.p.mirror.get_ks_labels()
            self._episode, self._episode_read = degraded, True
            current = st.decode_level_label(raw)
            if degraded is not None and current is not None and current > trip_level:
                self._log("mirror-ks-level", "kept", severity="WARNING", level=current,
                          state_level=trip_level, degraded=degraded,
                          hint=f"{st.LABEL_KS_DEGRADED} is set: the kill switch closed the "
                               "project without recording it; `zcd revive` lowers the mirror")
                return
            if current != trip_level:
                self.p.mirror.set_ks_level(trip_level, timeout=self._remaining())
                self._log("mirror-ks-level", "set", level=trip_level, previous=current)
        except PortError as exc:
            errors.append(f"mirror {st.LABEL_KS_LEVEL}: {exc}")
            self._log("mirror-ks-level", "error", severity="ERROR", error=str(exc))

    def _close_service(self, svc: Service) -> None:
        # Close FIRST: the prior ingress and the prior service-level scaling are already in the
        # intent (step 5 / step 7), so each soft mirror waits for its own patch only. Ingress goes
        # internal (no new requests); service-level scaling keeps no instance (instances it kept
        # would run, and be billed, whatever the ingress). Each mirror is written right after its
        # own patch, so a scaling patch that keeps failing never costs the ingress mirror. Neither
        # patch creates a revision. Mirrors are written only if absent; their values come from
        # the intent, never `internal`; one the intent knows is completed even without a patch
        # (an earlier run closed it but could not write it).
        intent = self._state.intent
        prior = intent.services.get(svc.name) if intent is not None else None
        if svc.ingress != st.INGRESS_INTERNAL:
            self.p.run.set_ingress(svc.name, st.INGRESS_INTERNAL, timeout=self._remaining())
            if prior is None:
                prior = st.normalize_prior_ingress(svc.ingress)
        if prior is not None:
            self._mirror(svc.name, st.LABEL_PREV_INGRESS, st.encode_ingress_label(prior))
        prior_scaling = intent.scaling.get(svc.name) if intent is not None else None
        if svc.scaling.always_on() > 0:
            self.p.run.set_scaling(svc.name, no_instance_kept(svc.scaling),
                                   timeout=self._remaining())
            if prior_scaling is None:
                prior_scaling = svc.scaling
        if prior_scaling is not None:
            self._mirror(svc.name, st.LABEL_PREV_SCALING,
                         st.encode_scaling_label(prior_scaling))

    def _close_unrecorded(self, svc: Service) -> None:
        """Degraded mode: no intent write can record the prior values, so the restore labels are
        the record and go FIRST, with `zcd-ks-degraded=<episode>` in the same patch: only labels
        tagged with the current episode are ever taken back into the intent. The prior ingress
        recorded is the narrowest of what the service has now, a recorded intent value and an
        earlier label of this episode: never wider than what was seen, never `internal`. A label
        of another episode (a stale one) is replaced. A label that cannot be written does not
        stop the close: the prior value goes to an ALERT instead."""
        wanted = self._restore_labels(svc)
        try:
            fresh = self.p.run.get_service(svc.name)
            wanted = self._restore_labels(fresh)
            if wanted != fresh.labels:
                self.p.run.set_labels(svc.name, wanted, timeout=self._remaining())
        except PortError as exc:
            self._log("prior-unrecorded", "alert", severity="ALERT", target=svc.name,
                      error=str(exc), prior_ingress=wanted.get(st.LABEL_PREV_INGRESS),
                      prior_scaling=wanted.get(st.LABEL_PREV_SCALING),
                      hint="the state object refuses writes and this restore label could "
                           "not be written: the prior value is kept only in this log; "
                           "`zcd revive` does not restore it, set it back by hand after "
                           "the revive")
        if svc.ingress != st.INGRESS_INTERNAL:
            self.p.run.set_ingress(svc.name, st.INGRESS_INTERNAL, timeout=self._remaining())
        if svc.scaling.always_on() > 0:
            self.p.run.set_scaling(svc.name, no_instance_kept(svc.scaling),
                                   timeout=self._remaining())

    def _stop_unrecorded(self, vm: str) -> None:
        """Degraded mode: the VM's labels are its record and go FIRST: `zcd-ks-degraded` with
        the episode and `zcd-prev-status=running` (only running VMs are stopped). `setLabels`
        needs the fingerprint read with the labels; a label change in between (HTTP 412) is read
        once more. The label operation is awaited within the message deadline, so the stop never
        races it. A label that cannot be written (an older role without
        `compute.instances.setLabels` answers 403, the operation failed or is still running)
        does not stop the stop: an ALERT names the VM instead."""
        episode = self._episode_tag
        try:
            if episode is None:  # pragma: no cover - `_mark_degraded` always sets a tag
                raise PortError("no episode tag")
            for attempt in (1, 2):
                inst = self.p.compute.get_instance(vm)
                labels = {**inst.labels, st.LABEL_KS_DEGRADED: episode,
                          st.LABEL_PREV_STATUS: st.PREV_STATUS_RUNNING}
                if labels == inst.labels:
                    break
                try:
                    self.p.compute.set_instance_labels(vm, labels, inst.label_fingerprint,
                                                       timeout=self._remaining())
                    break
                except PortError as exc:
                    if exc.status != 412 or attempt == 2:
                        raise
        except PortError as exc:
            self._vms_unlabelled.append(vm)
            self._log("label-vm", "error", severity="ERROR", target=vm, error=str(exc))
        self.p.compute.stop_instance(vm)

    def _restore_labels(self, svc: Service) -> dict[str, str]:
        """The label map `_close_unrecorded` writes for `svc` as it is now."""
        episode = self._episode_tag
        intent = self._state.intent
        labels = dict(svc.labels)
        same = episode is not None and labels.get(st.LABEL_KS_DEGRADED) == episode
        recorded = intent.services.get(svc.name) if intent is not None else None
        if svc.ingress != st.INGRESS_INTERNAL:
            candidates = [st.normalize_prior_ingress(svc.ingress)]
            earlier = st.decode_ingress_label(labels.get(st.LABEL_PREV_INGRESS)) if same else None
            candidates += [v for v in (recorded, earlier) if v is not None]
            labels[st.LABEL_PREV_INGRESS] = st.encode_ingress_label(
                st.narrowest_ingress(*candidates))
        elif recorded is not None:
            labels[st.LABEL_PREV_INGRESS] = st.encode_ingress_label(recorded)
        elif not same:
            labels.pop(st.LABEL_PREV_INGRESS, None)
        recorded_scaling = intent.scaling.get(svc.name) if intent is not None else None
        if svc.scaling.always_on() > 0:
            earlier_scaling = labels.get(st.LABEL_PREV_SCALING) if same else None
            labels[st.LABEL_PREV_SCALING] = earlier_scaling or st.encode_scaling_label(
                recorded_scaling or svc.scaling)
        elif recorded_scaling is not None:
            labels[st.LABEL_PREV_SCALING] = st.encode_scaling_label(recorded_scaling)
        elif not same:
            labels.pop(st.LABEL_PREV_SCALING, None)
        if episode is not None:
            labels[st.LABEL_KS_DEGRADED] = episode
        return labels

    def _mirror(self, name: str, label: str, value: str) -> None:
        """Writes one restore mirror label if it is absent. Labels are replaced as a whole map:
        merge into a fresh read. The mirrors are only a fallback (the intent holds the same),
        so a failure does not fail the message: the service is closed already. It is an ALERT
        with the value all the same: should the state object be lost later, the kill switch
        rebuilds from these labels, and this log is then the only record of the value."""
        try:
            fresh = self.p.run.get_service(name)
            if label not in fresh.labels:
                self.p.run.set_labels(name, {**fresh.labels, label: value},
                                      timeout=self._remaining())
        except PortError as exc:
            self._log(f"mirror-{label.removeprefix('zcd-')}", "error", severity="ALERT",
                      target=name, value=value, error=str(exc))

    def _report_left(self, inv: _Inventory) -> set[str]:
        """ALERT, once per trip, for every service the kill switch leaves running as it is: a
        revision template that keeps instances or CPU while idle (the kill switch never changes
        templates: that would create a revision), and a service running as `zcd-dispatch@` or a
        graduated app's guard that is open or keeps instances (the kill switch may not act as
        that account, and closing a guard leaves a paid project unguarded). Returns the
        names it covers, for `intent.alerted`; one already there is not logged again."""
        intent = self._state.intent
        done = set(intent.alerted) if intent is not None else set()
        names: set[str] = set()
        for svc, left in [(s, False) for s in inv.services or []] + \
                [(s, True) for s in inv.left]:
            template = svc.template_min_instances > 0 or svc.cpu_always_allocated
            kept = svc.scaling.always_on()
            left_open = left and (svc.ingress != st.INGRESS_INTERNAL or kept > 0)
            if not template and not left_open:
                continue
            names.add(svc.name)
            if svc.name in done:
                continue
            match = re.fullmatch(r"projects/[^/]+/locations/([^/]+)/services/([^/]+)", svc.name)
            region, short = match.groups() if match else ("<region>", svc.name)
            update = (f"gcloud run services update {short} --region {region} "
                      f"--project {self.cfg.project_id}")
            if template:
                self._log("always-on-template", "left", severity="ALERT", target=svc.name,
                          template_min_instances=svc.template_min_instances,
                          cpu_always_allocated=svc.cpu_always_allocated,
                          hint="its revision template keeps instances running or CPU allocated "
                               "while idle, which stays billed with ingress internal; the kill "
                               "switch never changes templates (a new revision): run "
                               f"`{update} --min-instances 0 --cpu-throttling`, or delete the "
                               "service")
            if left_open and self._is_guard(svc):
                self._log("guard-left", "left", severity="ALERT", target=svc.name,
                          ingress=svc.ingress, kept_instances=kept,
                          service_account=svc.service_account,
                          hint="it is the guard of a graduated app's paid project; closing it "
                               "would leave that project unguarded, so it is left as it is. zcd "
                               "makes it internal with no instance kept: run "
                               f"`{update} --ingress internal --scaling auto --min 0`")
            elif left_open:
                self._log("dispatch-left", "left", severity="ALERT", target=svc.name,
                          ingress=svc.ingress, kept_instances=kept,
                          service_account=svc.service_account,
                          hint="it runs as zcd-dispatch@, which the kill switch is not allowed "
                               "to act as (that account reads the GitHub token of scheduled "
                               "rebuilds), so it is left as it is; zcd makes it internal with "
                               f"no instance kept: run `{update} --ingress internal "
                               "--scaling auto --min 0`")
        return names

    def _is_zcd_account(self, account: str | None, owner: str | None = None) -> bool:
        """`account` is one zcd gives the kill switch actAs on: a fixed one, or the own account
        of `owner` (the service's `zcd-project` label), never another app's."""
        if not account:
            return False
        project = self.cfg.project_id.lower()
        local, _, domain = account.lower().partition("@")
        if domain != f"{project}.iam.gserviceaccount.com":
            return False
        if local in ZCD_SERVICE_ACCOUNTS:
            return True
        return owner is not None and local == app_account_id(owner)

    def _is_guard(self, svc: Service) -> bool:
        """`svc` is the guard of a graduated app: the service `zcd-ks-<app>` in
        `GUARD_REGION` of this project, running as exactly `guard_account_id(<app>)`. The account
        ID is a hash of the app name, so the name and the account vouch for each other; another
        service running as a guard account, or a guard name with another account, is no guard."""
        match = re.fullmatch(rf"projects/([^/]+)/locations/{GUARD_REGION}/services/"
                             rf"{GUARD_SERVICE_PREFIX}([a-z0-9-]+)", svc.name)
        if match is None or match.group(1).lower() != self.cfg.project_id.lower():
            return False
        account = (svc.service_account or "").lower()
        return account == (f"{guard_account_id(match.group(2))}@"
                           f"{self.cfg.project_id.lower()}.iam.gserviceaccount.com")

    def _is_dispatch(self, svc: Service) -> bool:
        account = (svc.service_account or "").lower()
        return account == (f"{DISPATCH_SERVICE_ACCOUNT}@{self.cfg.project_id.lower()}"
                           ".iam.gserviceaccount.com")

    def _refused_for_good(self, action: str, account: str | None, exc: PortError,
                          owner: str | None = None) -> bool:
        """A refusal redelivery cannot change: the resource is gone
        (404), or a service runs as a runtime SA that is not zcd's (400/403: the kill switch was
        never given actAs on it; `None` = Cloud Run named none, i.e. the default compute SA, and
        zcd always sets `zcd-run@`, an app's own `zcd-run-<hash>@` or, for a preview,
        `zcd-run-preview@`). Any other 400/403, e.g.
        actAs on `zcd-run@` not effective yet right after `zcd init` (IAM propagation) or a
        removed role, is transient: 500, redelivery."""
        if exc.status == 404:
            return True
        return (action == "close-service" and exc.permanent
                and not self._is_zcd_account(account, owner))

    def _enforce(self, inv: _Inventory, *, recorded: bool = True) -> tuple[list[str], list[str]]:
        """Closes everything open, in parallel. Returns (transient failures, refused targets).
        A transient failure makes the message redelivered. A refusal for good
        (`_refused_for_good`) is an ALERT, not a failure: redelivering for 7 days would not close
        the resource and would bury real errors. `recorded=False` (degraded mode) closes each
        service with its restore labels first (`_close_unrecorded`)."""
        jobs: list[tuple[str, str, str | None, Callable[[], None]]] = []
        close = self._close_service if recorded else self._close_unrecorded
        # The app each service belongs to: an app's own account counts only for its own service.
        owners = {svc.name: svc.labels.get("zcd-project") for svc in inv.services or []}
        for svc in inv.services or []:
            if svc.ingress != st.INGRESS_INTERNAL or svc.scaling.always_on() > 0:
                jobs.append(("close-service", svc.name, svc.service_account,
                             lambda svc=svc: close(svc)))
        # Degraded mode names the episode in the release, the record of the site's prior version.
        message = (st.degraded_release_message(self._episode_tag)
                   if not recorded and self._episode_tag is not None else None)
        for site, rel in (inv.sites or {}).items():
            if rel is not None and rel.kind != RELEASE_SITE_DISABLE:
                jobs.append(("disable-site", site, None,
                             lambda site=site: self.p.hosting.disable_site(site, message)))
        stop = self.p.compute.stop_instance if recorded else self._stop_unrecorded
        for vm in inv.vms or []:
            jobs.append(("stop-vm", vm, None, lambda vm=vm: stop(vm)))
        if not jobs:
            return [], []

        def run(job: tuple[str, str, str | None, Callable[[], None]]) -> tuple[str, str] | None:
            """None = closed; ("error", text) = transient; ("refused", text) = for good."""
            action, target, account, fn = job
            error: str | None = None
            status: int | None = None
            if self._remaining() <= 0:
                error = f"{action} {target}: deadline exceeded, not started"
                self._log(action, "skipped", severity="ERROR", target=target, error=error)
                return "error", error
            started = self.p.clock.monotonic()
            try:
                fn()
            except PortError as exc:
                if self._refused_for_good(action, account, exc, owners.get(target)):
                    gone = exc.status == 404
                    self._log(action, "refused", severity="ALERT", target=target,
                              service_account=account, http_status=exc.status, error=str(exc),
                              latency_ms=self._elapsed_ms(started),
                              hint="the resource is gone, not retried" if gone else
                                   "refused for good, not retried: close it by hand (it runs "
                                   f"as {account or 'the default compute service account'}, "
                                   "which the kill switch may not act as: it acts only as "
                                   "zcd-run@, zcd-run-preview@, an app's own zcd-run-<hash>@ "
                                   "and itself)")
                    return "refused", f"{action} {target}: {exc}"
                error, status = f"{action} {target}: {exc}", exc.status
            except Exception as exc:  # noqa: BLE001 - one failure must not stop the others
                error = f"{action} {target}: {exc}"
            self._log(action, "ok" if error is None else "error",
                      severity="INFO" if error is None else "ERROR", target=target,
                      latency_ms=self._elapsed_ms(started), error=error,
                      http_status=status)
            return None if error is None else ("error", error)

        # Parallel: 10 services × ~5 s LRO must fit in 60 s.
        with ThreadPoolExecutor(max_workers=min(self.max_workers, len(jobs))) as pool:
            results = [r for r in pool.map(run, jobs) if r is not None]
        return ([text for kind, text in results if kind == "error"],
                [text for kind, text in results if kind == "refused"])

    def _unlink(self, errors: list[str]) -> None:
        try:
            info = self.p.billing.get_billing_info()
        except PortError as exc:
            errors.append(f"getBillingInfo: {exc}")
            self._refresh_unlink_request()
            return
        if not info.enabled:
            self._best_effort_cas(_mark_done, "intent-done")
            return
        intent = self._state.intent
        if intent is not None and self._unlinked_before(intent):
            # Unlinked already in this trip interval, and billing is enabled again: a human linked
            # it (`zcd revive` step 1, or by hand). A queued message must never undo that; the
            # reversible stops of step 7 still run on every message.
            reason = ("unlink done in this trip interval" if intent.status == st.STATUS_DONE else
                      f"unlink requested at {intent.unlink_requested_at}, more than "
                      f"{int(UNLINK_RETRY_WINDOW.total_seconds() // 60)} min ago, and not known "
                      f"to have failed")
            self._log("billing-relinked-after-hard-stop", "alert", severity="ALERT",
                      billing_account=info.account, trip_interval=self._state.trip_interval,
                      status=intent.status, unlink_requested_at=intent.unlink_requested_at,
                      hint=f"{reason}; billing is enabled now: assumed re-linked by a human, "
                           f"not unlinked again")
            return
        account = (intent.billing_account if intent else None) or info.account
        if not account:
            errors.append("unlink: billing account unknown, intent cannot be recorded")
            return

        requested_at = st.format_ts(self.p.clock.now())

        def unlinking(x: st.KillSwitchState) -> None:
            if x.intent is None:  # pragma: no cover - from_dict rejects level >= 50 without intent
                x.intent = st.Intent()
            if not x.intent.billing_account:
                x.intent.billing_account = account  # fresh intent record
            x.intent.status = st.STATUS_UNLINKING
            x.intent.unlink_requested_at = requested_at  # same CAS write, before the call

        self._cas(unlinking)  # intent before action; a 412 restarts and re-decides
        started = self.p.clock.monotonic()
        try:
            self.p.billing.unlink()
        except PortError as exc:
            # Also `billingEnabled=true` in the answer (`actions.CloudBilling.unlink`).
            self._log("unlink-billing", "error", severity="ERROR", error=str(exc))
            self._after_failed_unlink(f"unlink: {exc}", requested_at, account, errors)
            return
        self._log("unlink-billing", "ok", severity="ALERT", billing_account=account,
                  latency_ms=self._elapsed_ms(started))
        self._best_effort_cas(_mark_done, "intent-done")

    def _after_failed_unlink(self, error: str, requested_at: str, account: str,
                             errors: list[str]) -> None:
        """The unlink call failed. Ask `getBillingInfo` what happened instead of leaving it to
        the age of `unlink_requested_at`: a failed unlink must never later read as
        "unlinked, then re-linked by a human"."""
        try:
            info = self.p.billing.get_billing_info()
        except PortError as exc:
            # Unknown: keep the request, restarted from now; `UNLINK_RETRY_WINDOW` decides on
            # the next attempt.
            errors.append(error)
            self._log("unlink-billing", "unconfirmed", severity="ERROR",
                      error=f"getBillingInfo after the failed unlink: {exc}")
            self._refresh_unlink_request()
            return
        if not info.enabled:
            # The call failed on our side (e.g. a timeout), but the unlink landed.
            self._log("unlink-billing", "ok", severity="ALERT", billing_account=account,
                      confirmed_by="getBillingInfo", error=error)
            self._best_effort_cas(_mark_done, "intent-done")
            return
        # Billing is still enabled: the unlink did not happen. Without the timestamp the next
        # attempt is a plain retry, however long Pub/Sub's backoff makes it wait.
        errors.append(error)

        def not_requested(x: st.KillSwitchState) -> None:
            if x.intent is not None and x.intent.status == st.STATUS_UNLINKING \
                    and x.intent.unlink_requested_at == requested_at:
                x.intent.unlink_requested_at = None

        self._best_effort_cas(not_requested, "intent-unlink-failed")

    def _refresh_unlink_request(self) -> None:
        """Billing could not be read while an unlink is pending: restart the
        `UNLINK_RETRY_WINDOW` from now, so it counts from the last attempt that could not tell
        whether the unlink happened. Otherwise an outage of the whole Cloud Billing API longer
        than the window (the unlink and getBillingInfo fail together) would later read as
        "unlinked, then re-linked by a human", and the unlink would never be retried.
        Only an `unlinking` intent that still has a timestamp is touched: without one the next
        attempt is a plain retry anyway. Best effort: after a successful unlink whose `done` was
        lost, GCS refuses writes (no billing), so there the window still counts from the unlink."""
        now = st.format_ts(self.p.clock.now())

        def refreshed(x: st.KillSwitchState) -> None:
            intent = x.intent
            if intent is not None and intent.status == st.STATUS_UNLINKING \
                    and intent.unlink_requested_at is not None:
                intent.unlink_requested_at = now

        self._best_effort_cas(refreshed, "intent-unlink-unconfirmed")

    def _unlinked_before(self, intent: st.Intent) -> bool:
        """Billing is enabled now; did the kill switch already unlink it in this trip interval?
        `done`: yes. `unlinking` long after the request (or after the last attempt that could
        not read billing, `_refresh_unlink_request`): yes, the `done` write was lost.
        `unlinking` inside the window, or without a timestamp (the call is known to have failed,
        an object from before the field, or rebuilt): no, retry the unlink."""
        if intent.status == st.STATUS_DONE:
            return True
        if intent.status != st.STATUS_UNLINKING or intent.unlink_requested_at is None:
            return False
        requested = st.parse_ts(intent.unlink_requested_at)
        return self.p.clock.now() - requested > UNLINK_RETRY_WINDOW

    def _estimated_rate(self) -> Decimal | None:
        """The spend rate per hour a graduated app's message was judged with, if one was
        estimated in this attempt (`_graduate_estimate`)."""
        if self._estimate_done and self._estimate is not None:
            return self._estimate[0].rate
        return None

    def _history(self, msg: BudgetMessage, lvl: int) -> None:
        record = st.HistoryRecord(
            interval=msg.interval_raw,
            cost=msg.cost,
            budget=msg.budget,
            threshold=msg.threshold,
            currency=msg.currency,
            message_id=msg.message_id,
            publish_time=msg.publish_time_raw,
            level=lvl,
            test=msg.is_test,
            recorded_at=st.format_ts(self.p.clock.now()),
            rate=self._estimated_rate(),
        )
        name = st.history_object_name(msg.interval_raw)
        for _ in range(3):
            try:
                obj = self.p.store.read(name)
                updated = st.history_append(obj.data if obj else b"", record)
                if updated is None:
                    return
                self.p.store.write(name, updated,
                                   if_generation_match=obj.generation if obj else 0)
                self._log("history", "appended", target=name, cost=st.money_str(msg.cost))
                return
            except PreconditionFailed:
                continue
            except PortError as exc:
                self._log("history", "error", severity="WARNING", target=name, error=str(exc))
                return

    def _reject(self, body: bytes, reason: str) -> None:
        self._log("rejected", "malformed", severity="WARNING", error=reason)
        name = st.rejected_object_name(self.p.clock.now())
        if self._rejected_hour == name:
            return
        payload = st.canonical_json({
            "reason": reason,
            "received_at": st.format_ts(self.p.clock.now()),
            "truncated": len(body) > REJECTED_MAX_BYTES,
            "body": body[:REJECTED_MAX_BYTES].decode("utf-8", errors="replace"),
        })
        try:
            self.p.store.write(name, payload, if_generation_match=0)
        except PreconditionFailed:
            pass  # already one sample this hour
        except PortError as exc:
            self._log("rejected", "error", severity="WARNING", error=str(exc))
            return
        self._rejected_hour = name

    def _log(self, action: str, result: str, *, severity: str = "INFO", **fields: object) -> None:
        try:
            fields = {k: v for k, v in fields.items() if v is not None}
            self.p.logger.event(action, result, severity=severity,
                                trip_key=self._state.trip_key, **fields)
        except Exception:  # noqa: BLE001 - logging must never break the reconcile
            pass


def _budget_key(budget_id: str) -> str:
    """A budget ID compared case-insensitively and without its resource path: the attribute
    and the state may name it as `<id>` or `billingAccounts/<account>/budgets/<id>`."""
    return budget_id.rsplit("/", 1)[-1].lower()


def _error_text(exc: BaseException) -> str:
    """`Type: message`, cut to 300 characters, for a WARNING log. Exceptions here come from
    parsing answers and from zcd's own code; tokens only ever travel in request headers, which
    no exception message carries."""
    text = str(exc)
    if not isinstance(exc, PortError):
        text = f"{type(exc).__name__}: {text}"
    return text[:300]


def _mark_done(x: st.KillSwitchState) -> None:
    if x.intent is not None:
        x.intent.status = st.STATUS_DONE
