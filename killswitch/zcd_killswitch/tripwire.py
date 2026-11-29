"""Traffic tripwire: a spend-rate estimate from Cloud Monitoring metrics, and the alert policy
incidents of `zcd init --fast-alerts`. Pure: no I/O, no Google imports.

Why: budget messages carry Google's billing data, which lags 10-12 hours behind the spend
(measured). Egress and instance time can cost a lot in that time. Cloud Monitoring sees the
traffic within minutes, and budget messages arrive about every 20 minutes even without spend, so
the kill switch reads the metrics of the last hour on each one and estimates the spend per hour.

Metric types (official list, cloud.google.com/monitoring/api/metrics_gcp, read 2026-11-13;
queried live by the kill switch since 2026-11-15):
- `firebasehosting.googleapis.com/network/sent_bytes_count` (DELTA, INT64, bytes;
  `firebase_domain`): Hosting egress, proxied Cloud Run responses included;
- `run.googleapis.com/container/network/sent_bytes_count` (DELTA, INT64, bytes;
  `cloud_run_revision`), label `kind` = internet | private | google: "Response traffic is
  classified as [google] for responses returned through Google Cloud load balancers and
  [internet] for the rest". Only `internet` is counted. A response served through Firebase
  Hosting is classified `internet` (measured live 2026-11-19: 40 requests through Hosting, all of
  their bytes under `internet`, none under `google`), so that traffic is counted twice (Hosting
  and run.app). The estimate errs high: it can trip at about 0.4-0.75 GiB per hour through
  Hosting, where the real spend (0.055-0.1 per hour) would use up a 1 EUR budget within a day;
- `run.googleapis.com/container/cpu/allocation_time` (DELTA, DOUBLE, vCPU-seconds) and
  `run.googleapis.com/container/memory/allocation_time` (DELTA, DOUBLE, GiB-seconds): what
  Cloud Run bills as instance time (sampled every 60 s, visible up to 120 s later);
- `run.googleapis.com/request_count` (DELTA, INT64).

Reading them is free at this volume: Cloud Monitoring bills read API calls by time series
returned, and the first 1 million time series returned per billing account and month are free
(cloud.google.com/monitoring/pricing, "Monitoring API calls", effective 2025-10-02, read
2026-11-13). Each query here is reduced to one series, so a budget message costs 5 series:
about 72 messages a day, 30 days, 5 series = about 11,000 series a month. The allotment is
per billing account, so other use of the account (dashboards outside the console, Grafana)
shares it; beyond it Google charges $0.50 per million series returned.

Prices are constants in the billing account's currency, assumed EUR (the budget is 1 unit of
it). Sources:
- Firebase Hosting egress beyond the free 360 MiB per day and project: 0.1347 EUR/GiB
  (billing report and the Cloud Billing Catalog price, measured 2026-11-10);
- Cloud Run egress straight to the internet: 0.094 EUR/GiB from europe-west1 and 0.108 EUR/GiB
  from us-central1 to Europe (billing report, measured 2026-11-10; no free tier applied in
  Europe). The higher one is used for every service and destination; other continents may cost
  more;
- Cloud Run request-based billing, Tier 1 list prices in USD (cloud.google.com/run/pricing,
  read 2026-11-13): $0.000024 per vCPU-second, $0.0000025 per GiB-second, $0.40 per million
  requests; used as EUR amounts, which overestimates (1 USD is worth less than 1 EUR). Tier 2
  regions cost more than this. Free tier per billing account and month: 180,000 vCPU-seconds,
  360,000 GiB-seconds, 2 million requests.
Free allowances are subtracted conservatively: only their share of one hour (360 MiB / 24 for
Hosting, the monthly free tier / 730 for Cloud Run), since the rest of the day or month may
already have used them, and other projects of the billing account share the Cloud Run free tier.
The estimate is a tripwire, not an invoice.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import ROUND_UP, Decimal
from typing import Any

from .ports import TrafficSample

GIB = Decimal(1024**3)
MIB = Decimal(1024**2)

HOSTING_PER_GIB = Decimal("0.1347")
HOSTING_FREE_BYTES_PER_DAY = 360 * MIB
RUN_EGRESS_PER_GIB = Decimal("0.108")
RUN_PER_VCPU_SECOND = Decimal("0.000024")
RUN_PER_GIB_SECOND = Decimal("0.0000025")
RUN_PER_REQUEST = Decimal("0.40") / Decimal(1_000_000)
RUN_FREE_VCPU_SECONDS = Decimal(180_000)
RUN_FREE_GIB_SECONDS = Decimal(360_000)
RUN_FREE_REQUESTS = Decimal(2_000_000)
HOURS_PER_MONTH = Decimal(730)

# The threshold never drops below this spend per hour, whatever the budget: on a tiny test
# budget (0.02) 10 % per hour would be crossed by a few page views.
MIN_THRESHOLD_PER_HOUR = Decimal("0.05")
# Look-back of each reading, and the shortest one worth judging (right after a revive).
WINDOW = timedelta(minutes=60)
MIN_WINDOW = timedelta(minutes=10)
# Cloud Run metrics become visible up to 120 s after sampling; the window ends that long ago.
# Later data is still counted: the next message reads an overlapping window.
VISIBILITY_DELAY = timedelta(minutes=2)
_PLACES = Decimal("0.0001")

# The user label of zcd's alert policies; an incident of another policy is not zcd's.
POLICY_LABEL_KEY = "zcd-purpose"
POLICY_LABEL_VALUE = "tripwire"


def _up(value: Decimal) -> Decimal:
    return value.quantize(_PLACES, rounding=ROUND_UP)


def _positive(value: Decimal) -> Decimal:
    return value if value > 0 else Decimal(0)


@dataclass(frozen=True)
class Estimate:
    """Spend per hour (`rate`, rounded up to 0.0001) and a one-line explanation."""

    rate: Decimal
    detail: str


def window(now: datetime, acked_at: datetime | None) -> tuple[datetime, datetime] | None:
    """`(start, end)` in whole minutes: the last `WINDOW` ending `VISIBILITY_DELAY` ago, starting
    no earlier than the last revive (traffic it acknowledged does not trip again). `None` when
    less than `MIN_WINDOW` remains."""
    end = (now - VISIBILITY_DELAY).replace(second=0, microsecond=0)
    start = end - WINDOW
    if acked_at is not None and acked_at > start:
        start = acked_at.replace(second=0, microsecond=0)
        if start < acked_at:
            start += timedelta(minutes=1)
    if end - start < MIN_WINDOW:
        return None
    return start, end


def estimate(sample: TrafficSample, seconds: int) -> Estimate:
    """Spend per hour if the traffic of `sample` (over `seconds`) went on."""
    per_hour = Decimal(3600) / Decimal(seconds)
    hosting_h = Decimal(sample.hosting_bytes) * per_hour
    run_egress_h = Decimal(sample.run_internet_bytes) * per_hour
    vcpu_h = sample.run_vcpu_seconds * per_hour
    gib_h = sample.run_gib_seconds * per_hour
    requests_h = Decimal(sample.run_requests) * per_hour
    rate = (
        _positive(hosting_h - HOSTING_FREE_BYTES_PER_DAY / 24) / GIB * HOSTING_PER_GIB
        + run_egress_h / GIB * RUN_EGRESS_PER_GIB
        + _positive(vcpu_h - RUN_FREE_VCPU_SECONDS / HOURS_PER_MONTH) * RUN_PER_VCPU_SECOND
        + _positive(gib_h - RUN_FREE_GIB_SECONDS / HOURS_PER_MONTH) * RUN_PER_GIB_SECOND
        + _positive(requests_h - RUN_FREE_REQUESTS / HOURS_PER_MONTH) * RUN_PER_REQUEST
    )
    rate = _up(rate)
    detail = (f"per hour: Hosting {hosting_h / GIB:.3f} GiB, run.app {run_egress_h / GIB:.3f} "
              f"GiB, {vcpu_h:.0f} vCPU-s, {gib_h:.0f} GiB-s, {requests_h:.0f} requests "
              f"(over {seconds // 60} min): about {rate} per hour")
    return Estimate(rate, detail)


def threshold(budget: Decimal, percent: int) -> Decimal:
    """Spend per hour that trips: `percent` of the budget, at least `MIN_THRESHOLD_PER_HOUR`."""
    share = budget * percent / 100 if budget > 0 else Decimal(0)
    return _up(max(share, MIN_THRESHOLD_PER_HOUR))


# ---------------------------------------------------------------------------------------------
# Alert policy incidents (Cloud Monitoring Pub/Sub notifications, schema version 1.2)
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Incident:
    """The fields of an incident notification the kill switch uses
    (cloud.google.com/monitoring/support/notification-options, "Schema structure, version
    1.2"). `zcd` = the policy carries zcd's user label; `project` = `scoping_project_id`."""

    incident_id: str
    state: str
    project: str | None
    zcd: bool
    policy: str
    summary: str


def is_incident(payload: dict[str, Any]) -> bool:
    """A Monitoring notification has an `incident` object; a budget message never does."""
    return isinstance(payload.get("incident"), dict)


def parse_incident(payload: dict[str, Any]) -> Incident:
    """`ValueError` for a notification without a usable id or state."""
    raw = payload["incident"]
    incident_id = raw.get("incident_id")
    state = raw.get("state")
    if not isinstance(incident_id, str) or not incident_id:
        raise ValueError("incident has no incident_id")
    if state not in ("open", "closed"):
        raise ValueError(f"incident state is {state!r}, not open or closed")
    labels = raw.get("policy_user_labels")
    labels = labels if isinstance(labels, dict) else {}
    project = raw.get("scoping_project_id")

    def text(key: str) -> str:
        value = raw.get(key)
        return value[:120] if isinstance(value, str) else ""

    return Incident(
        incident_id=incident_id[:100],
        state=state,
        project=project if isinstance(project, str) else None,
        zcd=labels.get(POLICY_LABEL_KEY) == POLICY_LABEL_VALUE,
        policy=text("policy_name"),
        summary=text("summary"),
    )


def incident_detail(incident: Incident) -> str:
    detail = f"alert policy {incident.policy or '?'}, incident {incident.incident_id}"
    if incident.summary:
        detail += f": {incident.summary}"
    return detail[:300]
