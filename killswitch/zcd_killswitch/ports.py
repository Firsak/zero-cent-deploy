"""Ports of the kill switch core.

Every outside effect goes through one of these `typing.Protocol`s. The REST adapters (google-auth +
requests, in `actions.py`) implement them; tests use in-memory fakes. Nothing here
imports Google libraries, so `reconcile` and `state` stay pure and unit-testable offline.

Error contract shared by all ports:
- `PreconditionFailed`: a conditional object write lost a race (GCS 412). The reconciler re-reads
  state and recomputes; it never re-applies a stale decision.
- `PortError`: anything else (5xx, 403, timeouts). The reconciler logs it and keeps going with the
  other closing actions. A transient error makes it answer non-2xx so Pub/Sub redelivers the
  message. Only a refusal for good is logged as an ALERT instead, because redelivering would only
  repeat it: HTTP 404 (gone), or 400/403 on a service whose runtime SA is not zcd's
  (no actAs on it). Every other 400/403 counts as transient (see `reconcile`).
"""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import IO, Protocol, runtime_checkable

from .state import PriorScaling

# HTTP statuses of a refusal (bad request, permission, gone). Whether a refusal is for good also
# depends on the target: the reconciler decides.
PERMANENT_STATUSES = frozenset({400, 403, 404})


class PortError(Exception):
    """A call to an outside system failed (transient or permanent). `status` is the HTTP status
    when the failure came from an API answer, `None` otherwise (timeouts, transport errors)."""

    def __init__(self, *args: object, status: int | None = None) -> None:
        super().__init__(*args)
        self.status = status

    @property
    def permanent(self) -> bool:
        """The API refused the call (HTTP 400/403/404); a timeout or 5xx is never a refusal."""
        return self.status in PERMANENT_STATUSES


class PreconditionFailed(PortError):
    """`ifGenerationMatch` did not match (HTTP 412): somebody else wrote the object first."""


# ---------------------------------------------------------------------------------------------
# Object store (GCS bucket `zcd-state-<projnum>`)
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class StoredObject:
    """Raw object bytes plus the generation they were read at (the CAS token)."""

    data: bytes
    generation: int


@runtime_checkable
class ObjectStore(Protocol):
    """GCS objects with generations. Every write is conditional (only `ifGenerationMatch`)."""

    def read(self, name: str) -> StoredObject | None:
        """Returns the object, or `None` if it does not exist (404). Other failures: `PortError`."""
        ...

    def write(self, name: str, data: bytes, *, if_generation_match: int) -> int:
        """Writes `data` and returns the new generation.

        `if_generation_match=0` means "create only". A mismatch raises `PreconditionFailed`.
        """
        ...


# ---------------------------------------------------------------------------------------------
# Cloud Run
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Service:
    """A Cloud Run service as the kill switch sees it.

    `name` is the full resource name `projects/<p>/locations/<region>/services/<id>`: the kill
    switch compares its own identity against it (built from `K_SERVICE` + region), never a label.
    `ingress` is the Cloud Run v2 enum string (`INGRESS_TRAFFIC_ALL`, ...).
    `service_account` is the runtime service account (`template.serviceAccount`), `None` when the
    API did not say (Cloud Run then runs it as the default compute SA). Tells a refusal for good
    (a runtime SA that is not zcd's, no actAs on it) from a transient one.
    `scaling` is the service-level scaling (`Service.scaling`; the default when the API left it
    out): instances it keeps run, and are billed, whatever the traffic.
    `template_min_instances` (`template.scaling.minInstanceCount`) and `cpu_always_allocated`
    (`resources.cpuIdle` false on a container) are what the kill switch cannot change without a
    new revision: it only reports them.
    """

    name: str
    ingress: str
    labels: Mapping[str, str] = field(default_factory=dict)
    service_account: str | None = None
    scaling: PriorScaling = PriorScaling()
    template_min_instances: int = 0
    cpu_always_allocated: bool = False


@runtime_checkable
class RunPort(Protocol):
    def list_services(self) -> list[Service]:
        """All services of the project in every region (`locations/-`)."""
        ...

    def get_service(self, name: str) -> Service: ...

    def set_ingress(self, name: str, ingress: str, *, timeout: float | None = None) -> None:
        """`services.patch` with `updateMask=ingress` only; waits for the LRO (~3–5 s), at most
        `timeout` seconds when given (the rest of the per-message deadline)."""
        ...

    def set_labels(self, name: str, labels: Mapping[str, str], *,
                   timeout: float | None = None) -> None:
        """`services.patch` with `updateMask=labels`. Replaces the WHOLE map: callers pass the
        merged result of a fresh read. `timeout` caps the LRO wait like `set_ingress`."""
        ...

    def set_scaling(self, name: str, scaling: PriorScaling, *,
                    timeout: float | None = None) -> None:
        """`services.patch` with `updateMask=scaling` only (service-level scaling; no new
        revision). `timeout` caps the LRO wait like `set_ingress`."""
        ...


# ---------------------------------------------------------------------------------------------
# Firebase Hosting
# ---------------------------------------------------------------------------------------------

RELEASE_SITE_DISABLE = "SITE_DISABLE"


@dataclass(frozen=True)
class Release:
    """Current release of a site. `kind` is the Hosting enum (`DEPLOY`, `ROLLBACK`, `SITE_DISABLE`);
    `version` is `sites/<site>/versions/<id>`, `None` for `SITE_DISABLE`; `message` is the
    release's description, if any."""

    kind: str
    version: str | None
    message: str | None = None


@runtime_checkable
class HostingPort(Protocol):
    def list_zcd_sites(self) -> list[str]:
        """Site ids managed by zcd, e.g. `zcd-home`: every Hosting site of the zcd host project
        (zcd does not label sites; see `actions.FirebaseHosting`)."""
        ...

    def current_release(self, site: str) -> Release | None:
        """Latest release, `None` if the site was never released."""
        ...

    def version_config(self, version: str) -> dict[str, object]:
        """Full Hosting config (rewrites, headers, ...) of a version, kept in the intent."""
        ...

    def prior_version(self, site: str) -> str | None:
        """The version a disabled site served before: the newest release of the live channel
        that names a version (`SITE_DISABLE` releases name none). `None` when there is none.
        Lets the intent record a site the kill switch disabled without writing its state."""
        ...

    def disable_site(self, site: str, message: str | None = None) -> None:
        """Creates a `SITE_DISABLE` release, with `message` as its description if given."""
        ...


# ---------------------------------------------------------------------------------------------
# Compute Engine
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Instance:
    """A VM: full name `projects/<p>/zones/<z>/instances/<i>`, status (`RUNNING`, `TERMINATED`,
    ...), labels and their `labelFingerprint` (`instances.setLabels` needs the current one)."""

    name: str
    status: str
    labels: dict[str, str]
    label_fingerprint: str | None


@runtime_checkable
class ComputePort(Protocol):
    def list_running_instances(self) -> list[str]:
        """Full names `projects/<p>/zones/<z>/instances/<i>` of RUNNING instances."""
        ...

    def list_tagged_instances(self) -> list[Instance]:
        """Instances of any status that carry `zcd-ks-degraded`."""
        ...

    def get_instance(self, name: str) -> Instance: ...

    def set_instance_labels(self, name: str, labels: dict[str, str],
                            fingerprint: str | None, *, timeout: float | None = None) -> None:
        """`instances.setLabels` with the whole map and the fingerprint read with it, awaited
        for at most `timeout` seconds; a label change since that read fails with status 412. An
        operation that fails or is still running at the end raises too."""
        ...

    def stop_instance(self, name: str) -> None: ...


# ---------------------------------------------------------------------------------------------
# Cloud Billing
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class BillingInfo:
    """`projects.getBillingInfo`: `account` is `billingAccounts/<id>` or `None` when unlinked."""

    account: str | None
    enabled: bool


@runtime_checkable
class BillingPort(Protocol):
    def get_billing_info(self) -> BillingInfo: ...

    def unlink(self) -> None:
        """`updateBillingInfo` with an empty account. Irreversible for the kill switch: only the
        human `zcd revive` re-links."""
        ...


# ---------------------------------------------------------------------------------------------
# Mirrors
# ---------------------------------------------------------------------------------------------


@runtime_checkable
class MirrorPort(Protocol):
    """Label mirrors that are not per-service: `zcd-ks-level` on the kill switch's own
    service (CI reads it; for the guard of a graduated app, which runs in another project, a
    label of the guarded project with `zcd-ks-degraded`), `zcd-hard-stop`, `zcd-tripwire`,
    `zcd-fast-alerts` and a graduated app's `zcd-graduate` and ceiling mirrors on the project.
    Read when rebuilding state."""

    def get_ks_level(self) -> str | None:
        """Raw `zcd-ks-level` value on the own service, `None` if absent."""
        ...

    def set_ks_level(self, level: int, *, timeout: float | None = None) -> None:
        """Read-modify-write of the own service's labels; `timeout` caps the LRO wait."""
        ...

    def get_ks_labels(self) -> tuple[str | None, str | None]:
        """Raw `zcd-ks-level` and `zcd-ks-degraded` values on the own service (one read)."""
        ...

    def set_degraded(self, level: int, since: str, *, timeout: float | None = None) -> None:
        """One read-modify-write of the own service's labels setting `zcd-ks-level=<level>` and
        `zcd-ks-degraded=<since>` together; `timeout` caps the LRO wait."""
        ...

    def clear_degraded(self, since: str, *, timeout: float | None = None) -> None:
        """Removes `zcd-ks-degraded` from the own service if it still holds `since` (one
        read-modify-write); `timeout` caps the LRO wait."""
        ...

    def get_hard_stop(self) -> str | None:
        """Raw `zcd-hard-stop` value on the project, `None` if absent."""
        ...

    def get_tripwire_labels(self) -> tuple[str | None, str | None]:
        """Raw `zcd-tripwire` and `zcd-fast-alerts` values on the project (`None` if absent)."""
        ...

    def get_graduate_labels(self) -> dict[str, str]:
        """`zcd-graduate` and the `zcd-grad-*` ceiling mirrors on the project, those present."""
        ...


# ---------------------------------------------------------------------------------------------
# Cloud Monitoring (traffic tripwire)
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class TrafficSample:
    """Project totals over one window: Hosting egress bytes, Cloud Run bytes sent to the
    internet, vCPU-seconds, GiB-seconds and requests of every Cloud Run revision, and the
    Firestore document reads, writes and deletes."""

    hosting_bytes: int = 0
    run_internet_bytes: int = 0
    run_vcpu_seconds: Decimal = Decimal(0)
    run_gib_seconds: Decimal = Decimal(0)
    run_requests: int = 0
    firestore_reads: int = 0
    firestore_writes: int = 0
    firestore_deletes: int = 0


@runtime_checkable
class MetricsPort(Protocol):
    def traffic(self, start: datetime, end: datetime, *,
                timeout: float | None = None, firestore: bool = False) -> TrafficSample:
        """Totals over `[start, end)`; `PortError` when any metric cannot be read. `timeout`
        caps the whole read. The Firestore operations are read only with `firestore` (a
        graduated app); otherwise they are 0."""
        ...


# ---------------------------------------------------------------------------------------------
# Clock and logger
# ---------------------------------------------------------------------------------------------


@runtime_checkable
class Clock(Protocol):
    def now(self) -> datetime:
        """Timezone-aware UTC wall clock."""
        ...

    def monotonic(self) -> float:
        """Seconds for latency measurement."""
        ...


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)

    def monotonic(self) -> float:
        return time.monotonic()


@runtime_checkable
class Logger(Protocol):
    def event(self, action: str, result: str, *, severity: str = "INFO", **fields: object) -> None:
        """One structured record. Fields used across the code: `trip_key`, `latency_ms`,
        `message_id`, `level`, `trip_level`, `target`, `error`."""
        ...


class JsonLogger:
    """Writes one JSON object per line (Cloud Logging structured logging picks up `severity` and
    `message`). Values that are not JSON-native are rendered with `str()`: logging never raises."""

    def __init__(self, stream: IO[str] | None = None) -> None:
        self._stream = stream if stream is not None else sys.stdout

    def event(self, action: str, result: str, *, severity: str = "INFO", **fields: object) -> None:
        record: dict[str, object] = {
            "severity": severity,
            "message": f"{action}: {result}",
            "action": action,
            "result": result,
        }
        record.update(fields)
        try:
            line = json.dumps(record, default=str, sort_keys=True)
        except (TypeError, ValueError):  # pragma: no cover - circular or non-str-keyed values
            line = json.dumps({"severity": "ERROR", "message": "unloggable record"})
        self._stream.write(line + "\n")
        self._stream.flush()
