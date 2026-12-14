"""In-memory fakes of every kill switch port, plus a test-side `zcd` CLI (revive, budget reset,
deploy). No network, no Google libraries.

`World` wires the fakes together and records one ordered `timeline` of every mutating call
(actor, op, target), so tests can assert ordering ("intent before action", "mirror before
enforcement") and the Hypothesis machine can assert "the kill switch never opens anything".
"""

from __future__ import annotations

import base64
import json
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any

from zcd_killswitch import state as st
from zcd_killswitch.ports import (
    RELEASE_SITE_DISABLE,
    BillingInfo,
    Instance,
    PortError,
    PreconditionFailed,
    Release,
    Service,
    StoredObject,
    TrafficSample,
)
from zcd_killswitch.reconcile import Config, Outcome, Ports, Reconciler

PROJECT = "zcd-home-4f2a1c"
OWN = f"projects/{PROJECT}/locations/us-central1/services/zcd-killswitch"
# Runtime service accounts. The kill switch may act as these three only; any
# other runtime SA (e.g. a hand-made service on the default compute SA) refuses its patches.
RUN_SA = f"zcd-run@{PROJECT}.iam.gserviceaccount.com"
PREVIEW_SA = f"zcd-run-preview@{PROJECT}.iam.gserviceaccount.com"
KS_SA = f"zcd-killswitch@{PROJECT}.iam.gserviceaccount.com"
COMPUTE_SA = "123456789012-compute@developer.gserviceaccount.com"
BILLING = "billingAccounts/000000-000000-000000"
OCT = "2026-10-01T07:00:00Z"
NOV = "2026-11-01T07:00:00Z"
DEC = "2026-12-01T08:00:00Z"


def svc(name: str, region: str = "europe-west1") -> str:
    return f"projects/{PROJECT}/locations/{region}/services/{name}"


def vm(name: str, zone: str = "us-central1-a") -> str:
    return f"projects/{PROJECT}/zones/{zone}/instances/{name}"


# The project of `World.standard()`.
EXPOSED = svc("my-blog")
PROMPT = svc("prompt-injection")
NOTES = svc("notes-api", "us-central1")  # internal-and-cloud-load-balancing
WORKER = svc("private-worker", "us-central1")  # internal already
PG = vm("pg-micro")
ALL_OPEN = {EXPOSED, PROMPT, NOTES}


def ts(text: str) -> datetime:
    return st.parse_ts(text)


# ---------------------------------------------------------------------------------------------
# Ports
# ---------------------------------------------------------------------------------------------


class FakeStore:
    def __init__(self, world: World) -> None:
        self.w = world
        self.objects: dict[str, StoredObject] = {}
        self._gen = 1000
        self.writes: list[tuple[str, int, bytes]] = []  # successful writes: name, ifGen, data
        # Called once just before the next conditional write lands (simulates a concurrent writer).
        self.before_next_write: Callable[[str], None] | None = None
        self.read_error: PortError | None = None
        self.write_error: Callable[[str, bytes], Exception | None] | None = None

    def read(self, name: str) -> StoredObject | None:
        if self.read_error is not None and name == st.STATE_OBJECT:
            raise self.read_error
        return self.objects.get(name)

    def write(self, name: str, data: bytes, *, if_generation_match: int) -> int:
        hook, self.before_next_write = self.before_next_write, None
        if hook is not None:
            hook(name)
        if self.write_error is not None:
            exc = self.write_error(name, data)
            if exc is not None:
                raise exc
        current = self.objects.get(name)
        current_gen = current.generation if current else 0
        if current_gen != if_generation_match:
            raise PreconditionFailed(f"{name}: generation {current_gen} != {if_generation_match}")
        return self.put(name, data, if_generation_match=if_generation_match)

    def put(self, name: str, data: bytes, *, if_generation_match: int | None = None) -> int:
        """Unconditional write (test setup, simulated humans)."""
        self._gen += 1
        self.objects[name] = StoredObject(data, self._gen)
        self.writes.append((name, -1 if if_generation_match is None else if_generation_match,
                            data))
        self.w.record("store", name)
        return self._gen

    def delete(self, name: str) -> None:
        self.objects.pop(name, None)

    def state(self) -> st.KillSwitchState:
        obj = self.objects[st.STATE_OBJECT]
        return st.loads(obj.data)

    def state_writes(self) -> list[st.KillSwitchState]:
        return [st.loads(d) for n, _, d in self.writes if n == st.STATE_OBJECT]


@dataclass
class SvcRec:
    ingress: str
    labels: dict[str, str] = field(default_factory=dict)
    service_account: str | None = RUN_SA  # None: Cloud Run named none (default compute SA)
    scaling: st.PriorScaling = st.PriorScaling()  # service-level
    template_min: int = 0  # template.scaling.minInstanceCount
    cpu_always: bool = False  # a container with cpuIdle false


class FakeRun:
    def __init__(self, world: World) -> None:
        self.w = world
        self.services: dict[str, SvcRec] = {}
        self.lock = threading.Lock()
        self.patch_delay = 0.0
        self.fail_patch: set[str] = set()
        self.fail_scaling: set[str] = set()
        self.on_list: Callable[[], None] | None = None
        self.list_error: PortError | None = None
        # actAs model: every `services.patch` by the kill switch needs actAs on the
        # service's runtime SA. Humans (Owner) and the CLI may act as anything.
        self.act_as: set[str] = {RUN_SA, PREVIEW_SA, KS_SA}
        self.timeouts: list[float | None] = []  # LRO caps the kill switch passed
        self.on_patch: Callable[[str], None] | None = None  # runs before every ingress patch

    def _service(self, name: str, rec: SvcRec) -> Service:
        return Service(name, rec.ingress, dict(rec.labels), rec.service_account,
                       scaling=rec.scaling, template_min_instances=rec.template_min,
                       cpu_always_allocated=rec.cpu_always)

    def list_services(self) -> list[Service]:
        if self.list_error is not None:
            raise self.list_error
        hook, self.on_list = self.on_list, None
        if hook is not None:
            hook()
        with self.lock:
            return [self._service(n, r) for n, r in sorted(self.services.items())]

    def get_service(self, name: str) -> Service:
        with self.lock:
            rec = self.services.get(name)
            if rec is None:
                raise PortError(f"404 {name}", status=404)
            return self._service(name, rec)

    def _check_act_as(self, name: str) -> None:
        account = self.services[name].service_account
        if self.w.actor == "ks" and account not in self.act_as:
            raise PortError(f"403 PERMISSION_DENIED: Permission 'iam.serviceaccounts.actAs' "
                            f"denied on service account {account}", status=403)

    def set_ingress(self, name: str, ingress: str, *, timeout: float | None = None) -> None:
        if self.w.actor == "ks":
            self.timeouts.append(timeout)
        if self.on_patch is not None:
            self.on_patch(name)
        if self.patch_delay:
            time.sleep(self.patch_delay)  # fake LRO
        if name in self.fail_patch:
            raise PortError(f"500 patch {name}", status=500)
        self._check_act_as(name)
        with self.lock:
            rec = self.services[name]
            opening = rec.ingress == st.INGRESS_INTERNAL and ingress != st.INGRESS_INTERNAL
            rec.ingress = ingress
        self.w.record("open-service" if opening else "set-ingress", name, ingress)

    def set_labels(self, name: str, labels: Mapping[str, str], *,
                   timeout: float | None = None) -> None:
        self._check_act_as(name)
        with self.lock:
            self.services[name].labels = dict(labels)
        self.w.record("set-labels", name, dict(labels))

    def set_scaling(self, name: str, scaling: st.PriorScaling, *,
                    timeout: float | None = None) -> None:
        if self.w.actor == "ks":
            self.timeouts.append(timeout)
        if name in self.fail_scaling:
            raise PortError(f"500 patch scaling {name}", status=500)
        self._check_act_as(name)
        with self.lock:
            rec = self.services[name]
            keeping = scaling.always_on() > rec.scaling.always_on()
            rec.scaling = scaling
        self.w.record("keep-instances" if keeping else "set-scaling", name, scaling)


@dataclass
class SiteRec:
    release: Release | None
    versions: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Earlier releases of the live channel, oldest first (`release` is the newest).
    history: list[Release] = field(default_factory=list)


class FakeHosting:
    def __init__(self, world: World) -> None:
        self.w = world
        self.sites: dict[str, SiteRec] = {}
        self.lock = threading.Lock()
        self.list_error: PortError | None = None
        self.release_errors: dict[str, PortError] = {}
        self.release_delay = 0.0
        self.disable_errors: dict[str, PortError] = {}
        self.history_errors: dict[str, PortError] = {}

    def list_zcd_sites(self) -> list[str]:
        if self.list_error is not None:
            raise self.list_error
        return sorted(self.sites)

    def current_release(self, site: str) -> Release | None:
        if self.release_delay:
            time.sleep(self.release_delay)
        if site in self.release_errors:
            raise self.release_errors[site]
        return self.sites[site].release

    def version_config(self, version: str) -> dict[str, Any]:
        site = version.split("/")[1]
        cfg = self.sites[site].versions.get(version)
        if cfg is None:
            raise PortError(f"404 {version}")
        return json.loads(json.dumps(cfg))

    def prior_version(self, site: str) -> str | None:
        if site in self.history_errors:
            raise self.history_errors[site]
        rec = self.sites[site]
        for rel in [rec.release, *reversed(rec.history)]:
            if rel is not None and rel.kind != RELEASE_SITE_DISABLE and rel.version:
                return rel.version
        return None

    def _set_release(self, site: str, release: Release) -> None:
        with self.lock:
            rec = self.sites[site]
            if rec.release is not None:
                rec.history.append(rec.release)
            rec.release = release

    def disable_site(self, site: str, message: str | None = None) -> None:
        if site in self.disable_errors:
            raise self.disable_errors[site]
        self._set_release(site, Release(RELEASE_SITE_DISABLE, None, message))
        self.w.record("disable-site", site, message)

    def release(self, site: str, version: str) -> None:
        self._set_release(site, Release("DEPLOY", version))
        self.w.record("open-site", site, version)


class FakeCompute:
    def __init__(self, world: World) -> None:
        self.w = world
        self.vms: dict[str, str] = {}
        self.labels: dict[str, dict[str, str]] = {}
        self.fingerprints: dict[str, int] = {}
        self.lock = threading.Lock()
        self.stop_errors: dict[str, PortError] = {}
        self.label_errors: dict[str, PortError] = {}
        # One-shot: runs between the read and the `setLabels` of `name` (someone else's change).
        self.before_set_labels: dict[str, Callable[[], None]] = {}
        # VMs whose label operation is still running when the wait ends, and every `timeout`
        # the kill switch passed.
        self.label_pending: set[str] = set()
        self.label_timeouts: list[float | None] = []

    def list_running_instances(self) -> list[str]:
        return sorted(n for n, status in self.vms.items() if status == "RUNNING")

    def _instance(self, name: str) -> Instance:
        return Instance(name, self.vms[name], dict(self.labels.get(name, {})),
                        str(self.fingerprints.get(name, 0)))

    def list_tagged_instances(self) -> list[Instance]:
        return [self._instance(n) for n in sorted(self.vms)
                if st.LABEL_KS_DEGRADED in self.labels.get(n, {})]

    def get_instance(self, name: str) -> Instance:
        return self._instance(name)

    def set_instance_labels(self, name: str, labels: dict[str, str],
                            fingerprint: str | None, *, timeout: float | None = None) -> None:
        self.label_timeouts.append(timeout)
        if name in self.label_errors:
            raise self.label_errors[name]
        if name in self.label_pending:
            raise PortError(f"{name}: operation still RUNNING after {timeout:g} s")
        hook = self.before_set_labels.pop(name, None)
        if hook is not None:
            hook()
        with self.lock:
            if fingerprint != str(self.fingerprints.get(name, 0)):
                raise PortError("412 labelFingerprint is out of date", status=412)
            self.labels[name] = dict(labels)
            self.fingerprints[name] = self.fingerprints.get(name, 0) + 1
        self.w.record("label-vm", name, dict(labels))

    def label_by_hand(self, name: str, labels: dict[str, str]) -> None:
        with self.lock:
            self.labels[name] = dict(labels)
            self.fingerprints[name] = self.fingerprints.get(name, 0) + 1

    def stop_instance(self, name: str) -> None:
        if name in self.stop_errors:
            raise self.stop_errors[name]
        with self.lock:
            self.vms[name] = "TERMINATED"
        self.w.record("stop-vm", name)

    def start_instance(self, name: str) -> None:
        with self.lock:
            self.vms[name] = "RUNNING"
        self.w.record("open-vm", name)


class FakeBilling:
    def __init__(self, world: World) -> None:
        self.w = world
        self.account: str | None = BILLING
        self.unlinks = 0
        self.on_unlink: Callable[[], None] | None = None
        self.unlink_error: PortError | None = None
        self.info_error: PortError | None = None

    def get_billing_info(self) -> BillingInfo:
        if self.info_error is not None:
            raise self.info_error
        return BillingInfo(self.account, self.account is not None)

    def unlink(self) -> None:
        if self.on_unlink is not None:
            self.on_unlink()
        if self.unlink_error is not None:
            raise self.unlink_error
        self.account = None
        self.unlinks += 1
        self.w.record("unlink-billing", PROJECT)

    def link(self, account: str) -> None:
        self.account = account
        self.w.record("open-billing", PROJECT, account)


class FakeMirror:
    def __init__(self, world: World) -> None:
        self.w = world
        self.project_labels: dict[str, str] = {}
        self.error: Exception | None = None
        self.hard_stop_error: PortError | None = None
        self.graduate_error: PortError | None = None
        self.on_set: Callable[[], None] | None = None  # one-shot, runs inside set_ks_level

    def get_ks_level(self) -> str | None:
        if self.error is not None:
            raise self.error
        return self.w.run.services[OWN].labels.get(st.LABEL_KS_LEVEL)

    def set_ks_level(self, level: int, *, timeout: float | None = None) -> None:
        if self.error is not None:
            raise self.error
        self.w.run._check_act_as(OWN)  # a label patch of the own service needs actAs too
        hook, self.on_set = self.on_set, None
        if hook is not None:
            hook()
        with self.w.run.lock:
            self.w.run.services[OWN].labels[st.LABEL_KS_LEVEL] = str(level)
        self.w.record("mirror-ks-level", OWN, level)

    def get_ks_labels(self) -> tuple[str | None, str | None]:
        if self.error is not None:
            raise self.error
        labels = self.w.run.services[OWN].labels
        return labels.get(st.LABEL_KS_LEVEL), labels.get(st.LABEL_KS_DEGRADED)

    def set_degraded(self, level: int, since: str, *, timeout: float | None = None) -> None:
        if self.error is not None:
            raise self.error
        self.w.run._check_act_as(OWN)
        with self.w.run.lock:
            labels = self.w.run.services[OWN].labels
            labels[st.LABEL_KS_LEVEL] = str(level)
            labels[st.LABEL_KS_DEGRADED] = since
        self.w.record("mirror-degraded", OWN, (level, since))

    def clear_degraded(self, since: str, *, timeout: float | None = None) -> None:
        if self.error is not None:
            raise self.error
        self.w.run._check_act_as(OWN)
        with self.w.run.lock:
            labels = self.w.run.services[OWN].labels
            if labels.get(st.LABEL_KS_DEGRADED) != since:
                return
            del labels[st.LABEL_KS_DEGRADED]
        self.w.record("mirror-degraded-cleared", OWN, since)

    def get_hard_stop(self) -> str | None:
        if self.hard_stop_error is not None:
            raise self.hard_stop_error
        return self.project_labels.get(st.LABEL_HARD_STOP)

    def get_tripwire_labels(self) -> tuple[str | None, str | None]:
        if self.hard_stop_error is not None:
            raise self.hard_stop_error
        return (self.project_labels.get(st.LABEL_TRIPWIRE),
                self.project_labels.get(st.LABEL_FAST_ALERTS))

    def get_graduate_labels(self) -> dict[str, str]:
        if self.graduate_error is not None:
            raise self.graduate_error
        keys = (st.LABEL_GRADUATE, *st.GRADUATE_MIRROR_LABELS)
        return {k: v for k, v in self.project_labels.items() if k in keys}


class FakeMetrics:
    """Cloud Monitoring totals. `sample` is what every reading returns (no traffic by default);
    `error` makes readings fail (any exception, as a broken adapter would raise); `reads`
    records each `(start, end, timeout)`; `firestore_reads` each `firestore` flag."""

    def __init__(self) -> None:
        self.sample = TrafficSample()
        self.error: PortError | None = None
        self.reads: list[tuple[datetime, datetime, float | None]] = []
        self.firestore_reads: list[bool] = []

    def traffic(self, start: datetime, end: datetime, *,
                timeout: float | None = None, firestore: bool = False) -> TrafficSample:
        self.reads.append((start, end, timeout))
        self.firestore_reads.append(firestore)
        if self.error is not None:
            raise self.error
        return self.sample


class FakeClock:
    def __init__(self, now: datetime) -> None:
        self.current = now
        self.skew = 0.0  # added to the real monotonic clock: lets a test "spend" seconds

    def now(self) -> datetime:
        return self.current

    def monotonic(self) -> float:
        return time.monotonic() + self.skew

    def advance(self, **kw: float) -> None:
        self.current = self.current + timedelta(**kw)

    def burn(self, seconds: float) -> None:
        """Pretend `seconds` of slow API calls passed (monotonic only, wall clock unchanged)."""
        self.skew += seconds


class ListLogger:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self.lock = threading.Lock()

    def event(self, action: str, result: str, *, severity: str = "INFO", **fields: object) -> None:
        with self.lock:
            self.events.append({"action": action, "result": result, "severity": severity,
                                **fields})

    def find(self, action: str, result: str | None = None) -> list[dict[str, Any]]:
        return [e for e in self.events
                if e["action"] == action and (result is None or e["result"] == result)]


# ---------------------------------------------------------------------------------------------
# World
# ---------------------------------------------------------------------------------------------


GOLDEN_SITE_CONFIG: dict[str, Any] = {
    "headers": [{"glob": "/my-blog/_astro/**",
                 "headers": {"Cache-Control": "public, max-age=31536000, immutable"}}],
    "rewrites": [
        {"glob": "/my-blog/**",
         "run": {"region": "europe-west1", "serviceId": "my-blog"}},
        {"glob": "/prompt-injection/**",
         "run": {"region": "europe-west1", "serviceId": "prompt-injection"}},
    ],
}


class World:
    """Fakes + a timeline. `standard()` builds the project used by most tests and the goldens."""

    def __init__(self, *, now: str = "2026-11-20T10:00:00Z") -> None:
        self.timeline: list[tuple[str, str, str, Any]] = []
        self.actor = "test"
        self._tl_lock = threading.Lock()
        self.store = FakeStore(self)
        self.run = FakeRun(self)
        self.hosting = FakeHosting(self)
        self.compute = FakeCompute(self)
        self.billing = FakeBilling(self)
        self.mirror = FakeMirror(self)
        self.metrics = FakeMetrics()
        self.clock = FakeClock(ts(now))
        self.logger = ListLogger()
        self.run.services[OWN] = SvcRec(st.INGRESS_INTERNAL, {st.LABEL_KS_LEVEL: "0"}, KS_SA)
        self.budget = Decimal("1")
        self._reconciler: Reconciler | None = None

    def record(self, op: str, target: str, detail: Any = None) -> None:
        with self._tl_lock:
            self.timeline.append((self.actor, op, target, detail))

    @contextmanager
    def acting_as(self, actor: str) -> Iterator[None]:
        prev, self.actor = self.actor, actor
        try:
            yield
        finally:
            self.actor = prev

    @classmethod
    def standard(cls, *, hard_stop: str = "on", with_state: bool = True,
                 now: str = "2026-11-20T10:00:00Z") -> World:
        w = cls(now=now)
        w.run.services[EXPOSED] = SvcRec(st.INGRESS_ALL)
        w.run.services[PROMPT] = SvcRec(st.INGRESS_ALL)
        w.run.services[NOTES] = SvcRec(st.INGRESS_INTERNAL_LB)
        w.run.services[WORKER] = SvcRec(st.INGRESS_INTERNAL)
        w.hosting.sites["zcd-home"] = SiteRec(
            Release("DEPLOY", "sites/zcd-home/versions/v1"),
            {"sites/zcd-home/versions/v1": GOLDEN_SITE_CONFIG},
        )
        w.compute.vms[PG] = "RUNNING"
        w.mirror.project_labels[st.LABEL_HARD_STOP] = hard_stop
        if with_state:
            w.init_state(hard_stop=hard_stop)
        return w

    def init_state(self, *, hard_stop: str = "on", tripwire: st.Tripwire | None = None) -> None:
        fresh = st.fresh_state(
            PROJECT,
            hard_stop=hard_stop,
            consented_by="owner@example.com" if hard_stop == "on" else None,
            consented_at="2026-11-07T10:00:00Z" if hard_stop == "on" else None,
        )
        fresh.tripwire = tripwire
        self.store.objects.pop(st.STATE_OBJECT, None)
        self.store.write(st.STATE_OBJECT, st.dumps(fresh), if_generation_match=0)

    def ports(self) -> Ports:
        return Ports(self.store, self.run, self.hosting, self.compute, self.billing, self.mirror,
                     self.clock, self.logger, self.metrics)

    def reconciler(self, **kw: Any) -> Reconciler:
        if self._reconciler is None or kw:
            self._reconciler = Reconciler(self.ports(), Config(PROJECT, OWN), **kw)
        return self._reconciler

    def deliver(self, body: bytes) -> Outcome:
        with self.acting_as("ks"):
            return self.reconciler().handle(body)

    def send(self, cost: str | Decimal, *, budget: str | Decimal | None = None,
             interval: str = NOV, **kw: Any) -> Outcome:
        return self.deliver(push(cost, budget=self.budget if budget is None else budget,
                                 interval=interval, publish_time=kw.pop("publish_time", None)
                                 or st.format_ts(self.clock.now()), **kw))

    def state(self) -> st.KillSwitchState:
        return self.store.state()

    # -- observations

    def open_services(self) -> set[str]:
        return {n for n, r in self.run.services.items()
                if n != OWN and r.ingress != st.INGRESS_INTERNAL}

    def open_sites(self) -> set[str]:
        return {n for n, r in self.hosting.sites.items()
                if r.release is not None and r.release.kind != RELEASE_SITE_DISABLE}

    def running_vms(self) -> set[str]:
        return {n for n, s in self.compute.vms.items() if s == "RUNNING"}

    def ks_ops(self) -> list[tuple[str, str, Any]]:
        return [(op, target, detail) for actor, op, target, detail in self.timeline
                if actor == "ks"]

    def history(self, interval: str = NOV) -> list[dict[str, Any]]:
        obj = self.store.objects.get(st.history_object_name(interval))
        return st.history_entries(obj.data) if obj else []


def gcs_down_while_unlinked(w: World, prefix: str = "") -> None:
    """Without billing, GCS answers 403 to every write (of objects under `prefix`)."""

    def err(name: str, data: bytes) -> Exception | None:
        if name.startswith(prefix) and w.billing.account is None:
            return PortError("403 billing disabled", status=403)
        return None

    w.store.write_error = err


def unlink_with_done_lost(w: World) -> None:
    """100 % with hard stop: the unlink goes through, then every GCS write fails (no billing), so
    the state keeps `unlinking` and the timestamp written before the call."""
    gcs_down_while_unlinked(w)
    w.send("1.05")
    w.store.write_error = None
    intent = w.state().intent
    assert w.billing.unlinks == 1
    assert (intent.status, intent.unlink_requested_at) == \
        (st.STATUS_UNLINKING, st.format_ts(w.clock.now()))


# ---------------------------------------------------------------------------------------------
# Messages
# ---------------------------------------------------------------------------------------------

_seq = [0]


def auto_threshold(cost: Decimal, budget: Decimal) -> Decimal | None:
    """`alertThresholdExceeded` as Google sends it: absent until crossed, then the highest crossed
    threshold of 0.5 / 1.0."""
    if budget <= 0:
        return None
    if cost >= budget:
        return Decimal("1")
    if cost * 2 >= budget:
        return Decimal("0.5")
    return None


def budget_json(cost: str | Decimal, *, budget: str | Decimal = "1", interval: str = NOV,
                threshold: str | Decimal | None | bool = True) -> dict[str, Any]:
    c, b = Decimal(str(cost)), Decimal(str(budget))
    data: dict[str, Any] = {
        "budgetDisplayName": "zcd-home",
        "costAmount": c,
        "costIntervalStart": interval,
        "budgetAmount": b,
        "budgetAmountType": "SPECIFIED_AMOUNT",
        "currencyCode": "EUR",
    }
    thr = auto_threshold(c, b) if threshold is True else threshold
    if thr is not None and thr is not False:
        data["alertThresholdExceeded"] = Decimal(str(thr))
    return data


def _dump_decimal(obj: Any) -> str:
    def enc(o: Any) -> Any:
        if isinstance(o, Decimal):
            return float(o) if o != o.to_integral_value() else int(o)
        raise TypeError(o)
    return json.dumps(obj, default=enc)


def envelope(data: dict[str, Any] | bytes, *, message_id: str | None = None,
             publish_time: str = "2026-11-20T10:00:00.000Z",
             attributes: dict[str, str] | None = None) -> bytes:
    if message_id is None:
        _seq[0] += 1
        message_id = str(30000000000000000 + _seq[0])
    raw = data if isinstance(data, bytes) else _dump_decimal(data).encode()
    return json.dumps({
        "message": {
            "attributes": attributes if attributes is not None else {
                "billingAccountId": "000000-000000-000000", "schemaVersion": "1.0"},
            "data": base64.b64encode(raw).decode(),
            "messageId": message_id,
            "publishTime": publish_time,
        },
        "subscription": f"projects/{PROJECT}/subscriptions/zcd-ks-budget-push",
    }).encode()


def incident_json(state: str = "open", *, project: str = PROJECT, zcd: bool = True,
                  incident_id: str = "0.nq3vz1fsv7p") -> dict[str, Any]:
    """A Cloud Monitoring incident notification (schema version 1.2) of zcd's alert policy."""
    labels = {"zcd-purpose": "tripwire"} if zcd else {"team": "web"}
    return {
        "version": "1.2",
        "incident": {
            "incident_id": incident_id,
            "scoping_project_id": project,
            "scoping_project_number": 123456789012,
            "url": f"https://console.cloud.google.com/monitoring/alerting/incidents/"
                   f"{incident_id}?project={project}",
            "started_at": 1795168020,
            "ended_at": None if state == "open" else 1795171620,
            "state": state,
            "summary": "Hosting egress rate for zcd-home is above the threshold",
            "resource": {"type": "firebase_domain", "labels": {"project_id": project}},
            "metric": {"type": "firebasehosting.googleapis.com/network/sent_bytes_count",
                       "displayName": "Bytes sent"},
            "policy_name": "zcd traffic tripwire",
            "policy_user_labels": labels,
            "condition_name": "Hosting egress",
            "threshold_value": "8333",
            "observed_value": "91234",
        },
    }


def incident_push(state: str = "open", *, project: str = PROJECT, zcd: bool = True,
                  incident_id: str = "0.nq3vz1fsv7p", message_id: str | None = None,
                  publish_time: str = "2026-11-20T10:07:30.000Z") -> bytes:
    """Push envelope of an incident notification; Monitoring sets no budget attributes."""
    return envelope(incident_json(state, project=project, zcd=zcd, incident_id=incident_id),
                    message_id=message_id, publish_time=publish_time, attributes={})


def push(cost: str | Decimal, *, budget: str | Decimal = "1", interval: str = NOV,
         threshold: str | Decimal | None | bool = True, message_id: str | None = None,
         publish_time: str | None = None, attributes: dict[str, str] | None = None) -> bytes:
    return envelope(budget_json(cost, budget=budget, interval=interval, threshold=threshold),
                    message_id=message_id,
                    publish_time=publish_time or "2026-11-20T10:00:00.000Z",
                    attributes=attributes)


# ---------------------------------------------------------------------------------------------
# Test-side `zcd` CLI (the real one is Rust). Writes state exactly like the real revive.
# ---------------------------------------------------------------------------------------------


class ReviveRefused(Exception):
    """The test-side revive refuses before writing anything, like the Rust plan."""


def prior_ack(state: st.KillSwitchState) -> st.Ack | None:
    """The ack an earlier revive wrote for the interval the state is in now: its
    `acked_through_interval` is `last_interval_seen` (both set, compared as instants)."""
    ack, current = state.ack, state.last_interval_seen
    if ack is None or ack.acked_through_interval is None or current is None:
        return None
    return ack if st.parse_ts(ack.acked_through_interval) == st.parse_ts(current) else None


def merge_ack(old: st.Ack | None, new: st.Ack) -> st.Ack:
    """A second revive in the SAME acknowledged interval never weakens the ack.
    `tripped_level` and every `cost_at_ack` value keep the maximum of both acks (keys only in the
    old ack stay). `mode` and `raised_at` come from the new revive; `budget_amount` too, except
    raise → raise keeps the larger amount (a lower one is refused earlier, `Cli.revive_begin`).
    Without this, 100 % → revive → relative 50 % → revive would write `tripped_level=50` and
    turn the hard 100 % threshold absolute again: the same spend would unlink once more.
    Exception: raise → rearm keeps the new ack's `tripped_level` (the trip level
    now). A raised ack's `tripped_level` plays no part in `level()` (thresholds start over from
    the raised budget), so inheriting it would make the hard 100 % relative to the acked spend
    instead of absolute at 1.0·B of the raised budget. Accepted cost: a late message that still
    carries the budget from before the raise can then unlink again without new spend.
    Same rule as the Rust revive (`history.rs` `prior_ack`, `keep_prior_costs`, `revive.rs`
    `acked_level`)."""
    if old is None or old.acked_through_interval is None or new.acked_through_interval is None \
            or st.parse_ts(old.acked_through_interval) != st.parse_ts(new.acked_through_interval):
        return new
    costs = dict(new.cost_at_ack)
    by_time = {st.parse_ts(k): k for k in costs}
    for key, value in old.cost_at_ack.items():
        same = by_time.get(st.parse_ts(key))
        if same is None:
            costs[key] = value
        else:
            costs[same] = max(costs[same], value)
    if not (old.mode == st.MODE_RAISE_BUDGET and new.mode == st.MODE_REARM):
        new.tripped_level = max(old.tripped_level, new.tripped_level)
    new.cost_at_ack = costs
    if new.mode == st.MODE_RAISE_BUDGET and old.mode == st.MODE_RAISE_BUDGET \
            and old.budget_amount is not None and new.budget_amount is not None:
        new.budget_amount = max(old.budget_amount, new.budget_amount)
    return new


@dataclass(frozen=True)
class _Entry:
    """A history line as the Rust revive reads it (`history.rs` `entries`)."""

    interval: datetime
    cost: Decimal
    budget: Decimal | None
    level: int | None
    test: bool


def _entries(raw: list[dict[str, Any]]) -> list[_Entry]:
    out = []
    for e in raw:
        try:
            interval = st.parse_ts(e["interval"])
            cost = st.parse_money(e["cost"])
        except (KeyError, ValueError, TypeError):  # StateCorrupt is a ValueError
            continue
        try:
            budget: Decimal | None = st.parse_money(e.get("budget"))
        except ValueError:
            budget = None
        level = e.get("level")
        out.append(_Entry(interval, cost, budget,
                          level if type(level) is int and 0 <= level <= 255 else None,
                          e.get("test") is True))
    return out


def _positive(amount: Decimal | None) -> Decimal | None:
    return amount if amount is not None and amount > 0 else None


def trip_threshold(level: int, budget: Decimal, ack: st.Ack | None, interval: str) -> Decimal:
    """Lowest spend of `interval` at which the kill switch reaches `level` with `budget`, under
    the ack in effect before the trip (mirrors `reconcile.level`; Rust `trip_threshold`)."""
    share = budget * level / 100
    if ack is None:
        return share
    target = st.parse_ts(interval)
    acked = ack.acked_through_interval is not None and \
        target <= st.parse_ts(ack.acked_through_interval)
    base = next((v for k, v in ack.cost_at_ack.items() if st.parse_ts(k) == target), None)
    if not acked or base is None:
        return share
    if ack.mode == st.MODE_REARM and (
            ack.tripped_level == 100 or (ack.tripped_level == 50 and level == 50)):
        return base + share  # re-armed thresholds are relative; after 50 % the 100 % is not
    if ack.mode == st.MODE_RAISE_BUDGET:
        return max(share, base)
    return share


def ack_costs(state: st.KillSwitchState, current_history: list[dict[str, Any]],
              previous_history: list[dict[str, Any]], api_budget: Decimal | None
              ) -> dict[str, Decimal]:
    """`ack.cost_at_ack` as revive step 2 writes it: highest history spend of the current interval
    (`0` without a record) and of the previous billing month (if any), plus the cost floor
    (Rust `history.rs` `history_costs`): if the trip happened in the current
    interval and no record of it reaches the trip threshold (a real record judged by its own
    budget; a `zcd killswitch test` record at the trip level or higher disables the floor), the
    current interval gets `max(history, threshold)`. The threshold's budget: the Budgets API
    amount before any raise, else the newest record's budget, else a raised ack's amount, else
    1. Without the floor a lost history record would let the same spend trip again."""
    current = state.last_interval_seen
    if current is None:
        return {}
    costs: dict[str, Decimal] = {}
    cur_cost = st.max_cost(current_history, current)
    costs[current] = cur_cost if cur_cost is not None else Decimal(0)
    previous = st.previous_interval_start(current)
    prev_cost = st.max_cost(previous_history, previous)
    if prev_cost is not None:
        costs[previous] = prev_cost
    level, ack = state.trip_level, state.ack
    target = st.parse_ts(current)
    if level == 0 or state.trip_interval is None or st.parse_ts(state.trip_interval) != target:
        return costs
    if state.tripped_by_tripwire():
        # The traffic tripwire tripped, not a spend threshold: no floor (it would push the next
        # 50 % stop of the interval up to 1.0·B). Rust `history.rs` `floor_candidate`.
        return costs
    records = [e for e in _entries(current_history) if e.interval == target]
    if any(e.test and e.level is not None and e.level >= level for e in records):
        return costs
    if any(not e.test and (b := _positive(e.budget)) is not None
           and e.cost >= trip_threshold(level, b, ack, current) for e in records):
        return costs
    raised = ack.budget_amount if ack is not None and ack.mode == st.MODE_RAISE_BUDGET else None
    budget = (_positive(api_budget)
              or next((b for e in reversed(records) if (b := _positive(e.budget))), None)
              or _positive(raised) or Decimal(1))
    threshold = trip_threshold(level, budget, ack, current)
    if any(not e.test and _positive(e.budget) is None and e.cost >= threshold for e in records):
        return costs
    costs[current] = threshold if cur_cost is None else max(cur_cost, threshold)
    return costs


class Cli:
    def __init__(self, world: World) -> None:
        self.w = world

    def _cas(self, mutate: Callable[[st.KillSwitchState], None]) -> st.KillSwitchState:
        for _ in range(10):
            obj = self.w.store.objects[st.STATE_OBJECT]
            current = st.loads(obj.data)
            mutate(current)
            try:
                self.w.store.write(st.STATE_OBJECT, st.dumps(current),
                                   if_generation_match=obj.generation)
                return current
            except PreconditionFailed:
                continue
        raise AssertionError("CLI CAS never succeeded")

    def episode_vms(self) -> list[str]:
        """VMs the current degraded episode stopped and labelled."""
        episode = self.w.run.services[OWN].labels.get(st.LABEL_KS_DEGRADED)
        return sorted(n for n, labels in self.w.compute.labels.items()
                      if episode is not None and labels.get(st.LABEL_KS_DEGRADED) == episode
                      and labels.get(st.LABEL_PREV_STATUS) == st.PREV_STATUS_RUNNING)

    def episode_items(self) -> tuple[dict[str, str], dict[str, st.PriorScaling],
                                     dict[str, st.SiteIntent]]:
        """What the current degraded episode closed on labels only (Rust `episode_items`):
        services tagged with the kill switch's `zcd-ks-degraded` value, sites whose
        `SITE_DISABLE` release names it (VMs: `episode_vms`)."""
        episode = self.w.run.services[OWN].labels.get(st.LABEL_KS_DEGRADED)
        services: dict[str, str] = {}
        scaling: dict[str, st.PriorScaling] = {}
        sites: dict[str, st.SiteIntent] = {}
        if episode is None:
            return services, scaling, sites
        for name, rec in self.w.run.services.items():
            if name == OWN or rec.labels.get(st.LABEL_KS_DEGRADED) != episode:
                continue
            prior = st.decode_ingress_label(rec.labels.get(st.LABEL_PREV_INGRESS))
            if rec.ingress == st.INGRESS_INTERNAL and prior is not None:
                services[name] = prior
            prior_scaling = st.decode_scaling_label(rec.labels.get(st.LABEL_PREV_SCALING))
            if rec.scaling.always_on() == 0 and prior_scaling is not None:
                scaling[name] = prior_scaling
        for site, rec in self.w.hosting.sites.items():
            rel = rec.release
            if rel is not None and rel.kind == RELEASE_SITE_DISABLE \
                    and rel.message == st.degraded_release_message(episode):
                sites[site] = st.SiteIntent(self.w.hosting.prior_version(site), None)
        return services, scaling, sites

    def unrecorded(self) -> list[str]:
        """Items of the episode the state does not record (the Rust plan refuses on them)."""
        s = self.w.store.state()
        known: set[str] = set()
        for record in (s.intent, s.restore_pending):
            if record is not None:
                known |= set(record.services) | set(record.scaling) | set(record.sites) \
                    | set(record.vms)
        services, scaling, sites = self.episode_items()
        return sorted({*services, *scaling, *sites, *self.episode_vms()} - known)

    def repair_from_labels(self) -> None:
        """`zcd doctor --repair-state` while `zcd-ks-degraded` is set (Rust
        `repair_from_labels`): a state at 0 gets the trip the labels show; a recorded trip gets
        the episode's items it lacks. Recorded values win."""
        labels = self.w.run.services[OWN].labels
        if st.LABEL_KS_DEGRADED not in labels:
            return
        mirror = st.decode_level_label(labels.get(st.LABEL_KS_LEVEL)) or 50
        services, scaling, sites = self.episode_items()
        vms = self.episode_vms()
        now = st.format_ts(self.w.clock.now())

        def mutate(x: st.KillSwitchState) -> None:
            if x.trip_level == 0 and x.restore_pending is None:
                x.trip_level = max(mirror, 50)
                x.tripped_at = now
                x.trip_interval = x.last_interval_seen
                x.trip_key = (st.trip_key(x.last_interval_seen, x.trip_level)
                              if x.last_interval_seen else None)
                x.intent = st.Intent()
            # A recorded trip, or an interrupted revive (`--resume` restores from it).
            record = x.intent if x.trip_level > 0 else x.restore_pending
            if record is None:
                return
            for name, prior in services.items():
                record.services.setdefault(name, prior)
            for name, prior_scaling in scaling.items():
                record.scaling.setdefault(name, prior_scaling)
            for site, site_intent in sites.items():
                record.sites.setdefault(site, site_intent)
            for vm in vms:
                if vm not in record.vms:
                    record.vms.append(vm)

        with self.w.acting_as("repair"):
            self._cas(mutate)

    def revive_begin(self, *, mode: str = st.MODE_REARM, amount: str | None = None) -> None:
        """Revive steps 1–2 (+ the Budgets API raise for `--raise-budget`). Refused, like the
        Rust plan, while the degraded episode closed something the state does not record."""
        with self.w.acting_as("revive"):
            s = self.w.store.state()
            episode = self.w.run.services[OWN].labels.get(st.LABEL_KS_DEGRADED)
            if episode is not None and (
                    self.unrecorded() or (s.trip_level == 0 and s.restore_pending is None)):
                raise ReviveRefused("closed while the state refused writes: run "
                                    "`zcd doctor --repair-state` first")
            prior = prior_ack(s)
            if mode == st.MODE_RAISE_BUDGET and prior is not None \
                    and prior.mode == st.MODE_RAISE_BUDGET and prior.budget_amount is not None:
                assert amount is not None
                if Decimal(amount) < prior.budget_amount:
                    raise ReviveRefused(f"--raise-budget {amount} is lower than the amount "
                                        f"{prior.budget_amount} already raised in this interval")
            if self.w.billing.account is None:
                recorded = s.intent.billing_account if s.intent else None
                self.w.billing.link(recorded or BILLING)
            api_budget = self.w.budget  # the zcd budget before any raise (cost floor)
            raised_at = None
            if mode == st.MODE_RAISE_BUDGET:
                assert amount is not None
                self.w.budget = Decimal(amount)  # Budgets API first
                raised_at = st.format_ts(self.w.clock.now())
            now_costs = self.ack_costs(s, api_budget)

            def mutate(x: st.KillSwitchState) -> None:
                ack = st.Ack(
                    mode=mode,
                    acked_through_interval=x.last_interval_seen,
                    tripped_level=x.trip_level,
                    cost_at_ack=dict(now_costs),
                    budget_amount=Decimal(amount) if mode == st.MODE_RAISE_BUDGET and amount
                    else None,
                    raised_at=raised_at,
                )
                x.ack = merge_ack(x.ack, ack)
                # The tripwire counts only traffic after this revive (Rust
                # `acknowledge_tripwire`).
                x.tripwire = x.tripwire or st.Tripwire()
                x.tripwire.acked_at = st.format_ts(self.w.clock.now())
                x.trip_level = 0
                if x.intent is not None:
                    i = x.intent
                    x.restore_pending = st.RestorePending(
                        billing_account=i.billing_account, services=dict(i.services),
                        sites=dict(i.sites), vms=list(i.vms), status=i.status,
                        unlink_requested_at=i.unlink_requested_at, scaling=dict(i.scaling),
                        restored=st.Restored())
                x.intent = None

            self._cas(mutate)
            self.w.mirror.set_ks_level(0)
            with self.w.run.lock:
                self.w.run.services[OWN].labels.pop(st.LABEL_KS_DEGRADED, None)

    def ack_costs(self, s: st.KillSwitchState, api_budget: Decimal | None) -> dict[str, Decimal]:
        current = s.last_interval_seen
        if current is None:
            return {}
        previous = st.previous_interval_start(current)
        return ack_costs(s, self.w.history(current), self.w.history(previous), api_budget)

    def current_cost(self) -> Decimal:
        """Spend of the current interval the next ack would hold (history, floor and the prior
        ack of the same interval): what `--raise-budget` is checked against."""
        s = self.w.store.state()
        if s.last_interval_seen is None:
            return Decimal(0)
        ack = merge_ack(prior_ack(s), st.Ack(acked_through_interval=s.last_interval_seen,
                                             cost_at_ack=self.ack_costs(s, self.w.budget)))
        return ack.cost_at_ack.get(s.last_interval_seen, Decimal(0))

    def pending_items(self) -> list[tuple[str, str]]:
        s = self.w.store.state()
        rp = s.restore_pending
        if rp is None:
            return []
        items = [("services", n) for n in sorted({*rp.services, *rp.scaling})
                 if n not in rp.restored.services]
        items += [("sites", n) for n in sorted(rp.sites) if n not in rp.restored.sites]
        items += [("vms", n) for n in sorted(rp.vms) if n not in rp.restored.vms]
        return items

    def restore_next(self) -> bool:
        """Revive step 3 for one item: idempotent, marked with a CAS write."""
        items = self.pending_items()
        if not items:
            return False
        kind, name = items[0]
        with self.w.acting_as("revive"):
            rp = self.w.store.state().restore_pending
            assert rp is not None
            if kind == "services":
                rec = self.w.run.services.get(name)
                prior_scaling = rp.scaling.get(name)
                if rec is not None and prior_scaling is not None \
                        and rec.scaling.always_on() == 0:
                    self.w.run.set_scaling(name, prior_scaling)
                if rec is not None and rec.ingress == st.INGRESS_INTERNAL \
                        and name in rp.services:
                    self.w.run.set_ingress(name, rp.services[name])
            elif kind == "sites":
                site = self.w.hosting.sites.get(name)
                prior = rp.sites[name].prior_version
                if site is not None and site.release is not None and \
                        site.release.kind == RELEASE_SITE_DISABLE and prior:
                    self.w.hosting.release(name, prior)
            else:
                if self.w.compute.vms.get(name) == "TERMINATED":
                    self.w.compute.start_instance(name)

            def mark(x: st.KillSwitchState) -> None:
                if x.restore_pending is not None:
                    getattr(x.restore_pending.restored, kind).append(name)

            self._cas(mark)
        return True

    def revive_finish(self) -> None:
        """Revive step 5: archive, clear restore_pending, drop the `zcd-prev-ingress` and
        `zcd-prev-scaling` mirrors (and the episode tag), except on a service tagged by any
        degraded episode that this revive did not restore: there they may be the only record."""
        with self.w.acting_as("revive"):
            s = self.w.store.state()
            restored = set(s.restore_pending.restored.services) if s.restore_pending else set()
            started = set(s.restore_pending.restored.vms) if s.restore_pending else set()
            if s.restore_pending is not None:
                stamp = self.w.clock.now().strftime("%Y%m%dT%H%M%SZ")
                self.w.store.put(f"{st.TRIPS_PREFIX}{stamp}.json", st.dumps(s))

            def clear(x: st.KillSwitchState) -> None:
                x.restore_pending = None

            self._cas(clear)
            for name, rec in list(self.w.run.services.items()):
                if st.LABEL_KS_DEGRADED in rec.labels and name not in restored:
                    continue
                mirrors = {st.LABEL_PREV_INGRESS, st.LABEL_PREV_SCALING,
                           st.LABEL_KS_DEGRADED} & set(rec.labels)
                if name != OWN and mirrors:
                    labels = {k: v for k, v in rec.labels.items() if k not in mirrors}
                    self.w.run.set_labels(name, labels)
            # A VM's tag goes once the revive started it; another tagged VM keeps its labels.
            for vm in started:
                labels = self.w.compute.labels.get(vm, {})
                if st.LABEL_KS_DEGRADED in labels:
                    self.w.compute.label_by_hand(vm, {
                        k: v for k, v in labels.items()
                        if k not in (st.LABEL_KS_DEGRADED, st.LABEL_PREV_STATUS)})

    def revive(self, *, mode: str = st.MODE_REARM, amount: str | None = None) -> None:
        self.revive_begin(mode=mode, amount=amount)
        while self.restore_next():
            pass
        self.revive_finish()

    def budget_reset(self) -> None:
        """Repeated `zcd init` after `--raise-budget`: budget back to 1, ack.mode=rearm (CAS),
        budget_amount and raised_at cleared."""
        with self.w.acting_as("init"):
            self.w.budget = Decimal("1")

            def mutate(x: st.KillSwitchState) -> None:
                if x.ack is not None:
                    x.ack.mode = st.MODE_REARM
                    x.ack.budget_amount = None
                    x.ack.raised_at = None

            self._cas(mutate)

    def deploy(self, name: str, region: str = "europe-west1", *,
               service_account: str | None = RUN_SA) -> str:
        """`zcd deploy` of a new service (it never touches ingress of an existing one). Another
        `service_account` models a service made by hand outside zcd."""
        with self.w.acting_as("deploy"):
            full = svc(name, region)
            with self.w.run.lock:
                self.w.run.services[full] = SvcRec(st.INGRESS_ALL, service_account=service_account)
            self.w.record("open-service", full, "create")
            return full

    def open_manually(self, name: str) -> None:
        with self.w.acting_as("human"):
            self.w.run.set_ingress(name, st.INGRESS_ALL)
