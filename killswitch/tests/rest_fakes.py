"""Fakes of the Google REST surface for the adapter tests. No sockets, no Google libraries.

- `FakeSession`: scripted. Routes `(method, path regex)` to queued responses (the last one
  repeats) and records every call, for exact request-shape assertions.
- `FakeGoogle`: stateful. A tiny in-memory Google (GCS objects with generations, Cloud Run
  services, Hosting sites, Compute instances, billing info, project labels) behind the same
  session interface, so the real adapters can be driven end to end by the real reconciler.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

from requests.structures import CaseInsensitiveDict

from .fakes import BILLING, OWN, PROJECT

BUCKET = "zcd-state-123456789012"
REGION = "us-central1"  # of the kill switch's own service, `OWN`


class FakeResponse:
    def __init__(self, status: int = 200, body: Any = None, *, content: bytes | None = None,
                 headers: dict[str, str] | None = None) -> None:
        self.status_code = status
        if content is None:
            content = b"" if body is None else json.dumps(body).encode()
        self.content = content
        self.headers = CaseInsensitiveDict(headers or {})


def resp(status: int = 200, body: Any = None, **kw: Any) -> FakeResponse:
    return FakeResponse(status, body, **kw)


def api_error(status: int, message: str = "boom", *, reason: str | None = None,
              status_name: str = "ERROR", legacy_reason: str | None = None) -> FakeResponse:
    """Google error body: `error.details[].reason` (ErrorInfo) and/or `error.errors[].reason`."""
    err: dict[str, Any] = {"code": status, "message": message, "status": status_name}
    if reason is not None:
        err["details"] = [{"@type": "type.googleapis.com/google.rpc.ErrorInfo",
                           "reason": reason, "domain": "googleapis.com"}]
    if legacy_reason is not None:
        err["errors"] = [{"reason": legacy_reason, "message": message, "domain": "usageLimits"}]
    return FakeResponse(status, {"error": err})


@dataclass
class Call:
    method: str
    url: str
    host: str
    path: str
    params: dict[str, str]
    json: Any
    data: Any
    headers: dict[str, str]
    timeout: Any


Responder = FakeResponse | BaseException | Callable[[Call], FakeResponse]


@dataclass
class _Route:
    method: str
    path: re.Pattern[str]
    queue: list[Responder] = field(default_factory=list)


def _call(method: str, url: str, kw: dict[str, Any]) -> Call:
    parts = urlsplit(url)
    return Call(method, url, parts.netloc, parts.path, dict(kw.get("params") or {}),
                kw.get("json"), kw.get("data"), dict(kw.get("headers") or {}), kw.get("timeout"))


class FakeSession:
    def __init__(self) -> None:
        self.calls: list[Call] = []
        self._routes: list[_Route] = []

    def on(self, method: str, path: str, *responses: Responder) -> FakeSession:
        self._routes.append(_Route(method, re.compile(path), list(responses)))
        return self

    def request(self, method: str, url: str, **kw: Any) -> FakeResponse:
        call = _call(method, url, kw)
        self.calls.append(call)
        for route in self._routes:
            if route.method == method and route.path.fullmatch(call.path) and route.queue:
                item = route.queue[0] if len(route.queue) == 1 else route.queue.pop(0)
                if isinstance(item, BaseException):
                    raise item
                return item(call) if callable(item) else item
        raise AssertionError(f"unexpected request {method} {call.path}")


# ---------------------------------------------------------------------------------------------
# Stateful fake
# ---------------------------------------------------------------------------------------------


class FakeGoogle:
    """In-memory Google. `fail(method, path_regex, status)` makes matching calls answer an
    error until `heal()`."""

    def __init__(self, *, project: str = PROJECT, own: str | None = OWN) -> None:
        """`project`: the one the kill switch guards; `own`: its own service, `None` for a guard
        that runs in another project."""
        self.project = project
        self.calls: list[Call] = []
        self.objects: dict[str, tuple[bytes, int]] = {}
        self._gen = 1000
        self.services: dict[str, dict[str, Any]] = {}
        self.releases: dict[str, list[dict[str, Any]]] = {}  # site -> newest first
        self.versions: dict[str, dict[str, Any]] = {}
        self.instances: dict[tuple[str, str], str] = {}  # (zone, name) -> status
        self.vm_labels: dict[tuple[str, str], dict[str, str]] = {}
        self.vm_fingerprints: dict[tuple[str, str], int] = {}
        # `setLabels` is accepted and its operation then fails (the labels do not change).
        self.label_operation_fails = False
        self.billing: dict[str, Any] = {"billingAccountName": BILLING, "billingEnabled": True}
        self.project_labels: dict[str, str] = {}
        self.project_etag = 1
        # Writes of the project's labels by someone else (zcd's CLI) that land between a read
        # and the next label patch: each makes that patch lose with a stale etag.
        self.concurrent_label_writes: list[dict[str, str]] = []
        # Cloud Monitoring totals by metric type (`run.googleapis.com/container/network/
        # sent_bytes_count` counts only `kind = "internet"`); a metric without traffic returns no
        # series, like Monitoring.
        self.traffic: dict[str, int | float] = {}
        self._failures: list[tuple[str, re.Pattern[str], int, str | None]] = []
        if own is not None:
            self.add_service(own, "INGRESS_TRAFFIC_INTERNAL_ONLY", {"zcd-ks-level": "0"})
        p = project
        self._routes: list[tuple[str, re.Pattern[str], Callable[..., FakeResponse]]] = [
            ("GET", re.compile(rf"/storage/v1/b/{BUCKET}/o/([^/]+)"), self._gcs_get),
            ("POST", re.compile(rf"/upload/storage/v1/b/{BUCKET}/o"), self._gcs_post),
            ("GET", re.compile(rf"/v2/projects/{p}/locations/-/services"), self._run_list),
            ("GET", re.compile(rf"/v2/(projects/{p}/locations/[^/]+/services/[^/]+)"),
             self._run_get),
            ("PATCH", re.compile(rf"/v2/(projects/{p}/locations/[^/]+/services/[^/]+)"),
             self._run_patch),
            ("GET", re.compile(rf"/v1beta1/projects/{p}/sites"), self._sites_list),
            ("GET", re.compile(r"/v1beta1/sites/([^/]+)/channels/live/releases"),
             self._release_list),
            ("POST", re.compile(r"/v1beta1/sites/([^/]+)/releases"), self._release_create),
            ("GET", re.compile(r"/v1beta1/(sites/[^/]+/versions/[^/]+)"), self._version_get),
            ("GET", re.compile(rf"/compute/v1/projects/{p}/aggregated/instances"),
             self._vm_list),
            ("POST", re.compile(rf"/compute/v1/projects/{p}/zones/([^/]+)/instances/([^/]+)/stop"),
             self._vm_stop),
            ("POST",
             re.compile(rf"/compute/v1/projects/{p}/zones/([^/]+)/instances/([^/]+)/setLabels"),
             self._vm_set_labels),
            ("GET", re.compile(rf"/compute/v1/projects/{p}/zones/([^/]+)/instances/([^/]+)"),
             self._vm_get),
            ("GET", re.compile(rf"/compute/v1/projects/{p}/zones/([^/]+)/operations/([^/]+)"),
             self._zone_operation),
            ("GET", re.compile(rf"/v1/projects/{p}/billingInfo"), self._billing_get),
            ("PUT", re.compile(rf"/v1/projects/{p}/billingInfo"), self._billing_put),
            ("GET", re.compile(rf"/v3/projects/{p}"), self._project_get),
            ("PATCH", re.compile(rf"/v3/projects/{p}"), self._project_patch),
            ("GET", re.compile(rf"/v3/projects/{p}/timeSeries"), self._time_series),
        ]

    # -- setup

    def add_service(self, name: str, ingress: str, labels: dict[str, str] | None = None) -> None:
        self.services[name] = {"name": name, "ingress": ingress, "labels": dict(labels or {}),
                               "generation": "1", "observedGeneration": "1"}

    def add_site(self, site: str, version_id: str, config: dict[str, Any]) -> None:
        version = f"sites/{site}/versions/{version_id}"
        self.versions[version] = {"name": version, "config": config, "status": "FINALIZED"}
        self.releases[site] = [{"name": f"sites/{site}/releases/1", "type": "DEPLOY",
                                "version": self.versions[version]}]

    def put_object(self, name: str, data: bytes) -> int:
        self._gen += 1
        self.objects[name] = (data, self._gen)
        return self._gen

    def fail(self, method: str, path: str, status: int, *, reason: str | None = None) -> None:
        self._failures.append((method, re.compile(path), status, reason))

    def heal(self) -> None:
        self._failures.clear()

    # -- observations

    def mutations(self) -> list[tuple[str, str]]:
        return [(c.method, c.path) for c in self.calls if c.method != "GET"]

    # -- session

    def request(self, method: str, url: str, **kw: Any) -> FakeResponse:
        call = _call(method, url, kw)
        assert call.timeout is not None, "every call needs a timeout"
        self.calls.append(call)
        for m, rx, status, reason in self._failures:
            if m == method and rx.fullmatch(call.path):
                return api_error(status, "injected failure", reason=reason)
        for m, rx, handler in self._routes:
            match = rx.fullmatch(call.path)
            if m == method and match:
                return handler(call, *match.groups())
        return api_error(404, f"no fake route for {method} {call.path}", status_name="NOT_FOUND")

    # -- GCS

    def _gcs_get(self, call: Call, encoded: str) -> FakeResponse:
        assert call.params.get("alt") == "media"
        obj = self.objects.get(unquote(encoded))
        if obj is None:
            return api_error(404, "No such object", status_name="NOT_FOUND")
        return resp(200, content=obj[0], headers={"x-goog-generation": str(obj[1])})

    def _gcs_post(self, call: Call) -> FakeResponse:
        name = call.params["name"]
        expected = int(call.params["ifGenerationMatch"])
        current = self.objects.get(name)
        if (current[1] if current else 0) != expected:
            return api_error(412, "At least one of the pre-conditions you specified did not hold.",
                             legacy_reason="conditionNotMet")
        gen = self.put_object(name, bytes(call.data))
        return resp(200, {"bucket": BUCKET, "name": name, "generation": str(gen)})

    # -- Cloud Run

    def _run_list(self, call: Call) -> FakeResponse:
        return resp(200, {"services": [dict(s) for _, s in sorted(self.services.items())]})

    def _run_get(self, call: Call, name: str) -> FakeResponse:
        svc = self.services.get(name)
        if svc is None:
            return api_error(404, f"Resource '{name}' does not exist.", status_name="NOT_FOUND")
        return resp(200, dict(svc, labels=dict(svc["labels"])))

    def _run_patch(self, call: Call, name: str) -> FakeResponse:
        svc = self.services[name]
        mask = call.params["updateMask"]
        assert set(call.json) == {mask}, f"body {call.json} sends more than updateMask={mask}"
        svc[mask] = dict(call.json[mask]) if mask == "labels" else call.json[mask]
        gen = str(int(svc["generation"]) + 1)
        svc["generation"] = svc["observedGeneration"] = gen
        region = name.split("/")[3]
        return resp(200, {"name": f"projects/{self.project}/locations/{region}/operations/op-{gen}",
                          "done": False})

    # -- Hosting

    def _sites_list(self, call: Call) -> FakeResponse:
        return resp(200, {"sites": [{"name": f"projects/{self.project}/sites/{s}"}
                                    for s in sorted(self.releases)]})

    def _release_list(self, call: Call, site: str) -> FakeResponse:
        releases = self.releases.get(site, [])
        return resp(200, {"releases": releases[:int(call.params.get("pageSize", "100"))]})

    def _release_create(self, call: Call, site: str) -> FakeResponse:
        assert "versionName" not in call.params
        assert call.json["type"] == "SITE_DISABLE" and set(call.json) <= {"type", "message"}
        release = {"name": f"sites/{site}/releases/{len(self.releases[site]) + 1}", **call.json}
        self.releases[site].insert(0, release)
        return resp(200, release)

    def _version_get(self, call: Call, version: str) -> FakeResponse:
        found = self.versions.get(version)
        return resp(200, found) if found else api_error(404, "not found")

    # -- Compute

    def _vm_body(self, zone: str, name: str) -> dict[str, Any]:
        return {"name": name, "status": self.instances[(zone, name)],
                "labels": dict(self.vm_labels.get((zone, name), {})),
                "labelFingerprint": f"fp-{self.vm_fingerprints.get((zone, name), 0)}"}

    def _vm_list(self, call: Call) -> FakeResponse:
        items: dict[str, Any] = {}
        for (zone, name) in sorted(self.instances):
            items.setdefault(f"zones/{zone}", {"instances": []})["instances"].append(
                self._vm_body(zone, name))
        return resp(200, {"items": items})

    def _vm_get(self, call: Call, zone: str, name: str) -> FakeResponse:
        if (zone, name) not in self.instances:
            return api_error(404, "not found")
        return resp(200, self._vm_body(zone, name))

    def _vm_set_labels(self, call: Call, zone: str, name: str) -> FakeResponse:
        current = f"fp-{self.vm_fingerprints.get((zone, name), 0)}"
        if call.json.get("labelFingerprint") != current:
            return api_error(412, "Labels fingerprint either invalid or resource labels have "
                                  "changed")
        if not self.label_operation_fails:
            self.vm_labels[(zone, name)] = dict(call.json["labels"])
            self.vm_fingerprints[(zone, name)] = self.vm_fingerprints.get((zone, name), 0) + 1
        return resp(200, {"name": "operation-set-labels", "status": "RUNNING"})

    def _zone_operation(self, call: Call, zone: str, name: str) -> FakeResponse:
        if not self.label_operation_fails:
            return resp(200, {"name": name, "status": "DONE"})
        return resp(200, {"name": name, "status": "DONE", "httpErrorStatusCode": 500,
                          "error": {"errors": [{"code": "INTERNAL_ERROR",
                                                "message": "labels not set"}]}})

    def _vm_stop(self, call: Call, zone: str, name: str) -> FakeResponse:
        self.instances[(zone, name)] = "TERMINATED"
        return resp(200, {"name": "operation-stop", "status": "RUNNING"})

    # -- Billing and project

    def _billing_get(self, call: Call) -> FakeResponse:
        return resp(200, dict(self.billing, name=f"projects/{self.project}/billingInfo",
                              projectId=self.project))

    def _billing_put(self, call: Call) -> FakeResponse:
        assert call.json == {"billingAccountName": ""}
        self.billing = {"billingAccountName": "", "billingEnabled": False}
        return resp(200, dict(self.billing, name=f"projects/{self.project}/billingInfo"))

    def _time_series(self, call: Call) -> FakeResponse:
        params = call.params
        assert params["aggregation.perSeriesAligner"] == "ALIGN_SUM"
        assert params["aggregation.crossSeriesReducer"] == "REDUCE_SUM"
        assert "aggregation.groupByFields" not in params  # one series per query
        metric = re.search(r'metric\.type = "([^"]+)"', params["filter"])
        assert metric is not None, params["filter"]
        if metric.group(1).endswith("network/sent_bytes_count") \
                and metric.group(1).startswith("run."):
            assert 'metric.labels.kind = "internet"' in params["filter"]
        value = self.traffic.get(metric.group(1), 0)
        if not value:
            return resp(200, {})
        typed = {"doubleValue": value} if isinstance(value, float) \
            else {"int64Value": str(value)}
        point = {"interval": {"startTime": params["interval.startTime"],
                              "endTime": params["interval.endTime"]}, "value": typed}
        return resp(200, {"timeSeries": [{"metric": {"type": metric.group(1)},
                                          "points": [point]}]})

    def _project_get(self, call: Call) -> FakeResponse:
        return resp(200, {"projectId": self.project, "name": "projects/123456789012",
                          "labels": dict(self.project_labels),
                          "etag": f"W/\"{self.project_etag}\""})

    def _project_patch(self, call: Call) -> FakeResponse:
        """Resource Manager v3 `projects.patch` with `updateMask=labels` and the etag of the
        read; the answer is a done operation without a name, as verified live."""
        assert call.params == {"updateMask": "labels"}
        assert set(call.json) == {"labels", "etag"}, call.json
        if self.concurrent_label_writes:
            self.project_labels.update(self.concurrent_label_writes.pop(0))
            self.project_etag += 1
        if call.json["etag"] != f"W/\"{self.project_etag}\"":
            return api_error(409, "the project changed", status_name="ABORTED")
        self.project_labels = dict(call.json["labels"])
        self.project_etag += 1
        return resp(200, {"done": True, "response": {"projectId": self.project}})
