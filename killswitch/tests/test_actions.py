"""REST adapters (`actions.py`) against a scripted session: request shapes, pagination, error
mapping and retry policy. No sockets (`--disable-socket`)."""

from __future__ import annotations

import pytest
import requests

from zcd_killswitch import actions
from zcd_killswitch import state as st
from zcd_killswitch.ports import (
    RELEASE_SITE_DISABLE,
    BillingPort,
    ComputePort,
    HostingPort,
    Instance,
    MirrorPort,
    ObjectStore,
    PortError,
    PreconditionFailed,
    Release,
    RunPort,
)

from .fakes import ListLogger, svc
from .rest_fakes import (
    BUCKET,
    OWN,
    PROJECT,
    FakeResponse,
    FakeSession,
    api_error,
    resp,
)

SVC = svc("my-blog")
SVC_PATH = f"/v2/{SVC}"
OWN_PATH = f"/v2/{OWN}"
STATE_PATH = f"/storage/v1/b/{BUCKET}/o/killswitch%2Fstate.json"
UPLOAD_PATH = f"/upload/storage/v1/b/{BUCKET}/o"


class Sleeps(list[float]):
    def __call__(self, seconds: float) -> None:
        self.append(seconds)


class Ticker:
    """Fake monotonic clock that advances on every sleep."""

    def __init__(self) -> None:
        self.now = 0.0

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def session() -> FakeSession:
    return FakeSession()


@pytest.fixture
def sleeps() -> Sleeps:
    return Sleeps()


@pytest.fixture
def http(session: FakeSession, sleeps: Sleeps) -> actions.HttpClient:
    return actions.HttpClient(session, sleep=sleeps)


# ---------------------------------------------------------------------------------------------
# HttpClient: timeouts, retries, error mapping
# ---------------------------------------------------------------------------------------------


def test_every_call_carries_a_timeout(session: FakeSession, http: actions.HttpClient) -> None:
    """Reads wait at most 15 s, writes 30 s."""
    session.on("GET", "/x", resp(200, {}))
    session.on("PATCH", "/x", resp(200, {}))
    http.json("GET", "https://example.invalid/x")
    http.json("PATCH", "https://example.invalid/x")
    assert session.calls[0].timeout == actions.GET_TIMEOUT == (5.0, 15.0)
    assert session.calls[1].timeout == actions.TIMEOUT == (5.0, 30.0)


def test_get_is_retried_on_5xx_then_succeeds(session: FakeSession, http: actions.HttpClient,
                                             sleeps: Sleeps) -> None:
    session.on("GET", "/x", api_error(503), api_error(500), resp(200, {"ok": True}))
    assert http.json("GET", "https://example.invalid/x") == {"ok": True}
    assert len(session.calls) == 3
    assert len(sleeps) == 2 and all(0 < s <= actions.MAX_BACKOFF_S for s in sleeps)


def test_retries_are_bounded(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("GET", "/x", api_error(503))
    with pytest.raises(actions.ApiError) as err:
        http.json("GET", "https://example.invalid/x")
    assert err.value.status == 503
    assert len(session.calls) == actions.TRIES


def test_post_is_not_retried_on_5xx(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("POST", "/x", api_error(503), resp(200, {}))
    with pytest.raises(actions.ApiError):
        http.json("POST", "https://example.invalid/x", json={})
    assert len(session.calls) == 1


def test_post_is_retried_on_429_with_retry_after(session: FakeSession, http: actions.HttpClient,
                                                 sleeps: Sleeps) -> None:
    session.on("POST", "/x", resp(429, {"error": {"message": "slow down"}},
                                  headers={"Retry-After": "2"}), resp(200, {"ok": 1}))
    assert http.json("POST", "https://example.invalid/x", json={}) == {"ok": 1}
    assert sleeps == [2.0]


def test_post_read_timeout_is_not_retried(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("POST", "/x", requests.exceptions.ReadTimeout("read"), resp(200, {}))
    with pytest.raises(PortError, match="ReadTimeout"):
        http.json("POST", "https://example.invalid/x")
    assert len(session.calls) == 1


def test_connect_timeout_is_retried_even_for_post(session: FakeSession,
                                                  http: actions.HttpClient) -> None:
    session.on("POST", "/x", requests.exceptions.ConnectTimeout("connect"), resp(200, {"a": 1}))
    assert http.json("POST", "https://example.invalid/x") == {"a": 1}


def test_get_connection_error_is_retried(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("GET", "/x", requests.exceptions.ConnectionError("reset"), resp(200, {"a": 1}))
    assert http.json("GET", "https://example.invalid/x") == {"a": 1}


def test_credential_refresh_errors_become_port_errors(session: FakeSession,
                                                      http: actions.HttpClient) -> None:
    from google.auth import exceptions as auth_exceptions

    session.on("GET", "/x", auth_exceptions.RefreshError("metadata down"))
    with pytest.raises(PortError, match="credentials"):
        http.json("GET", "https://example.invalid/x")
    assert len(session.calls) == actions.TRIES
    session.on("GET", "/y", auth_exceptions.DefaultCredentialsError("none"))
    with pytest.raises(PortError, match="credentials"):
        http.json("GET", "https://example.invalid/y")


def test_service_disabled_reason_is_parsed(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("GET", "/x", api_error(403, "API has not been used", reason="SERVICE_DISABLED",
                                      status_name="PERMISSION_DENIED"))
    with pytest.raises(actions.ApiError) as err:
        http.json("GET", "https://example.invalid/x")
    assert err.value.service_disabled
    assert err.value.reasons == ("SERVICE_DISABLED", "PERMISSION_DENIED")
    assert "HTTP 403 SERVICE_DISABLED" in str(err.value)


def test_non_json_error_and_bodies(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("GET", "/x", resp(502, content=b"<html>bad gateway</html>"))
    with pytest.raises(actions.ApiError, match="bad gateway"):
        http.json("GET", "https://example.invalid/x")
    session.on("GET", "/y", resp(200, content=b"not json"))
    with pytest.raises(PortError, match="not JSON"):
        http.json("GET", "https://example.invalid/y")
    session.on("GET", "/z", resp(200, content=b"[1]"))
    with pytest.raises(PortError, match="not a JSON object"):
        http.json("GET", "https://example.invalid/z")
    session.on("GET", "/e", resp(200))
    assert http.json("GET", "https://example.invalid/e") == {}


def test_pagination_is_bounded(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("GET", "/x", resp(200, {"nextPageToken": "again"}))
    with pytest.raises(PortError, match="pages"):
        list(http.pages("https://example.invalid/x", {}))
    assert len(session.calls) == actions.MAX_PAGES


# ---------------------------------------------------------------------------------------------
# GCS
# ---------------------------------------------------------------------------------------------


def test_gcs_read_returns_bytes_and_generation(session: FakeSession,
                                               http: actions.HttpClient) -> None:
    session.on("GET", STATE_PATH, resp(200, content=b'{"a": 1}\n',
                                       headers={"x-goog-generation": "1712"}))
    obj = actions.GcsStore(http, BUCKET).read(st.STATE_OBJECT)
    assert obj is not None and obj.data == b'{"a": 1}\n' and obj.generation == 1712
    assert session.calls[0].params == {"alt": "media"}


def test_gcs_read_404_is_missing(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("GET", STATE_PATH, api_error(404, "No such object"))
    assert actions.GcsStore(http, BUCKET).read(st.STATE_OBJECT) is None


def test_gcs_read_errors(session: FakeSession, http: actions.HttpClient) -> None:
    store = actions.GcsStore(http, BUCKET)
    session.on("GET", STATE_PATH, api_error(403, "forbidden"))
    with pytest.raises(PortError, match="403"):
        store.read(st.STATE_OBJECT)
    session.on("GET", r"/storage/v1/b/.*/o/other", resp(200, content=b"x"))
    with pytest.raises(PortError, match="x-goog-generation"):
        store.read("other")


def test_gcs_write_is_a_conditional_media_upload(session: FakeSession,
                                                 http: actions.HttpClient) -> None:
    session.on("POST", UPLOAD_PATH, resp(200, {"generation": "1713"}))
    gen = actions.GcsStore(http, BUCKET).write(st.STATE_OBJECT, b"{}\n", if_generation_match=0)
    assert gen == 1713
    call = session.calls[0]
    assert call.params == {"uploadType": "media", "name": st.STATE_OBJECT,
                           "ifGenerationMatch": "0"}
    assert call.data == b"{}\n"
    assert call.headers["Content-Type"] == "application/json"


def test_gcs_write_412_is_precondition_failed(session: FakeSession,
                                              http: actions.HttpClient) -> None:
    session.on("POST", UPLOAD_PATH, api_error(412, "pre-conditions", legacy_reason="conditionNotMet"))
    with pytest.raises(PreconditionFailed):
        actions.GcsStore(http, BUCKET).write("history/2026-11.jsonl", b"x",
                                             if_generation_match=5)
    assert session.calls[0].headers["Content-Type"] == "application/x-ndjson"
    assert len(session.calls) == 1


def test_gcs_conditional_write_is_retried_on_5xx(session: FakeSession,
                                                 http: actions.HttpClient) -> None:
    session.on("POST", UPLOAD_PATH, api_error(503), resp(200, {"generation": "9"}))
    assert actions.GcsStore(http, BUCKET).write("rejected/x.bin", b"x", if_generation_match=3) == 9
    assert session.calls[0].headers["Content-Type"] == "application/octet-stream"


def test_gcs_write_other_errors(session: FakeSession, http: actions.HttpClient) -> None:
    store = actions.GcsStore(http, BUCKET)
    session.on("POST", UPLOAD_PATH, api_error(403, "denied"))
    with pytest.raises(PortError, match="403"):
        store.write("a", b"x", if_generation_match=1)
    fresh = FakeSession().on("POST", UPLOAD_PATH, resp(200, {"name": "a"}))
    with pytest.raises(PortError, match="no generation"):
        actions.GcsStore(actions.HttpClient(fresh), BUCKET).write("a", b"x", if_generation_match=1)


def test_gcs_rejects_bad_bucket(http: actions.HttpClient) -> None:
    with pytest.raises(PortError):
        actions.GcsStore(http, "../evil")


# ---------------------------------------------------------------------------------------------
# Cloud Run
# ---------------------------------------------------------------------------------------------


def run_port(http: actions.HttpClient, ticker: Ticker | None = None,
             logger: ListLogger | None = None) -> actions.CloudRun:
    t = ticker or Ticker()
    return actions.CloudRun(http, PROJECT, sleep=t.sleep, monotonic=t, logger=logger)


def test_list_services_uses_all_locations_and_paginates(session: FakeSession,
                                                        http: actions.HttpClient) -> None:
    other = svc("zcd-killswitch", "europe-west1")
    session.on("GET", f"/v2/projects/{PROJECT}/locations/-/services",
               resp(200, {"services": [{"name": SVC, "ingress": "INGRESS_TRAFFIC_ALL",
                                        "labels": {"zcd-project": "my-blog"}}],
                          "nextPageToken": "p2"}),
               resp(200, {"services": [{"name": OWN, "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"},
                                       {"name": other}]}))
    services = run_port(http).list_services()
    assert [s.name for s in services] == [SVC, OWN, other]
    assert services[0].labels == {"zcd-project": "my-blog"}
    assert services[1].ingress == st.INGRESS_INTERNAL
    assert services[2].ingress == st.INGRESS_ALL  # unspecified = Cloud Run default (open)
    assert session.calls[0].params == {"pageSize": "100"}
    assert session.calls[1].params == {"pageSize": "100", "pageToken": "p2"}


def _list_path(region: str) -> str:
    return f"/v2/projects/{PROJECT}/locations/{region}/services"


def test_list_services_closed_regions_are_one_warning_each(session: FakeSession,
                                                           http: actions.HttpClient) -> None:
    logger = ListLogger()
    session.on("GET", f"/v2/projects/{PROJECT}/locations/-/services",
               resp(200, {"services": [{"name": SVC, "ingress": "INGRESS_TRAFFIC_ALL"}],
                          "unreachable": ["us-east7", "me-central2", "us-east7"]}))
    for region in ("us-east7", "me-central2"):
        session.on("GET", _list_path(region),
                   api_error(403, "location not allowed", reason="LOCATION_POLICY_VIOLATED",
                             status_name="PERMISSION_DENIED"))
    assert len(run_port(http, logger=logger).list_services()) == 1
    notes = logger.find("list-services", "region not open to this project")
    assert [(n["severity"], n["target"]) for n in notes] == [("WARNING", "us-east7"),
                                                             ("WARNING", "me-central2")]
    assert not logger.find("list-services", "unreachable")


def test_list_services_includes_services_of_an_unreachable_region(
        session: FakeSession, http: actions.HttpClient) -> None:
    hidden = svc("hidden", "asia-east1")
    session.on("GET", f"/v2/projects/{PROJECT}/locations/-/services",
               resp(200, {"services": [{"name": SVC}], "unreachable": ["asia-east1"]}))
    session.on("GET", _list_path("asia-east1"),
               resp(200, {"services": [{"name": hidden, "ingress": "INGRESS_TRAFFIC_ALL"}]}))
    assert [s.name for s in run_port(http).list_services()] == [SVC, hidden]


def test_list_services_keeps_pages_read_before_a_region_fails(
        session: FakeSession, http: actions.HttpClient) -> None:
    logger = ListLogger()
    first = svc("first", "asia-east1")
    session.on("GET", f"/v2/projects/{PROJECT}/locations/-/services",
               resp(200, {"services": [{"name": SVC}], "unreachable": ["asia-east1"]}))
    session.on("GET", _list_path("asia-east1"),
               resp(200, {"services": [{"name": first}], "nextPageToken": "p2"}),
               api_error(403, "denied", reason="SOMETHING_ELSE", status_name="PERMISSION_DENIED"))
    assert [s.name for s in run_port(http, logger=logger).list_services()] == [SVC, first]
    assert logger.find("list-services", "unreachable")[0]["severity"] == "ERROR"


@pytest.mark.parametrize("answer", [
    api_error(403, "denied", reason="SOMETHING_ELSE", status_name="PERMISSION_DENIED"),
    api_error(404, "missing"),
])
def test_list_services_other_region_failures_stay_errors(
        session: FakeSession, http: actions.HttpClient, answer: FakeResponse) -> None:
    logger = ListLogger()
    session.on("GET", f"/v2/projects/{PROJECT}/locations/-/services",
               resp(200, {"services": [{"name": SVC}], "unreachable": ["asia-east1"]}))
    session.on("GET", _list_path("asia-east1"), answer)
    assert [s.name for s in run_port(http, logger=logger).list_services()] == [SVC]
    note = logger.find("list-services", "unreachable")[0]
    assert (note["severity"], note["target"]) == ("ERROR", "asia-east1")


def test_list_services_survives_a_bad_region_name(session: FakeSession,
                                                  http: actions.HttpClient) -> None:
    logger = ListLogger()
    session.on("GET", f"/v2/projects/{PROJECT}/locations/-/services",
               resp(200, {"services": [{"name": SVC}], "unreachable": ["../x"]}))
    assert [s.name for s in run_port(http, logger=logger).list_services()] == [SVC]
    assert logger.find("list-services", "unreachable")[0]["severity"] == "ERROR"
    assert len(session.calls) == 1


def test_list_services_rejects_nameless_service(session: FakeSession,
                                                http: actions.HttpClient) -> None:
    session.on("GET", f"/v2/projects/{PROJECT}/locations/-/services",
               resp(200, {"services": [{"ingress": "INGRESS_TRAFFIC_ALL"}]}))
    with pytest.raises(PortError, match="without a name"):
        run_port(http).list_services()


def test_get_service_404_is_a_port_error(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("GET", SVC_PATH, api_error(404, "does not exist", status_name="NOT_FOUND"))
    with pytest.raises(actions.ApiError) as err:
        run_port(http).get_service(SVC)
    assert err.value.status == 404


def test_set_ingress_patches_only_ingress_and_waits(session: FakeSession,
                                                    http: actions.HttpClient) -> None:
    ticker = Ticker()
    session.on("PATCH", SVC_PATH, resp(200, {"name": "op", "done": False}))
    session.on("GET", SVC_PATH,
               resp(200, {"name": SVC, "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
                          "reconciling": True, "generation": "4", "observedGeneration": "3"}),
               resp(200, {"name": SVC, "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
                          "generation": "4", "observedGeneration": "4"}))
    run_port(http, ticker).set_ingress(SVC, st.INGRESS_INTERNAL)
    patch = session.calls[0]
    assert (patch.method, patch.path) == ("PATCH", SVC_PATH)
    assert patch.params == {"updateMask": "ingress"}
    assert patch.json == {"ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"}
    assert [c.method for c in session.calls] == ["PATCH", "GET", "GET"]
    assert ticker.now == 2 * actions.LRO_POLL_S


def test_set_ingress_done_operation_needs_no_poll(session: FakeSession,
                                                  http: actions.HttpClient) -> None:
    session.on("PATCH", SVC_PATH, resp(200, {"name": "op", "done": True, "response": {}}))
    run_port(http).set_ingress(SVC, st.INGRESS_INTERNAL)
    assert len(session.calls) == 1


def test_set_ingress_failed_operation(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("PATCH", SVC_PATH, resp(200, {"done": True, "error": {"code": 9,
                                                                     "message": "conflict"}}))
    with pytest.raises(PortError, match="conflict"):
        run_port(http).set_ingress(SVC, st.INGRESS_INTERNAL)


def test_set_ingress_times_out_when_ingress_never_changes(session: FakeSession,
                                                          http: actions.HttpClient) -> None:
    ticker = Ticker()
    session.on("PATCH", SVC_PATH, resp(200, {"done": False}))
    session.on("GET", SVC_PATH, resp(200, {"name": SVC, "ingress": "INGRESS_TRAFFIC_ALL"}))
    with pytest.raises(PortError, match="ingress is 'INGRESS_TRAFFIC_ALL'"):
        run_port(http, ticker).set_ingress(SVC, st.INGRESS_INTERNAL)
    assert ticker.now >= actions.LRO_TIMEOUT_S


def test_set_ingress_wait_is_capped_by_the_callers_deadline(session: FakeSession,
                                                           http: actions.HttpClient) -> None:
    """The reconciler passes the rest of its per-message deadline."""
    ticker = Ticker()
    session.on("PATCH", SVC_PATH, resp(200, {"done": False}))
    session.on("GET", SVC_PATH, resp(200, {"name": SVC, "ingress": "INGRESS_TRAFFIC_ALL"}))
    with pytest.raises(PortError, match="after 4 s"):
        run_port(http, ticker).set_ingress(SVC, st.INGRESS_INTERNAL, timeout=4.0)
    assert 4.0 <= ticker.now < actions.LRO_TIMEOUT_S
    ticker.now = 0.0
    with pytest.raises(PortError, match="after 0 s"):
        run_port(http, ticker).set_ingress(SVC, st.INGRESS_INTERNAL, timeout=-1.0)  # spent
    assert ticker.now == actions.LRO_POLL_S
    ticker.now = 0.0
    with pytest.raises(PortError, match=f"after {actions.LRO_TIMEOUT_S:g} s"):
        run_port(http, ticker).set_ingress(SVC, st.INGRESS_INTERNAL, timeout=1000.0)


def test_service_runtime_account_is_parsed(session: FakeSession,
                                           http: actions.HttpClient) -> None:
    session.on("GET", SVC_PATH, resp(200, {
        "name": SVC, "ingress": "INGRESS_TRAFFIC_ALL",
        "template": {"serviceAccount": "123-compute@developer.gserviceaccount.com"}}))
    assert run_port(http).get_service(SVC).service_account == \
        "123-compute@developer.gserviceaccount.com"
    session.on("GET", OWN_PATH, resp(200, {"name": OWN, "template": {"serviceAccount": ""}}))
    assert run_port(http).get_service(OWN).service_account is None


@pytest.mark.parametrize(("status", "permanent"), [
    (400, True), (403, True), (404, True), (409, False), (429, False), (500, False),
    (503, False),
])
def test_api_errors_know_whether_they_are_permanent(session: FakeSession,
                                                    http: actions.HttpClient, status: int,
                                                    permanent: bool) -> None:
    """A refused closing action is an ALERT, a transient one is redelivered."""
    session.on("POST", "/x", api_error(status))
    with pytest.raises(actions.ApiError) as err:
        http.json("POST", "https://example.invalid/x")
    assert (err.value.status, err.value.permanent) == (status, permanent)
    assert not PortError("timeout").permanent and PortError("x").status is None


def test_set_ingress_times_out_while_reconciling(session: FakeSession,
                                                 http: actions.HttpClient) -> None:
    session.on("PATCH", SVC_PATH, resp(200, {"done": False}))
    session.on("GET", SVC_PATH, resp(200, {"name": SVC, "reconciling": True}))
    with pytest.raises(PortError, match="still reconciling"):
        run_port(http).set_ingress(SVC, st.INGRESS_INTERNAL)


def test_set_labels_sends_the_whole_map(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("PATCH", SVC_PATH, resp(200, {"done": False}))
    session.on("GET", SVC_PATH, resp(200, {"name": SVC, "labels": {"a": "1", "b": "2"},
                                           "generation": "2", "observedGeneration": "2"}))
    run_port(http).set_labels(SVC, {"a": "1", "b": "2"})
    assert session.calls[0].params == {"updateMask": "labels"}
    assert session.calls[0].json == {"labels": {"a": "1", "b": "2"}}


def test_patch_is_retried_on_5xx(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("PATCH", SVC_PATH, api_error(503), resp(200, {"done": True}))
    run_port(http).set_ingress(SVC, st.INGRESS_INTERNAL)
    assert [c.method for c in session.calls] == ["PATCH", "PATCH"]


@pytest.mark.parametrize("name", [
    "projects/other-project/locations/europe-west1/services/svc",
    "projects/zcd-home-4f2a1c/locations/europe-west1/services/../../x",
    "projects/zcd-home-4f2a1c/locations/europe-west1/services/svc?updateMask=template",
    "https://evil.example/v2/projects/zcd-home-4f2a1c/locations/r/services/s",
    "",
])
def test_foreign_or_malformed_service_names_never_reach_the_network(
        session: FakeSession, http: actions.HttpClient, name: str) -> None:
    run = run_port(http)
    for call in (lambda: run.get_service(name), lambda: run.set_ingress(name, st.INGRESS_INTERNAL),
                 lambda: run.set_labels(name, {})):
        with pytest.raises(PortError, match="refusing"):
            call()
    assert session.calls == []


# ---------------------------------------------------------------------------------------------
# Firebase Hosting
# ---------------------------------------------------------------------------------------------

SITES_PATH = f"/v1beta1/projects/{PROJECT}/sites"
LIVE_PATH = "/v1beta1/sites/zcd-home/channels/live/releases"
CONFIG = {"rewrites": [{"glob": "/a/**", "run": {"serviceId": "a", "region": "europe-west1"}}]}


def test_list_sites_paginates(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("GET", SITES_PATH,
               resp(200, {"sites": [{"name": f"projects/{PROJECT}/sites/zcd-home"}],
                          "nextPageToken": "t"}),
               resp(200, {"sites": [{"name": f"projects/{PROJECT}/sites/{PROJECT}",
                                     "type": "DEFAULT_SITE"}]}))
    hosting = actions.FirebaseHosting(http, PROJECT)
    assert hosting.list_zcd_sites() == sorted([PROJECT, "zcd-home"])
    assert session.calls[1].params == {"pageSize": "100", "pageToken": "t"}


@pytest.mark.parametrize("error", [
    api_error(403, "not used", reason="SERVICE_DISABLED", status_name="PERMISSION_DENIED"),
    api_error(404, "not found", status_name="NOT_FOUND"),
])
def test_list_sites_without_hosting_is_empty_and_logged_once(session: FakeSession,
                                                             http: actions.HttpClient,
                                                             error: FakeResponse) -> None:
    logger = ListLogger()
    session.on("GET", SITES_PATH, error)
    hosting = actions.FirebaseHosting(http, PROJECT, logger=logger)
    assert hosting.list_zcd_sites() == []
    assert hosting.list_zcd_sites() == []
    assert len(logger.find("list-sites", "no-hosting")) == 1


def test_list_sites_other_errors_propagate(session: FakeSession, http: actions.HttpClient) -> None:
    session.on("GET", SITES_PATH, api_error(403, "denied", status_name="PERMISSION_DENIED"))
    with pytest.raises(actions.ApiError):
        actions.FirebaseHosting(http, PROJECT).list_zcd_sites()


def test_current_release_reads_the_live_channel_and_caches_config(
        session: FakeSession, http: actions.HttpClient) -> None:
    version = "sites/zcd-home/versions/v1"
    session.on("GET", LIVE_PATH, resp(200, {"releases": [
        {"type": "DEPLOY", "version": {"name": version, "config": CONFIG}}],
        "nextPageToken": "ignored"}))
    hosting = actions.FirebaseHosting(http, PROJECT)
    assert hosting.current_release("zcd-home") == Release("DEPLOY", version)
    assert session.calls[0].params == {"pageSize": "1"}
    config = hosting.version_config(version)
    assert config == CONFIG
    config["rewrites"] = []  # callers get a copy
    assert hosting.version_config(version) == CONFIG
    assert len(session.calls) == 1  # served from the release, no versions.get


def test_current_release_kinds(session: FakeSession, http: actions.HttpClient) -> None:
    hosting = actions.FirebaseHosting(http, PROJECT)
    session.on("GET", LIVE_PATH, resp(200, {"releases": [{"type": "SITE_DISABLE"}]}))
    assert hosting.current_release("zcd-home") == Release(RELEASE_SITE_DISABLE, None)
    session.on("GET", "/v1beta1/sites/never/channels/live/releases", resp(200, {}))
    assert hosting.current_release("never") is None
    session.on("GET", "/v1beta1/sites/odd/channels/live/releases",
               resp(200, {"releases": [{"version": {}}]}))
    assert hosting.current_release("odd") == Release("TYPE_UNSPECIFIED", None)


def test_version_config_fetches_uncached_versions(session: FakeSession,
                                                  http: actions.HttpClient) -> None:
    session.on("GET", "/v1beta1/sites/zcd-home/versions/v0",
               resp(200, {"name": "sites/zcd-home/versions/v0", "config": CONFIG}))
    hosting = actions.FirebaseHosting(http, PROJECT)
    assert hosting.version_config("sites/zcd-home/versions/v0") == CONFIG
    assert hosting.version_config("sites/zcd-home/versions/v0") == CONFIG
    assert len(session.calls) == 1
    with pytest.raises(PortError, match="refusing"):
        hosting.version_config("sites/zcd-home/versions/../../projects/x")


def test_prior_version_skips_site_disable_releases_and_caches_config(
        session: FakeSession, http: actions.HttpClient) -> None:
    version = "sites/zcd-home/versions/v1"
    session.on("GET", LIVE_PATH, resp(200, {"releases": [
        {"type": "SITE_DISABLE"},
        {"type": "DEPLOY", "version": {"name": "sites/other/versions/x"}},
        {"type": "DEPLOY", "version": {"name": version, "config": CONFIG}}]}))
    hosting = actions.FirebaseHosting(http, PROJECT)
    assert hosting.prior_version("zcd-home") == version
    assert session.calls[0].params == {"pageSize": "10"}
    assert hosting.version_config(version) == CONFIG
    assert len(session.calls) == 1  # config served from the release


def test_prior_version_reads_further_pages_and_may_find_none(
        session: FakeSession, http: actions.HttpClient) -> None:
    session.on("GET", LIVE_PATH,
               resp(200, {"releases": [{"type": "SITE_DISABLE"}], "nextPageToken": "p2"}),
               resp(200, {"releases": [{"type": "ROLLBACK",
                                        "version": {"name": "sites/zcd-home/versions/v0"}}]}))
    hosting = actions.FirebaseHosting(http, PROJECT)
    assert hosting.prior_version("zcd-home") == "sites/zcd-home/versions/v0"
    assert session.calls[1].params == {"pageSize": "10", "pageToken": "p2"}
    session.on("GET", "/v1beta1/sites/never/channels/live/releases", resp(200, {}))
    assert hosting.prior_version("never") is None
    with pytest.raises(PortError, match="refusing"):
        hosting.prior_version("../x")


def test_disable_site_posts_site_disable_without_version(session: FakeSession,
                                                         http: actions.HttpClient) -> None:
    session.on("POST", "/v1beta1/sites/zcd-home/releases", resp(200, {"type": "SITE_DISABLE"}))
    actions.FirebaseHosting(http, PROJECT).disable_site("zcd-home")
    call = session.calls[0]
    assert call.json == {"type": "SITE_DISABLE"}
    assert call.params == {}


def test_disable_site_is_not_retried_on_5xx(session: FakeSession,
                                            http: actions.HttpClient) -> None:
    session.on("POST", "/v1beta1/sites/zcd-home/releases", api_error(500))
    with pytest.raises(actions.ApiError):
        actions.FirebaseHosting(http, PROJECT).disable_site("zcd-home")
    assert len(session.calls) == 1


# ---------------------------------------------------------------------------------------------
# Compute Engine
# ---------------------------------------------------------------------------------------------

VMS_PATH = f"/compute/v1/projects/{PROJECT}/aggregated/instances"


def test_list_running_instances(session: FakeSession, http: actions.HttpClient) -> None:
    logger = ListLogger()
    session.on("GET", VMS_PATH,
               resp(200, {"items": {
                   "zones/us-central1-a": {"instances": [
                       {"name": "pg-micro", "status": "RUNNING"},
                       {"name": "old", "status": "TERMINATED"}]},
                   "zones/europe-west1-b": {"warning": {"code": "NO_RESULTS_ON_PAGE"}}},
                   "nextPageToken": "n"}),
               resp(200, {"items": {"zones/europe-west1-b": {"instances": [
                   {"name": "cache", "status": "RUNNING"}]}},
                   "unreachables": ["zones/asia-east1-a"]}))
    compute = actions.ComputeEngine(http, PROJECT, logger=logger)
    assert compute.list_running_instances() == [
        f"projects/{PROJECT}/zones/europe-west1-b/instances/cache",
        f"projects/{PROJECT}/zones/us-central1-a/instances/pg-micro",
    ]
    assert session.calls[0].params == {"filter": 'status = "RUNNING"', "maxResults": "500",
                                       "returnPartialSuccess": "true"}
    assert session.calls[1].params["pageToken"] == "n"
    assert logger.find("list-instances", "unreachable")


def test_tagged_instances_and_set_labels_with_the_fingerprint(
        session: FakeSession, http: actions.HttpClient) -> None:
    tag = {"zcd-ks-degraded": "20261120t100000z", "zcd-prev-status": "running"}
    session.on("GET", VMS_PATH, resp(200, {"items": {"zones/us-central1-a": {"instances": [
        {"name": "pg-micro", "status": "TERMINATED", "labels": tag, "labelFingerprint": "a"},
        {"name": "other", "status": "TERMINATED"}]}}}))
    ticker = Ticker()
    compute = actions.ComputeEngine(http, PROJECT, sleep=ticker.sleep, monotonic=ticker)
    name = f"projects/{PROJECT}/zones/us-central1-a/instances/pg-micro"
    assert compute.list_tagged_instances() == [Instance(name, "TERMINATED", tag, "a")]
    assert "filter" not in session.calls[0].params
    path = f"/compute/v1/{name}"
    session.on("GET", path, resp(200, {"name": "pg-micro", "status": "RUNNING",
                                        "labelFingerprint": "b"}))
    assert compute.get_instance(name) == Instance(name, "RUNNING", {}, "b")
    # The zonal operation is polled until DONE before the call returns.
    session.on("POST", f"{path}/setLabels", resp(200, {"name": "op-1", "status": "RUNNING"}),
               resp(412, {"error": {"code": 412, "message": "fingerprint changed"}}),
               resp(400, {"error": {"code": 400, "message": "Invalid fingerprint.",
                                    "errors": [{"reason": "conditionNotMet"}]}}),
               resp(400, {"error": {"code": 400, "message": "Invalid value for field."}}))
    op_path = f"/compute/v1/projects/{PROJECT}/zones/us-central1-a/operations/op-1"
    session.on("GET", op_path, resp(200, {"name": "op-1", "status": "RUNNING"}),
               resp(200, {"name": "op-1", "status": "DONE"}))
    compute.set_instance_labels(name, tag, "b", timeout=20)
    posted = [c for c in session.calls if c.path.endswith("/setLabels")]
    assert posted[0].json == {"labels": tag, "labelFingerprint": "b"}
    assert [c.path for c in session.calls].count(op_path) == 2
    # A stale fingerprint: 412, or 400 that names it (the reference documents both for
    # other fingerprints), is a conflict; any other 400 is not.
    for _ in range(2):
        with pytest.raises(PortError) as exc:
            compute.set_instance_labels(name, tag, "b")
        assert exc.value.status == 412
    with pytest.raises(PortError) as exc:
        compute.set_instance_labels(name, tag, "b")
    assert exc.value.status == 400
    with pytest.raises(PortError, match="outside project"):
        compute.set_instance_labels("projects/zcd-other/zones/z/instances/i", tag, "b")


def test_a_label_operation_that_fails_or_does_not_finish_raises(
        session: FakeSession, http: actions.HttpClient) -> None:
    ticker = Ticker()
    compute = actions.ComputeEngine(http, PROJECT, sleep=ticker.sleep, monotonic=ticker)
    name = f"projects/{PROJECT}/zones/us-central1-a/instances/pg-micro"
    labels = {"zcd-ks-degraded": "20261120t100000z"}
    path = f"/compute/v1/{name}/setLabels"
    ops = f"/compute/v1/projects/{PROJECT}/zones/us-central1-a/operations"
    session.on("POST", path, resp(200, {"name": "op-2", "status": "PENDING"}),
               resp(200, {"name": "op-3", "status": "PENDING"}),
               resp(200, {"name": "op-4", "status": "PENDING"}))
    # Accepted, then failed.
    session.on("GET", f"{ops}/op-2", resp(200, {
        "name": "op-2", "status": "DONE", "httpErrorStatusCode": 412,
        "error": {"errors": [{"code": "CONDITION_NOT_MET", "message": "labels changed"}]}}))
    with pytest.raises(PortError, match="operation failed: CONDITION_NOT_MET") as exc:
        compute.set_instance_labels(name, labels, "a", timeout=20)
    assert exc.value.status == 412
    # Still running when the caller's deadline (5 s, under the 30 s cap) ends.
    session.on("GET", f"{ops}/op-3", resp(200, {"name": "op-3", "status": "RUNNING"}))
    started = ticker.now
    with pytest.raises(PortError, match="still RUNNING after 5 s"):
        compute.set_instance_labels(name, labels, "a", timeout=5)
    assert ticker.now - started == pytest.approx(5)
    # No time left: not polled at all.
    polls = len(session.calls)
    with pytest.raises(PortError, match="still PENDING after 0 s"):
        compute.set_instance_labels(name, labels, "a", timeout=0)
    assert len(session.calls) == polls + 1


@pytest.mark.parametrize("error", [
    api_error(403, "Compute Engine API has not been used", reason="SERVICE_DISABLED",
              status_name="PERMISSION_DENIED"),
    api_error(403, "Access Not Configured", legacy_reason="accessNotConfigured"),
])
def test_compute_api_disabled_means_no_vms(session: FakeSession, http: actions.HttpClient,
                                           error: FakeResponse) -> None:
    logger = ListLogger()
    session.on("GET", VMS_PATH, error)
    compute = actions.ComputeEngine(http, PROJECT, logger=logger)
    assert compute.list_running_instances() == []
    assert compute.list_running_instances() == []
    assert len(logger.find("list-instances", "compute-api-disabled")) == 1


def test_compute_permission_denied_is_an_error(session: FakeSession,
                                               http: actions.HttpClient) -> None:
    session.on("GET", VMS_PATH, api_error(403, "Required 'compute.instances.list' permission",
                                          legacy_reason="forbidden"))
    with pytest.raises(actions.ApiError):
        actions.ComputeEngine(http, PROJECT).list_running_instances()


def test_stop_instance(session: FakeSession, http: actions.HttpClient) -> None:
    path = f"/compute/v1/projects/{PROJECT}/zones/us-central1-a/instances/pg-micro/stop"
    session.on("POST", path, resp(200, {"name": "op"}))
    compute = actions.ComputeEngine(http, PROJECT)
    compute.stop_instance(f"projects/{PROJECT}/zones/us-central1-a/instances/pg-micro")
    assert session.calls[0].path == path
    with pytest.raises(PortError, match="refusing"):
        compute.stop_instance("projects/other/zones/us-central1-a/instances/pg-micro")
    assert len(session.calls) == 1


# ---------------------------------------------------------------------------------------------
# Billing and mirrors
# ---------------------------------------------------------------------------------------------

BILLING_PATH = f"/v1/projects/{PROJECT}/billingInfo"


def test_billing_info(session: FakeSession, http: actions.HttpClient) -> None:
    billing = actions.CloudBilling(http, PROJECT)
    session.on("GET", BILLING_PATH, resp(200, {"billingAccountName": "billingAccounts/0-0-0",
                                               "billingEnabled": True}))
    info = billing.get_billing_info()
    assert (info.account, info.enabled) == ("billingAccounts/0-0-0", True)
    unlinked = FakeSession().on("GET", BILLING_PATH,
                                resp(200, {"name": f"projects/{PROJECT}/billingInfo"}))
    info = actions.CloudBilling(actions.HttpClient(unlinked), PROJECT).get_billing_info()
    assert (info.account, info.enabled) == (None, False)


def test_unlink_puts_an_empty_account_and_is_retried(session: FakeSession,
                                                     http: actions.HttpClient) -> None:
    session.on("PUT", BILLING_PATH, api_error(503),
               resp(200, {"billingAccountName": "", "billingEnabled": False}))
    actions.CloudBilling(http, PROJECT).unlink()
    assert [c.json for c in session.calls] == [{"billingAccountName": ""}] * 2


def test_unlink_that_did_not_take_effect_is_an_error(session: FakeSession,
                                                     http: actions.HttpClient) -> None:
    session.on("PUT", BILLING_PATH, resp(200, {"billingAccountName": "billingAccounts/x",
                                               "billingEnabled": True}))
    with pytest.raises(PortError, match="billingEnabled=true"):
        actions.CloudBilling(http, PROJECT).unlink()


def test_mirror_ks_level_is_read_modify_write(session: FakeSession,
                                              http: actions.HttpClient) -> None:
    own_path = f"/v2/{OWN}"
    session.on("GET", own_path, resp(200, {"name": OWN, "labels": {
        "zcd-purpose": "killswitch", "zcd-ks-level": "0"}}))
    session.on("PATCH", own_path, resp(200, {"done": True}))
    mirror = actions.LabelMirror(http, run_port(http), PROJECT, OWN)
    assert mirror.get_ks_level() == "0"
    mirror.set_ks_level(100)
    patch = next(c for c in session.calls if c.method == "PATCH")
    assert patch.params == {"updateMask": "labels"}
    assert patch.json == {"labels": {"zcd-purpose": "killswitch", "zcd-ks-level": "100"}}


def test_mirror_degraded_sets_level_and_time_in_one_patch(session: FakeSession,
                                                           http: actions.HttpClient) -> None:
    own_path = f"/v2/{OWN}"
    session.on("GET", own_path, resp(200, {"name": OWN, "labels": {
        "zcd-purpose": "killswitch", "zcd-ks-level": "0"}}))
    session.on("PATCH", own_path, resp(200, {"done": True}))
    mirror = actions.LabelMirror(http, run_port(http), PROJECT, OWN)
    assert mirror.get_ks_labels() == ("0", None)
    mirror.set_degraded(50, "20261120t100000z")
    patches = [c for c in session.calls if c.method == "PATCH"]
    assert len(patches) == 1 and patches[0].params == {"updateMask": "labels"}
    assert patches[0].json == {"labels": {"zcd-purpose": "killswitch", "zcd-ks-level": "50",
                                          "zcd-ks-degraded": "20261120t100000z"}}


def test_mirror_clears_the_degraded_label_only_while_it_holds_the_episode(
        session: FakeSession, http: actions.HttpClient) -> None:
    own_path = f"/v2/{OWN}"
    session.on("GET", own_path, resp(200, {"name": OWN, "labels": {
        "zcd-purpose": "killswitch", "zcd-ks-level": "50",
        "zcd-ks-degraded": "20261121t090000z"}}))
    session.on("PATCH", own_path, resp(200, {"done": True}))
    mirror = actions.LabelMirror(http, run_port(http), PROJECT, OWN)
    # Another episode's value (a newer one): left alone, no patch.
    mirror.clear_degraded("20261120t100000z")
    assert not [c for c in session.calls if c.method == "PATCH"]
    mirror.clear_degraded("20261121t090000z")
    patches = [c for c in session.calls if c.method == "PATCH"]
    assert len(patches) == 1 and patches[0].params == {"updateMask": "labels"}
    assert patches[0].json == {"labels": {"zcd-purpose": "killswitch", "zcd-ks-level": "50"}}


def test_mirror_hard_stop_reads_project_labels(session: FakeSession,
                                               http: actions.HttpClient) -> None:
    session.on("GET", f"/v3/projects/{PROJECT}",
               resp(200, {"projectId": PROJECT, "labels": {"zcd-hard-stop": "on"}}))
    mirror = actions.LabelMirror(http, run_port(http), PROJECT, OWN)
    assert mirror.get_hard_stop() == "on"
    session.on("GET", "/v3/projects/zcd-other", resp(200, {"projectId": "zcd-other"}))
    assert actions.LabelMirror(http, run_port(http), "zcd-other", OWN).get_hard_stop() is None


# ---------------------------------------------------------------------------------------------
# Identity and wiring
# ---------------------------------------------------------------------------------------------


def test_identity_from_k_service_and_metadata_region() -> None:
    answers = {"project/project-id": PROJECT,
               "instance/region": "projects/123456789012/regions/us-central1"}
    identity = actions.resolve_identity({"K_SERVICE": "zcd-killswitch"}, answers.__getitem__)
    assert identity.own_service == OWN


@pytest.mark.parametrize("env", [{}, {"K_SERVICE": ""}, {"K_SERVICE": "../x"}])
def test_identity_requires_k_service(env: dict[str, str]) -> None:
    with pytest.raises(PortError, match="K_SERVICE"):
        actions.resolve_identity(env, lambda path: "x")


def test_metadata_fetcher_sends_the_flavor_header() -> None:
    session = FakeSession()
    session.on("GET", "/computeMetadata/v1/project/project-id",
               resp(200, content=PROJECT.encode() + b"\n"))
    fetch = actions.metadata_fetcher(session, sleep=Sleeps())
    assert fetch("project/project-id") == PROJECT
    call = session.calls[0]
    assert call.host == "metadata.google.internal"
    assert call.headers == {"Metadata-Flavor": "Google"}
    assert call.timeout is not None


def test_metadata_fetcher_gives_up_after_bounded_tries() -> None:
    session = FakeSession()
    session.on("GET", "/computeMetadata/v1/instance/region",
               requests.exceptions.ConnectionError("no route"), resp(500))
    sleeps = Sleeps()
    with pytest.raises(PortError, match="metadata server instance/region: HTTP 500"):
        actions.metadata_fetcher(session, tries=3, sleep=sleeps)("instance/region")
    assert len(session.calls) == 3 and len(sleeps) == 2


def test_build_ports_implements_every_protocol() -> None:
    identity = actions.Identity(PROJECT, "us-central1", "zcd-killswitch")
    ports = actions.build_ports(identity, BUCKET, FakeSession(), ListLogger())
    assert isinstance(ports.store, ObjectStore)
    assert isinstance(ports.run, RunPort)
    assert isinstance(ports.hosting, HostingPort)
    assert isinstance(ports.compute, ComputePort)
    assert isinstance(ports.billing, BillingPort)
    assert isinstance(ports.mirror, MirrorPort)


def test_bad_project_ids_are_refused(http: actions.HttpClient) -> None:
    for cls in (actions.FirebaseHosting, actions.ComputeEngine, actions.CloudBilling):
        with pytest.raises(PortError):
            cls(http, "Bad/Project")


def test_authorized_session_uses_adc_with_a_large_pool(monkeypatch: pytest.MonkeyPatch) -> None:
    import google.auth
    from google.auth.credentials import AnonymousCredentials
    from google.auth.transport.requests import AuthorizedSession

    seen: list[object] = []

    def fake_default(scopes: list[str] | None = None, **kw: object) -> tuple[object, None]:
        seen.append(scopes)
        return AnonymousCredentials(), None

    monkeypatch.setattr(google.auth, "default", fake_default)
    session = actions.authorized_session()
    assert isinstance(session, AuthorizedSession)
    assert seen == [list(actions.SCOPES)]
    adapter = session.get_adapter("https://run.googleapis.com/")
    assert isinstance(adapter, requests.adapters.HTTPAdapter)
    assert adapter.poolmanager.connection_pool_kw["maxsize"] == actions.HTTP_POOL_SIZE
