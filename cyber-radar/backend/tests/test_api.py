import csv
import io
import json

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import pipeline, worker
from app.cache import get_redis, publish
from app.config import Settings
from app.main import app
from app.models import Role
from app.providers.registry import PROVIDERS
from app.reports import safe_csv
from tests.conftest import PASSWORD

V1 = "/api/v1"


@pytest.fixture
def loaded(web):
    for p, s in PROVIDERS.items():
        for d in s.datasets:
            if d.collect and d.id != "country_visibility":
                assert pipeline.collect(p, d.id)["status"] == "ok"
    return web


# --- Authentication and authorization ----------------------------------------


def test_everything_needs_a_session():
    client = TestClient(app, headers={"Origin": "http://testserver"})
    public = {"/healthz", "/readyz", f"{V1}/auth/login"}
    checked = 0
    for path, methods in app.openapi()["paths"].items():
        if path in public:
            continue
        for method in methods:
            url = path.replace("{event_id}", "6f1d9a4e-0000-4000-8000-000000000000")
            url = (
                url.replace("{layer}", "layer3")
                .replace("{provider}", "cisa")
                .replace("{dataset}", "kev")
                .replace("{kind}", "bgp")
            )
            for name in ("user_id", "note_id", "indicator_id", "asn", "watch_id"):
                url = url.replace(f"{{{name}}}", "1")
            assert client.request(method.upper(), url).status_code == 401, (method, path)
            checked += 1
    assert checked > 30


def test_login_failures_look_the_same_and_are_limited(make_user):
    make_user(email="a@example.com")
    client = TestClient(app, headers={"Origin": "http://testserver"})
    answers = [
        client.post(f"{V1}/auth/login", json={"email": e, "password": "wrong"})
        for e in ("a@example.com", "nobody@example.com")
    ]
    assert [a.status_code for a in answers] == [401, 401] and answers[0].json() == answers[1].json()
    codes = [
        client.post(f"{V1}/auth/login", json={"email": "a@example.com", "password": "wrong"}).status_code
        for _ in range(12)
    ]
    assert codes[-1] == 429


def test_session_cookie_and_logout(make_user):
    client = make_user()
    login = client.post(f"{V1}/auth/login", json={"email": "analyst@example.com", "password": PASSWORD})
    cookie = login.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    token = client.cookies["radar_session"]
    client.post(f"{V1}/auth/logout")
    client.cookies.set("radar_session", token)
    assert client.get(f"{V1}/auth/me").status_code == 401  # the server forgot it, not just the browser


def test_requests_from_other_sites_are_refused(make_user):
    client = make_user()
    for origin in ("https://evil.example", "null"):
        assert client.post(f"{V1}/auth/logout", headers={"Origin": origin}).status_code == 403
    assert client.get(f"{V1}/auth/me").status_code == 200


def test_roles(make_user, web):
    pipeline.collect("cisa", "kev")
    viewer, analyst, admin = make_user(Role.VIEWER), make_user(Role.ANALYST), make_user(Role.ADMIN)
    event = viewer.get(f"{V1}/events").json()["items"][0]["id"]
    change = {"status": "investigating"}
    assert viewer.patch(f"{V1}/events/{event}/investigation", json=change).status_code == 403
    assert viewer.post(f"{V1}/bgp/watches", json={"kind": "asn", "value": "AS3333"}).status_code == 403
    assert analyst.patch(f"{V1}/events/{event}/investigation", json=change).status_code == 200
    for client, code in ((viewer, 403), (analyst, 403), (admin, 200)):
        assert client.get(f"{V1}/users").status_code == code
        assert client.get(f"{V1}/audit").status_code == code


def test_turning_a_user_off_ends_their_session(make_user):
    admin, other = make_user(Role.ADMIN), make_user(Role.VIEWER)
    ident = other.get(f"{V1}/auth/me").json()["id"]
    assert admin.patch(f"{V1}/users/{ident}", json={"is_active": False}).status_code == 200
    assert other.get(f"{V1}/auth/me").status_code == 401


def test_organizations_do_not_see_each_other(make_user, web):
    pipeline.collect("cisa", "kev")
    a, b = make_user(Role.ADMIN, "a@a.com", "A"), make_user(Role.ADMIN, "b@b.com", "B")
    event = a.get(f"{V1}/events").json()["items"][0]["id"]
    note = a.post(f"{V1}/events/{event}/notes", json={"body": "private"}).json()["id"]
    a.patch(f"{V1}/events/{event}/investigation", json={"needs_review": True})
    seen = b.get(f"{V1}/events/{event}").json()
    assert seen["notes"] == [] and not seen["investigation"]["needs_review"]
    assert b.get(f"{V1}/investigations").json()["total"] == 0
    assert b.delete(f"{V1}/notes/{note}").status_code == 404
    assert [u["email"] for u in b.get(f"{V1}/users").json()] == ["b@b.com"]
    a_id = a.get(f"{V1}/auth/me").json()["id"]
    assert b.patch(f"{V1}/users/{a_id}", json={"is_active": False}).status_code == 404
    assert "private" not in b.get(f"{V1}/reports/event/{event}?format=json").text
    assert all(x["actor"] == "b@b.com" for x in b.get(f"{V1}/audit").json()["items"])


def test_passwords_never_come_back(make_user):
    admin = make_user(Role.ADMIN)
    short = admin.post(f"{V1}/users", json={"email": "x@example.com", "password": "hunter2"})
    assert short.status_code == 422 and "hunter2" not in short.text
    assert "password" not in admin.get(f"{V1}/users").text


def test_production_refuses_insecure_settings():
    with pytest.raises(RuntimeError):
        Settings(environment="production", cookie_secure=False).require_production_safety()


# --- Data --------------------------------------------------------------------


def test_overview_counts_events_not_measurements(loaded, make_user):
    d = make_user().get(f"{V1}/overview").json()
    assert d["totals"]["outages"] == 2 and d["totals"]["ongoing_outages"] == 1
    assert d["totals"]["bgp_anomalies"] == 3
    assert d["totals"]["reported_events"] == sum(
        n for c, n in d["by_category"].items() if c not in ("statistical_anomaly", "bgp_origin_change")
    )
    assert d["layer3_protocols"]["rows"][0]["key"] == "UDP"


@pytest.mark.parametrize(
    ("query", "check"),
    [
        ("category=outage", lambda e: e["category"] == "outage"),
        ("category=outage&category=bgp_leak", lambda e: e["category"] in ("outage", "bgp_leak")),
        ("severity=critical", lambda e: e["severity"] == "critical"),
        ("assertion=confirmed", lambda e: e["assertion"] == "confirmed"),
        ("provider=otx", lambda e: e["provider"] == "otx"),
        ("country=KE", lambda e: any(x["country"] == "KE" for x in e["locations"])),
        ("asn=64510", lambda e: any(x["asn"] == 64510 for x in e["asns"])),
        ("ongoing=true", lambda e: e["is_ongoing"]),
        ("q=botnet", lambda e: "botnet" in e["title"].lower()),
    ],
)
def test_filters_filter(loaded, make_user, query, check):
    client = make_user()
    everything = client.get(f"{V1}/events?limit=200").json()
    d = client.get(f"{V1}/events?limit=200&{query}").json()
    assert d["items"] and all(map(check, d["items"]))
    assert d["total"] == sum(map(check, everything["items"])) < everything["total"]


def test_search_text_is_literal(loaded, make_user):
    client = make_user()
    assert client.get(f"{V1}/events", params={"q": "%"}).json()["total"] == 0
    assert client.get(f"{V1}/events", params={"q": "'; DROP TABLE users; --"}).json()["total"] == 0
    assert client.get(f"{V1}/events?category=nonsense").status_code == 422


def test_map_places_only_reported_countries(loaded, make_user):
    d = make_user().get(f"{V1}/map").json()
    assert all(e["locations"] for e in d["events"])
    assert not any(e["category"] in ("exploited_vulnerability", "advisory") for e in d["events"])
    assert d["without_location"] > 0 and d["precision"] == "country"
    assert all(x["method"] and x["confidence"] for e in d["events"] for x in e["locations"])


def test_event_detail_separates_provider_and_platform(loaded, make_user):
    client = make_user()
    event = client.get(f"{V1}/events?q=CVE-2026-1000").json()["items"][0]["id"]
    d = client.get(f"{V1}/events/{event}").json()
    assert d["analysis"]["correlations"] and all(
        c["reason"] and c["sources"] for c in d["analysis"]["correlations"]
    )
    assert d["observations"][0]["raw"]["sha256"]
    assert d["indicators"][0]["value"] == "CVE-2026-1000"


def test_notes_and_audit(loaded, make_user):
    admin = make_user(Role.ADMIN)
    event = admin.get(f"{V1}/events").json()["items"][0]["id"]
    note = admin.post(f"{V1}/events/{event}/notes", json={"body": "<b>x</b>"}).json()
    assert admin.get(f"{V1}/events/{event}").json()["notes"][0]["body"] == "<b>x</b>"
    assert admin.delete(f"{V1}/notes/{note['id']}").status_code == 204
    actions = [a["action"] for a in admin.get(f"{V1}/audit").json()["items"]]
    assert actions[:2] == ["note_deleted", "note_added"] and "login" in actions


def test_indicator_detail_and_lookup(loaded, make_user):
    client = make_user()
    i = client.get(f"{V1}/indicators?q=45.155.205.10").json()["items"][0]
    answers = client.post(f"{V1}/indicators/{i['id']}/lookup").json()
    assert {a["provider"]: a["status"] for a in answers} == {"otx": "ok", "abuseipdb": "ok", "ripe_ris": "ok"}
    d = client.get(f"{V1}/indicators/{i['id']}").json()
    assert d["asn"] == 64500 and d["network"] == "45.155.205.0/24"
    assert len(d["sightings"]) == 3
    assert all(r["reason"] for r in d["related"]) and d["related"]


def test_watch_list(make_user, web):
    client = make_user()
    added = client.post(f"{V1}/bgp/watches", json={"kind": "asn", "value": "as 3333".replace(" ", "")})
    assert added.status_code == 201 and added.json()["value"] == "AS3333"
    assert client.post(f"{V1}/bgp/watches", json={"kind": "asn", "value": "AS3333"}).status_code == 409
    for kind, value in (
        ("prefix", "10.0.0.0/8"),
        ("prefix", "http://x"),
        ("asn", "ASx"),
        ("asn", "AS99999999999"),
    ):
        assert client.post(f"{V1}/bgp/watches", json={"kind": kind, "value": value}).status_code == 422
    assert client.delete(f"{V1}/bgp/watches/{added.json()['id']}").status_code == 204


def test_watch_counts_more_specific_routes(make_user, web):
    from app.stream import parse, save
    from tests.payloads import ris_message

    save(parse(ris_message("1", "192.0.2.1", 3333, "193.0.4.0/24")))
    rows = {w["value"]: w["updates_24h"] for w in make_user().get(f"{V1}/bgp/watches").json()}
    assert rows["193.0.0.0/21"] == 1 and sum(rows.values()) == 1


def test_network_pages(loaded, make_user):
    client = make_user()
    d = client.get(f"{V1}/bgp/asn/64510").json()
    assert d["name"] == "Example Transit" and d["events_total"] == 2 and d["live"]["status"] == "ok"
    p = client.get(f"{V1}/bgp/prefix", params={"prefix": "198.41.0.0/24"}).json()
    assert p["events"] and p["live"]["data"]["rpki"] == {"3333": "valid"}
    count = len(loaded.calls)
    client.get(f"{V1}/bgp/asn/64510")
    assert len(loaded.calls) == count  # answered from the cache


def test_keys_are_never_sent_to_the_browser(loaded, make_user):
    admin = make_user(Role.ADMIN)
    for path in ("providers", "settings", "providers/runs", "overview"):
        text = admin.get(f"{V1}/{path}").text
        assert not any(s in text for s in ("cf-secret-token", "otx-secret-key", "abuse-secret-key"))
    assert "CLOUDFLARE_API_TOKEN" in admin.get(f"{V1}/providers").text


def test_collect_now_is_limited(make_user, monkeypatch):
    queued = []
    monkeypatch.setattr(worker.collect, "delay", lambda *a: queued.append(a))
    admin = make_user(Role.ADMIN)
    codes = [admin.post(f"{V1}/providers/cisa/kev/collect").status_code for _ in range(2)]
    assert codes == [202, 429] and queued == [("cisa", "kev")]
    assert admin.post(f"{V1}/providers/ripe_ris_live/stream/collect").status_code == 409
    assert admin.post(f"{V1}/providers/x/y/collect").status_code == 404


def test_detection_settings(make_user):
    admin = make_user(Role.ADMIN)
    good = {"z": 3, "min_change": 0.1, "window": 48, "min_samples": 24, "shift_points": 6}
    assert admin.put(f"{V1}/settings/detection", json=good).status_code == 200
    assert admin.get(f"{V1}/settings").json()["detection"]["z"] == 3
    assert admin.put(f"{V1}/settings/detection", json=good | {"z": 0}).status_code == 422


def test_internal_errors_are_hidden(make_user, monkeypatch):
    client = make_user()

    def boom(*_, **__):
        raise RuntimeError("secret detail")

    monkeypatch.setattr("app.queries.list_events", boom)
    response = client.get(f"{V1}/events")
    assert response.status_code == 500 and "secret" not in response.text and "Reference" in response.text


def test_security_headers():
    response = TestClient(app).get("/healthz")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


# --- Live updates ------------------------------------------------------------


def test_websocket_needs_session_and_origin(make_user):
    anonymous = TestClient(app)
    with (
        pytest.raises(WebSocketDisconnect),
        anonymous.websocket_connect(f"{V1}/ws", headers={"Origin": "http://testserver"}),
    ):
        pass
    client = make_user()
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(f"{V1}/ws", headers={"Origin": "https://evil.example"}),
    ):
        pass


def test_websocket_reports_a_real_collection(make_user, web):
    client = make_user()
    with client.websocket_connect(f"{V1}/ws", headers={"Origin": "http://testserver"}) as ws:
        assert ws.receive_json() == {"type": "ready"}
        pipeline.collect("cisa", "kev")
        seen = [ws.receive_json() for _ in range(3)]
    assert [m["type"] for m in seen] == ["collection", "events", "collection"]
    assert seen[1]["created"] == 2 and seen[1]["sample"][0]["title"].startswith("CVE-")


# --- Workers -----------------------------------------------------------------


def test_scheduler_queues_each_due_dataset_once(monkeypatch):
    queued = []
    monkeypatch.setattr(worker.collect, "delay", lambda *a: queued.append(a))
    worker.schedule_due()
    worker.schedule_due()
    expected = {(p, d.id) for p, s in PROVIDERS.items() for d in s.datasets if d.collect}
    assert set(queued) == expected and len(queued) == len(expected)


def test_worker_task_collects_and_clears_its_mark(web):
    get_redis().set("queued:cisa:kev", "1")
    worker.collect("cisa", "kev")
    assert not get_redis().exists("queued:cisa:kev")
    assert ("cisa", "kev") not in pipeline.due()


def test_a_running_collection_is_not_started_twice(web):
    with get_redis().lock("collect:cisa:kev", timeout=60):
        assert pipeline.collect("cisa", "kev") == {"status": "already running"}


def test_enrichment_names_networks(loaded):
    worker.enrich()
    assert pipeline.enrich_indicators() == 0
    worker.cleanup()


# --- Reports -----------------------------------------------------------------


@pytest.mark.parametrize("kind", ["summary", "attacks", "bgp", "outages", "indicators", "event"])
def test_reports_in_every_format(loaded, make_user, kind):
    client = make_user()
    if kind == "event":
        kind = f"event/{client.get(f'{V1}/events?category=outage').json()['items'][0]['id']}"
    got = {f: client.get(f"{V1}/reports/{kind}?format={f}") for f in ("pdf", "csv", "json", "html")}
    assert all(
        r.status_code == 200 and "attachment" in r.headers["content-disposition"] for r in got.values()
    )
    assert got["pdf"].content.startswith(b"%PDF")
    body = got["json"].json()
    assert body["sources"] and body["methodology"] and body["limitations"] and body["generated_at"]
    assert any(s["rows"] for s in body["sections"])
    assert "Limitations" in got["html"].text and list(csv.reader(io.StringIO(got["csv"].text)))


def test_report_content_is_escaped(make_user, web):
    pipeline.collect("cisa", "kev")
    client = make_user()
    event = client.get(f"{V1}/events").json()["items"][0]["id"]
    client.post(f"{V1}/events/{event}/notes", json={"body": "<script>alert(1)</script>"})
    client.post(f"{V1}/events/{event}/notes", json={"body": "=HYPERLINK(1)"})
    assert "<script>" not in client.get(f"{V1}/reports/event/{event}?format=html").text
    assert "'=HYPERLINK(1)" in client.get(f"{V1}/reports/event/{event}?format=csv").text
    assert client.get(f"{V1}/reports/event/{event}?format=pdf").status_code == 200
    assert safe_csv("-5+cmd") == "'-5+cmd" and safe_csv(None) == "-"


def test_publish_survives_redis_trouble(monkeypatch):
    import redis

    def down(*_):
        raise redis.ConnectionError

    monkeypatch.setattr(get_redis(), "publish", down)
    publish("events", created=1)
    assert json.dumps({"ok": True})


def test_reset_password_ends_sessions(make_user, capsys):
    from app.cli import reset_password

    client = make_user()
    reset_password("Analyst@example.com")
    password = capsys.readouterr().out.split()[-1]
    assert client.get(f"{V1}/auth/me").status_code == 401
    login = client.post(f"{V1}/auth/login", json={"email": "analyst@example.com", "password": password})
    assert login.status_code == 200
