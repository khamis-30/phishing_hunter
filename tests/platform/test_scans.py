import threading
import time
from datetime import timedelta

import pytest
from sqlalchemy import func, select, update

from phish_hunter.demo import _CLONE
from phish_platform import models as m
from phish_platform.db import new_session
from phish_platform.worker import Worker, clean_up, recover_stale, schedule_due


def scan(person, brand, worker, **body):
    scan_id = person.post(f"/brands/{brand['id']}/scans", body, 202)["id"]
    assert worker.work_once()
    return person.get(f"/scans/{scan_id}")


def names(person, query=""):
    return {d["domain"]: d for d in person.get(f"/domains?{query}")["items"]}


def test_brand_rules(admin, brand):
    assert brand["primary_domain"] == "paywell.com"
    admin.post("/brands", {"name": "Twice", "primary_domain": "paywell.com"}, 409)
    for bad in ("nonsense", "co.uk", "brand.example", "10.0.0.1", "x.localhost"):
        reply = admin.post("/brands", {"name": "B", "primary_domain": bad}, 422)
        assert "primary_domain" in reply["error"]["fields"]
    admin.post("/brands", {"name": "B", "primary_domain": "b-brand.com", "techniques": ["magic"]}, 422)
    changed = admin.call("PUT", f"/brands/{brand['id']}", json={
        "name": "Paywell Ltd", "primary_domain": "paywell.com", "keywords": ["Refund"], "tlds": [".dev", "app"],
        "domains": [{"domain": "www.paywell.org", "kind": "official"}, {"domain": "paywell.io", "kind": "owned"}]})
    assert changed["keywords"] == ["refund"] and changed["tlds"] == ["dev", "app"]
    assert {d["domain"] for d in changed["domains"]} == {"paywell.org", "paywell.io"}
    admin.call("DELETE", f"/brands/{brand['id']}", 204)
    assert admin.get("/brands") == []


def test_full_scan_is_stored(admin, brand, worker):
    done = scan(admin, brand, worker)
    assert done["status"] == "completed", done
    assert all(s["finished_at"] and s["done"] == s["total"] for s in done["stages"]), done["stages"]
    assert done["counts"]["live"] == 3 and done["counts"]["new"] == 3 and done["counts"]["high"] == 1
    found = names(admin)
    assert set(found) == {"paywell-login.com", "paywell.net", "paywe11.com"}
    case = admin.get(f"/domains/{found['paywell-login.com']['id']}")
    risk = case["observation"]["risk"]
    assert sum(c["points"] for c in risk["contributions"]) == risk["score"] == case["score"]
    assert case["observation"]["dns"]["MX"] and case["observation"]["registration"]["registrar"]
    assert case["observation"]["website"]["forms"][0]["host"] == "collector.invalid"
    assert case["timeline"][0]["kind"] == "new" and case["recommendations"]
    view = admin.get("/overview")
    assert view["totals"]["domains"] == 3 and view["totals"]["high"] == 1 and view["totals"]["needs_investigation"] == 1
    assert sum(d["high"] + d["medium"] + d["low"] for d in view["activity"]) == 3


def test_reports_download(admin, brand, worker):
    done = scan(admin, brand, worker)
    for fmt, start in (("pdf", b"%PDF"), ("html", b"<!doctype"), ("json", b"{")):
        reply = admin.http.get(f"/api/scans/{done['id']}/report.{fmt}")
        assert reply.status_code == 200 and reply.content.startswith(start)
        assert "sandbox" in reply.headers["content-security-policy"] and "attachment" in reply.headers["content-disposition"]
    admin.get(f"/scans/{done['id']}/report.exe", 422)


def test_history_between_scans(admin, brand, worker, internet):
    first = scan(admin, brand, worker)
    internet.sites["paywe11.com"] = (_CLONE, None, 401, True, b"nb")   # Put to use.
    del internet.sites["paywell.net"]                                  # Gone.
    internet.sites["paywell-verify.com"] = (_CLONE, None, 1, True, b"nb")
    before = names(admin)["paywe11.com"]
    admin.call("PATCH", f"/domains/{before['id']}/case", json={"status": "dismissed"})
    second = scan(admin, brand, worker)
    assert (second["counts"]["new"], second["counts"]["inactive"]) == (1, 1)
    assert "paywell.net" not in names(admin) and not names(admin, "state=any")["paywell.net"]["active"]
    kinds = [e["kind"] for e in admin.get(f"/domains/{before['id']}")["timeline"]]
    assert {"new", "score", "website", "status", "reopened"} <= set(kinds)
    assert names(admin)["paywe11.com"]["status"] == "new"  # A dismissed case comes back when the risk rises.
    diff = admin.get(f"/scans/{second['id']}/compare?other={first['id']}")
    assert diff["older"]["id"] == first["id"] and diff["counts"]["new"] == 1 and diff["counts"]["inactive"] == 1
    assert admin.get(f"/scans/{second['id']}")["previous_scan_id"] == first["id"]
    internet.sites["paywell.net"] = (None, None, 2100, False, b"")
    scan(admin, brand, worker)
    back = names(admin)["paywell.net"]
    assert "reactivated" in [e["kind"] for e in admin.get(f"/domains/{back['id']}")["timeline"]]
    history = admin.get(f"/domains/{before['id']}")["history"]
    assert len(history) == 3
    old = admin.get(f"/domains/{before['id']}?observation={history[-1]['id']}")
    assert old["observation"]["risk"]["score"] < old["score"]


def test_one_broken_source_gives_a_partial_result(admin, brand, internet, worker):
    from phish_hunter.net import SourceStatus

    def down(*args):
        internet.sources["ct"].failures += 1
        internet.sources["ct"].requests += 1
        raise OSError("crt.sh is down")
    internet.sources["ct"] = SourceStatus("ct", "Certificate logs")
    internet.ct_records = down
    done = scan(admin, brand, worker)
    assert done["status"] == "partial" and done["counts"]["live"] == 3
    assert any("crt.sh is down" in w for w in done["warnings"])
    admin.post(f"/scans/{done['id']}/retry", status=202)


def test_dns_outage_does_not_mark_domains_as_gone(admin, brand, internet, worker):
    scan(admin, brand, worker)

    def down(host):
        raise OSError("no dns")
    internet.probe = down
    done = scan(admin, brand, worker)
    assert done["status"] == "partial" and done["counts"]["inactive"] == 0
    assert len(names(admin)) == 3


def test_failed_scan_can_be_retried(admin, brand, internet, worker):
    real = internet.ct_records

    def broken(*args):
        raise RuntimeError("secret internal detail")
    internet.ct_records = broken
    failed = scan(admin, brand, worker)
    assert failed["status"] == "failed" and "secret" not in failed["error"]
    internet.ct_records = real
    again = admin.post(f"/scans/{failed['id']}/retry", status=202)["id"]
    assert worker.work_once()
    assert admin.get(f"/scans/{again}")["status"] == "completed"
    admin.post(f"/scans/{again}/retry", status=409)


def test_cancel_waiting_and_running_scans(admin, brand, internet):
    waiting = admin.post(f"/brands/{brand['id']}/scans", {}, 202)["id"]
    admin.post(f"/brands/{brand['id']}/scans", {}, 409)  # Only one at a time for a brand.
    assert admin.post(f"/scans/{waiting}/cancel")["status"] == "cancelled"
    admin.post(f"/scans/{waiting}/cancel", status=409)

    reached, original = threading.Event(), internet.probe

    def slow(host):
        reached.set()
        time.sleep(0.05)
        return original(host)
    internet.probe = slow
    worker = Worker(slots=1, make_network=lambda: internet)
    running = admin.post(f"/brands/{brand['id']}/scans", {}, 202)["id"]
    thread = threading.Thread(target=worker.work_once)
    thread.start()
    assert reached.wait(5)
    admin.call("DELETE", f"/brands/{brand['id']}", 409)
    assert admin.post(f"/scans/{running}/cancel")["status"] == "cancelling"
    worker.beat()
    thread.join(10)
    assert admin.get(f"/scans/{running}")["status"] == "cancelled"
    assert names(admin) == {}


def test_shutdown_puts_the_scan_back(admin, brand, internet, worker):
    scan_id = admin.post(f"/brands/{brand['id']}/scans", {}, 202)["id"]
    original = internet.probe

    def stopping(host):
        worker.stopping.set()
        return original(host)
    internet.probe = stopping
    worker.work_once()
    assert admin.get(f"/scans/{scan_id}")["status"] == "queued"


def test_two_workers_never_take_the_same_scan(admin, internet):
    for i in range(4):
        b = admin.post("/brands", {"name": f"B{i}", "primary_domain": f"brand-number-{i}.com"}, 201)
        admin.post(f"/brands/{b['id']}/scans", {"fetch_pages": False}, 202)
    results = []
    threads = [threading.Thread(target=lambda: results.append(Worker(1, lambda: type(internet)()).work_once())) for _ in range(4)]
    [t.start() for t in threads], [t.join() for t in threads]
    assert results == [True] * 4
    items = admin.get("/scans")["items"]
    assert [s["attempts"] for s in items] == [1] * 4 and {s["status"] for s in items} == {"completed"}


def test_a_dead_workers_scan_is_recovered_and_its_late_result_ignored(admin, brand, internet, db):
    from phish_platform.worker import _Running, claim, run_scan
    scan_id = admin.post(f"/brands/{brand['id']}/scans", {}, 202)["id"]
    stalled = claim(db, "stalled")
    db.execute(update(m.Scan).values(heartbeat_at=m.utcnow() - timedelta(hours=1)))
    db.commit()
    assert recover_stale(db) == 1
    assert Worker(1, lambda: internet).work_once()
    before = admin.get(f"/scans/{scan_id}")
    assert before["status"] == "completed" and before["attempts"] == 2
    run_scan(stalled, _Running(stalled.id, stalled.worker, threading.Event()), lambda: internet)
    assert admin.get(f"/scans/{scan_id}")["finished_at"] == before["finished_at"]
    with new_session() as fresh:
        assert fresh.scalar(select(func.count()).select_from(m.Observation)) == 3


def test_scheduled_monitoring(admin, brand, worker, db):
    body = {"name": "Paywell", "primary_domain": "paywell.com", "monitoring": True, "interval_hours": 12}
    admin.call("PUT", f"/brands/{brand['id']}", json=body)
    assert schedule_due(db) == 1 and schedule_due(db) == 0
    assert worker.work_once()
    assert admin.get("/scans")["items"][0]["trigger"] == "scheduled"
    due = db.scalar(select(m.Brand.next_scan_at))
    assert timedelta(hours=11) < due - m.utcnow() < timedelta(hours=13)


def test_retention_keeps_the_latest_view(admin, brand, worker, db):
    scan(admin, brand, worker), scan(admin, brand, worker)
    long_ago = m.utcnow() - timedelta(days=400)
    db.execute(update(m.Observation).values(observed_at=long_ago))
    db.execute(update(m.Scan).values(finished_at=long_ago))
    db.commit()
    clean_up(db)
    assert db.scalar(select(func.count()).select_from(m.Observation)) == 3
    assert db.scalar(select(func.count()).select_from(m.Scan)) == 1
    assert len(names(admin)) == 3


def test_filters_sorting_paging_and_export(admin, brand, worker):
    scan(admin, brand, worker)
    assert set(names(admin, "level=high")) == {"paywell-login.com"}
    assert set(names(admin, "q=paywell[.]net")) == {"paywell.net"}
    assert names(admin, "q=%25") == {} and names(admin, "source=certificate log") == {}
    assert set(names(admin, "needs_attention=true")) == {"paywell-login.com"}
    today = m.utcnow().date()
    assert len(names(admin, f"seen_from={today}&seen_to={today}")) == 3
    assert names(admin, f"seen_to={today - timedelta(days=1)}") == {}
    first = admin.get("/domains?sort=domain&order=asc&size=2")
    second = admin.get("/domains?sort=domain&order=asc&size=2&page=2")
    assert [d["domain"] for d in first["items"] + second["items"]] == ["paywe11.com", "paywell-login.com", "paywell.net"]
    admin.get("/domains?sort=password_hash", 422)
    csv = admin.http.get("/api/domains.csv?level=high").text
    assert csv.count("\n") == 2 and "paywell-login.com" in csv


def test_csv_cells_cannot_be_formulas():
    from phish_platform.api.domains import _cell
    assert _cell("=cmd()") == "'=cmd()" and _cell("@x") == "'@x" and _cell("paywell.com") == "paywell.com"


def test_case_work(admin, join, brand, worker):
    scan(admin, brand, worker)
    analyst, viewer = join("analyst"), join("viewer")
    url = f"/domains/{names(admin)['paywell-login.com']['id']}"
    me = analyst.me["user"]["id"]
    case = analyst.call("PATCH", f"{url}/case", json={"status": "investigating", "assignee_id": me})
    assert case["status"] == "investigating" and case["assignee"]["id"] == me
    assert set(names(analyst, "assigned_to_me=true")) == {"paywell-login.com"}
    admin.call("PATCH", f"{url}/case", 422, json={"assignee_id": viewer.me["user"]["id"]})
    note = admin.post(f"{url}/notes", {"body": "<b>Reported</b> to registrar"}, 201)["id"]
    analyst.call("DELETE", f"{url}/notes/{note}", 403)
    analyst.post(f"{url}/notes", {"body": "   "}, 422)
    shown = viewer.get(url)
    assert shown["notes"][0]["body"] == "<b>Reported</b> to registrar" and not shown["notes"][0]["can_delete"]
    assert [e["kind"] for e in shown["timeline"]] == ["note", "assignee", "status", "new"]
    assert analyst.call("PATCH", f"{url}/case", json={"assignee_id": None})["assignee"] is None


def test_adding_an_owned_domain_closes_its_case(admin, brand, worker):
    scan(admin, brand, worker)
    admin.call("PUT", f"/brands/{brand['id']}", json={"name": "Paywell", "primary_domain": "paywell.com",
                                                      "domains": [{"domain": "paywell.net", "kind": "owned"}]})
    assert names(admin)["paywell.net"]["status"] == "dismissed"
    assert scan(admin, brand, worker)["counts"]["live"] == 2


def test_organizations_cannot_see_each_other(admin, register, brand, worker):
    done = scan(admin, brand, worker)
    domain = names(admin)["paywell-login.com"]["id"]
    note = admin.post(f"/domains/{domain}/notes", {"body": "private"}, 201)["id"]
    uid = admin.me["user"]["id"]
    other = register("eve@rival.com", "Rival")
    mine = other.post("/brands", {"name": "Paywell", "primary_domain": "paywell.com"}, 201)  # Same domain, separate data.
    b, s = brand["id"], done["id"]
    for method, path, body in [
            ("GET", f"/brands/{b}", None), ("PUT", f"/brands/{b}", {"name": "x", "primary_domain": "paywell.com"}),
            ("DELETE", f"/brands/{b}", None), ("POST", f"/brands/{b}/scans", {}), ("GET", f"/scans/{s}", None),
            ("GET", f"/scans/{s}/findings", None), ("POST", f"/scans/{s}/cancel", None), ("POST", f"/scans/{s}/retry", None),
            ("GET", f"/scans/{s}/report.json", None), ("GET", f"/scans/{s}/compare?other={s}", None),
            ("GET", f"/domains/{domain}", None), ("PATCH", f"/domains/{domain}/case", {"status": "resolved"}),
            ("POST", f"/domains/{domain}/notes", {"body": "x"}), ("DELETE", f"/domains/{domain}/notes/{note}", None),
            ("PATCH", f"/members/{uid}", {"role": "viewer"}), ("DELETE", f"/members/{uid}", None),
            ("POST", "/auth/switch", {"org_id": admin.me["organization"]["id"]})]:
        other.call(method, path, 404, json=body)
    assert names(other, "state=any") == {} and other.get(f"/domains?brand_id={b}")["total"] == 0
    assert other.get("/scans")["total"] == 0 and other.get("/overview")["totals"]["domains"] == 0
    assert "corp.com" not in str(other.get("/audit")) and len(other.get("/members")) == 1
    assert "paywell-login" not in other.http.get("/api/domains.csv?state=any").text
    own = scan(other, mine, worker)
    other.get(f"/scans/{own['id']}/compare?other={s}", 404)


def test_demo_and_real_data_never_mix(admin, internet, db):
    def real_network():
        raise AssertionError("a demo scan reached for the real internet")
    real_org = admin.me["organization"]["id"]
    admin.post("/organizations/demo", status=201)
    assert admin.me["organization"]["is_demo"]
    demo_worker = Worker(1, real_network)
    assert demo_worker.work_once() and demo_worker.work_once() and not demo_worker.work_once()
    found = names(admin)
    assert "northbank-login.example" in found and all(d.endswith(".example") for d in found)
    report = admin.http.get(f"/api/scans/{admin.get('/scans')['items'][0]['id']}/report.html").text
    assert "Demonstration data" in report
    admin.post("/brands", {"name": "Real", "primary_domain": "paywell.com"}, 422)
    b = next(b for b in admin.get("/brands") if b["name"] == "Northbank")
    second = scan(admin, b, demo_worker)
    assert second["counts"]["new"] == 1 and second["counts"]["inactive"] == 1
    admin.post("/auth/switch", {"org_id": real_org})
    assert names(admin, "state=any") == {}
    admin.post("/organizations/demo", status=201)  # Opens the same one again.
    assert len(admin.me["organizations"]) == 2
    admin.call("DELETE", "/organizations/demo")
    assert admin.me["organization"]["id"] == real_org and len(admin.me["organizations"]) == 1
    assert db.scalar(select(func.count()).select_from(m.Domain)) == 0


@pytest.mark.parametrize("nul", ["\x00", "a\x00b"])
def test_nul_bytes_from_hostile_pages_are_stored_safely(admin, brand, worker, internet, nul):
    original = internet.fetch

    def fetch(domain):
        page = original(domain)
        page.title = nul
        return page
    internet.fetch = fetch
    assert scan(admin, brand, worker)["status"] == "completed"


def test_migrations_match_the_models():
    from alembic import command

    from phish_platform.manage import alembic_config
    command.check(alembic_config())


def test_health(admin, worker):
    assert admin.http.get("/api/health/ready").json()["worker"] == "not running"
    worker.beat()
    assert admin.http.get("/api/health/ready").json()["worker"] == "ok"
