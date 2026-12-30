import pytest
from sqlalchemy import select

from phish_platform.config import Settings
from phish_platform.models import AuditEvent, LoginSession, User

from .conftest import PASSWORD, Person


def test_register_login_logout(admin, db):
    assert admin.me["organization"]["role"] == "admin"
    user = db.scalar(select(User))
    assert user.password_hash.startswith("$argon2id$") and PASSWORD not in user.password_hash
    cookie = admin.http.cookies.get("ph_session")
    assert cookie not in [s.token_hash for s in db.scalars(select(LoginSession))]
    admin.post("/auth/logout", status=204)
    thief = Person()
    thief.http.cookies.set("ph_session", cookie)  # A copied cookie is useless after signing out.
    thief.get("/auth/me", 401)
    admin.post("/auth/login", {"email": "ANA@corp.com", "password": PASSWORD})
    admin.get("/auth/me")


def test_cookie_flags():
    reply = Person().http.post("/api/auth/register", json={"email": "a@b.co", "name": "A", "password": PASSWORD, "organization": "B"})
    cookie = reply.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_login_failures_look_the_same_and_are_limited(admin):
    bad = Person()
    wrong = bad.post("/auth/login", {"email": "ana@corp.com", "password": "wrong"}, 401)
    missing = bad.post("/auth/login", {"email": "nobody@corp.com", "password": "wrong"}, 401)
    assert wrong == missing
    for _ in range(9):
        bad.post("/auth/login", {"email": "ana@corp.com", "password": "wrong"}, 401)
    reply = bad.post("/auth/login", {"email": "ana@corp.com", "password": PASSWORD}, 429)
    assert "Too many" in reply["error"]["message"]


@pytest.mark.parametrize("password", ["short", "aaaaaaaaaaaaaa", "password12345!", "somebody-2026-x", "1234567890123"])
def test_weak_passwords_are_refused(password):
    reply = Person().post("/auth/register", {"email": "somebody@corp.com", "name": "S", "password": password, "organization": "O"}, 422)
    assert "password" in reply["error"]["fields"]


def test_errors_never_repeat_what_was_sent():
    text = Person().post("/auth/register", {"email": "x", "password": "my-secret-value"}, 422)
    assert "my-secret-value" not in str(text)


def test_csrf_token_is_required(admin):
    admin.csrf = ""
    admin.post("/brands", {"name": "X", "primary_domain": "x-brand.com"}, 403)
    admin.csrf = "wrong"
    admin.post("/brands", {"name": "X", "primary_domain": "x-brand.com"}, 403)


def test_change_password_signs_out_other_devices(admin):
    other = Person()
    other.post("/auth/login", {"email": "ana@corp.com", "password": PASSWORD})
    admin.post("/auth/password", {"current_password": "nope", "new_password": "another long phrase"}, 422)
    admin.post("/auth/password", {"current_password": PASSWORD, "new_password": "another long phrase"}, 204)
    admin.get("/auth/me")
    other.get("/auth/me", 401)


VIEWER_MAY_NOT = [("POST", "/brands", {"name": "N", "primary_domain": "n-brand.com"}), ("PUT", "/brands/{b}", {"name": "N", "primary_domain": "paywell.com"}),
                  ("DELETE", "/brands/{b}", None), ("POST", "/brands/{b}/scans", {}), ("POST", "/scans/{b}/cancel", None),
                  ("POST", "/scans/{b}/retry", None), ("PATCH", "/domains/{b}/case", {"status": "resolved"}),
                  ("POST", "/domains/{b}/notes", {"body": "x"}), ("DELETE", "/domains/{b}/notes/{b}", None)]
ADMIN_ONLY = [("PATCH", "/organization", {"name": "Mine"}), ("POST", "/invitations", {"email": "x@y.com", "role": "admin"}), ("GET", "/invitations", None),
              ("GET", "/audit", None), ("PATCH", "/members/{b}", {"role": "admin"}), ("DELETE", "/members/{b}", None), ("DELETE", "/organizations/demo", None)]


def test_roles_are_enforced_by_the_server(admin, join, brand):
    viewer, analyst = join("viewer"), join("analyst")
    viewer.get("/brands"), viewer.get("/overview"), viewer.get("/domains")
    for method, path, body in VIEWER_MAY_NOT + ADMIN_ONLY:
        viewer.call(method, path.replace("{b}", brand["id"]), 403, json=body)
    for method, path, body in ADMIN_ONLY:
        analyst.call(method, path.replace("{b}", brand["id"]), 403, json=body)
    assert all("email" not in m for m in viewer.get("/members"))


def test_every_route_needs_a_login():
    from phish_platform.api.app import app
    public = {"/api/auth/config", "/api/auth/login", "/api/auth/register", "/api/invitations/lookup", "/api/invitations/accept",
              "/api/health/live", "/api/health/ready"}
    checked = 0
    for path, methods in app.openapi()["paths"].items():
        for method in methods:
            if path in public:
                continue
            url = path.replace("{fmt}", "json")
            while "{" in url:
                url = url[:url.index("{")] + "00000000-0000-0000-0000-000000000000" + url[url.index("}") + 1:]
            Person().call(method.upper(), url.removeprefix("/api"), 401)
            checked += 1
    assert checked > 25


def test_removed_or_demoted_people_lose_access_at_once(admin, join):
    analyst = join("analyst")
    uid = analyst.me["user"]["id"]
    admin.call("PATCH", f"/members/{uid}", json={"role": "viewer"})
    analyst.post("/brands", {"name": "N", "primary_domain": "n-brand.com"}, 403)
    admin.call("DELETE", f"/members/{uid}", 204)
    analyst.get("/brands", 401)


def test_the_last_admin_cannot_leave(admin):
    uid = admin.me["user"]["id"]
    admin.call("PATCH", f"/members/{uid}", 409, json={"role": "viewer"})
    admin.call("DELETE", f"/members/{uid}", 409)


def test_invitations_work_once_and_can_be_revoked(admin, register):
    made = admin.post("/invitations", {"email": "new@corp.com", "role": "analyst"}, 201)
    token = made["link"].split("#")[1]
    assert "token" not in str(admin.get("/invitations"))
    person = Person()
    assert person.post("/invitations/lookup", {"token": token})["organization"] == "Corp"
    person.post("/invitations/accept", {"token": token, "name": "New", "password": PASSWORD})
    Person().post("/invitations/accept", {"token": token, "name": "Again", "password": PASSWORD}, 404)
    made = admin.post("/invitations", {"email": "late@corp.com", "role": "viewer"}, 201)
    admin.call("DELETE", f"/invitations/{made['id']}", 204)
    Person().post("/invitations/lookup", {"token": made["link"].split("#")[1]}, 404)


def test_an_invitation_does_not_take_over_an_existing_account(admin, register):
    register("bo@else.com", "Else")
    token = admin.post("/invitations", {"email": "bo@else.com", "role": "admin"}, 201)["link"].split("#")[1]
    Person().post("/invitations/accept", {"token": token, "name": "Bo", "password": "a guess at a password"}, 401)
    person = Person()
    person.post("/invitations/accept", {"token": token, "password": PASSWORD})
    assert {o["name"] for o in person.me["organizations"]} == {"Else", "Corp"}


def test_audit_log(admin, brand, db):
    actions = [e["action"] for e in admin.get("/audit")["items"]]
    assert "account.registered" in actions and "brand.created" in actions
    assert PASSWORD not in str([e.detail for e in db.scalars(select(AuditEvent))])


def test_security_headers_and_limits(admin):
    reply = admin.http.get("/api/health/live")
    assert reply.headers["x-content-type-options"] == "nosniff" and reply.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in reply.headers["content-security-policy"]
    admin.post("/brands", {"name": "x" * 400_000, "primary_domain": "x.com"}, 413)
    assert admin.get("/nothing", 404)["error"]["message"]


def test_production_refuses_unsafe_settings():
    with pytest.raises(ValueError, match="database password"):
        Settings(env="production", public_url="https://x.com",
                 database_url="postgresql+psycopg://phish:phish-hunter-local-only@db/x")
    with pytest.raises(ValueError, match="https"):
        Settings(env="production", database_url="postgresql+psycopg://a:realone@db/x", public_url="http://x.com")
    assert Settings(env="production", database_url="postgresql+psycopg://a:realone@db/x", public_url="https://x.com").cookies_secure
