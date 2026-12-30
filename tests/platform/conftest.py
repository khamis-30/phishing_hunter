"""Platform tests run against a real PostgreSQL. External services are always faked here.

Set PH_TEST_DATABASE_URL to a database that may be emptied. Without one these tests are skipped,
except in CI, where a missing database is an error.
"""
import os
import threading

import pytest

URL = os.environ.get("PH_TEST_DATABASE_URL", "")
if not URL:
    if os.environ.get("CI"):
        raise RuntimeError("PH_TEST_DATABASE_URL must be set in CI")
    collect_ignore_glob = ["test_*.py"]
else:
    os.environ["PH_DATABASE_URL"] = URL
    os.environ["PH_LOG_LEVEL"] = "ERROR"

    from alembic import command
    from fastapi.testclient import TestClient
    from sqlalchemy import text

    from phish_hunter.demo import _CLONE, _FAN, _OFFICIAL, DemoNetwork
    from phish_platform.api.app import app
    from phish_platform.db import engine, new_session
    from phish_platform.manage import alembic_config
    from phish_platform.models import Base
    from phish_platform.worker import Worker

    PASSWORD = "correct horse battery"

    @pytest.fixture(scope="session", autouse=True)
    def schema():
        with engine().begin() as c:
            c.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
        command.upgrade(alembic_config(), "head")

    @pytest.fixture(autouse=True)
    def empty(schema):
        yield
        with engine().begin() as c:
            c.execute(text(f"TRUNCATE {', '.join(t.name for t in Base.metadata.sorted_tables)} CASCADE"))

    @pytest.fixture
    def db():
        with new_session() as session:
            yield session

    class Person:
        """A signed-in browser: keeps its cookie and sends the CSRF token."""

        def __init__(self):
            self.http = TestClient(app, base_url="http://testserver")
            self.csrf = ""
            self.me = {}

        def call(self, method, path, status=200, **kw):
            headers = {"X-CSRF-Token": self.csrf, **kw.pop("headers", {})}
            reply = self.http.request(method, f"/api{path}", headers=headers, **kw)
            assert reply.status_code == status, (method, path, reply.status_code, reply.text[:500])
            kind = reply.headers.get("content-type", "")
            data = reply.json() if reply.content and kind == "application/json" else reply
            if isinstance(data, dict) and "csrf_token" in data:
                self.me, self.csrf = data, data["csrf_token"]
            return data

        def get(self, path, status=200, **kw):
            return self.call("GET", path, status, **kw)

        def post(self, path, json=None, status=200, **kw):
            return self.call("POST", path, status, json=json, **kw)

    @pytest.fixture
    def register():
        def make(email="ana@corp.com", organization="Corp"):
            person = Person()
            person.post("/auth/register", {"email": email, "name": email.split("@")[0].title(), "password": PASSWORD,
                                           "organization": organization}, 201)
            return person
        return make

    @pytest.fixture
    def admin(register):
        return register()

    @pytest.fixture
    def join(admin):
        """Add someone to the admin's organization with a role, through a real invitation."""
        def make(role, email=None):
            email = email or f"{role}@corp.com"
            link = admin.post("/invitations", {"email": email, "role": role}, 201)["link"]
            person = Person()
            person.post("/invitations/accept", {"token": link.split("#")[1], "name": role.title(), "password": PASSWORD})
            return person
        return make

    class FakeInternet(DemoNetwork):
        """Stands in for the real network in a real organization. Tests change `sites` to move time on."""

        demo = False
        lock = threading.Lock()

        def __init__(self):
            super().__init__()
            self.sites = {
                "paywell-login.com": (_CLONE, None, 3, True, b"nb"),
                "paywell.net": (_FAN, None, 2000, False, b""),
                "paywe11.com": (None, None, 400, False, b""),
            }
            self.certs = {}

        def fetch(self, domain):
            if domain == "paywell.com":
                from phish_hunter.page import parse
                return parse("https://paywell.com/", _OFFICIAL)
            return super().fetch(domain)

    @pytest.fixture
    def internet():
        return FakeInternet()

    @pytest.fixture
    def worker(internet):
        return Worker(slots=1, make_network=lambda: internet)

    @pytest.fixture
    def brand(admin):
        return admin.post("/brands", {"name": "Paywell", "primary_domain": "https://www.paywell.com/"}, 201)
