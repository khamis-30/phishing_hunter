import os

os.environ["ENVIRONMENT"] = "test"
os.environ["DATABASE_URL"] = os.environ.get(
    "TEST_DATABASE_URL", "postgresql+psycopg://radar:radar@localhost:5432/radar_test"
)
os.environ["REDIS_URL"] = os.environ.get("TEST_REDIS_URL", "redis://localhost:6379/15")
os.environ["PUBLIC_ORIGIN"] = "http://testserver"
os.environ["CLOUDFLARE_API_TOKEN"] = "cf-secret-token"
os.environ["OTX_API_KEY"] = "otx-secret-key"
os.environ["ABUSEIPDB_API_KEY"] = "abuse-secret-key"

import csv
import io
from collections.abc import Callable, Iterator

import httpx
import pytest
import respx
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import text

from app import pipeline
from app.cache import get_redis
from app.config import get_settings
from app.db import get_engine, session_scope
from app.main import app
from app.models import Base, Organization, Role, User
from app.records import country_reference
from app.security import hash_password
from tests import payloads

PASSWORD = "a long test password"
HASH = hash_password(PASSWORD)


@pytest.fixture(scope="session", autouse=True)
def database() -> None:
    assert "test" in get_engine().url.database, "tests erase the database they use"
    with get_engine().begin() as c:
        c.execute(text("DROP SCHEMA public CASCADE"))
        c.execute(text("CREATE SCHEMA public"))
    command.upgrade(Config("alembic.ini"), "head")


@pytest.fixture(autouse=True)
def clean(database: None) -> Iterator[None]:
    names = ", ".join(t.name for t in Base.metadata.sorted_tables if t.name != "countries")
    with get_engine().begin() as c:
        c.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))
    get_redis().flushdb()
    with session_scope() as db:
        pipeline.seed(db)
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.providers.base.time.sleep", lambda _: None)
    # All 230 countries at the real request rate would take a minute.
    few = {c: country_reference()[c] for c in ("DE", "KE", "US")}
    monkeypatch.setattr("app.providers.ripe.country_reference", lambda: few)


@pytest.fixture
def web() -> Iterator[respx.MockRouter]:
    """Every outside request is answered from payloads. Anything unexpected fails the test."""
    with respx.mock(assert_all_called=False) as mock:
        mock.get(url__startswith="https://api.cloudflare.com/client/v4/radar/", name="cloudflare").mock(
            side_effect=_cloudflare
        )
        mock.get(url__startswith="https://stat.ripe.net/data/").mock(side_effect=_ripe)
        mock.get(url__startswith="https://otx.alienvault.com/api/v1/pulses/subscribed", name="otx").respond(
            json=payloads.PULSES
        )
        mock.get(url__startswith="https://otx.alienvault.com/api/v1/indicators/").respond(
            json={
                "pulse_info": {"count": 2, "pulses": [{"id": "p", "name": "Botnet"}]},
                "country_code": "NL",
                "asn": "AS64500 X",
            }
        )
        mock.get(url__startswith="https://api.abuseipdb.com/api/v2/blacklist").respond(
            json=payloads.BLACKLIST
        )
        mock.get(url__startswith="https://api.abuseipdb.com/api/v2/check").respond(
            json={
                "data": {
                    "ipAddress": "45.155.205.10",
                    "abuseConfidenceScore": 100,
                    "countryCode": "NL",
                    "totalReports": 9,
                }
            }
        )
        mock.get(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        ).respond(json=payloads.kev("CVE-2026-1000", "CVE-2026-1001"))
        mock.get("https://www.cisa.gov/cybersecurity-advisories/all.xml").respond(text=payloads.ALERTS)
        repo = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files"
        mock.get(f"{repo}/OT/white/changes.csv").respond(text=_changes("2026/icsa-26-001-01.json"))
        mock.get(f"{repo}/IT/white/changes.csv").respond(text=_changes("../../secrets.json"))
        mock.get(f"{repo}/OT/white/2026/icsa-26-001-01.json").respond(
            json=payloads.csaf("ICSA-26-001-01", "CVE-2026-1000", "CVE-2026-2000")
        )
        yield mock


def _changes(name: str) -> str:
    out = io.StringIO()
    csv.writer(out, quoting=csv.QUOTE_ALL).writerow([name, payloads.iso(70)])
    return out.getvalue()


def _cloudflare(request: httpx.Request) -> httpx.Response:
    assert request.headers["authorization"] == "Bearer cf-secret-token"
    answer = payloads.cloudflare_answer(request.url.path.removeprefix("/client/v4/radar/"))
    return httpx.Response(200, json=answer) if answer else httpx.Response(404, json={"success": False})


def _ripe(request: httpx.Request) -> httpx.Response:
    assert request.url.params["sourceapp"]
    return httpx.Response(
        200, json=payloads.ripe_answer(request.url.path.split("/")[2], dict(request.url.params))
    )


@pytest.fixture
def make_user() -> Callable[..., TestClient]:
    def make(role: Role = Role.ANALYST, email: str = "", org: str = "Org") -> TestClient:
        email = email or f"{role}@example.com"
        with session_scope() as db:
            organization = db.query(Organization).filter_by(name=org).one_or_none() or Organization(name=org)
            db.add(organization)
            db.flush()
            db.add(User(email=email, role=role, organization_id=organization.id, password_hash=HASH))
        client = TestClient(app, headers={"Origin": "http://testserver"}, raise_server_exceptions=False)
        response = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
        assert response.status_code == 200, response.text
        return client

    return make
