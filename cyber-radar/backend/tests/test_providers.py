import httpx
import pytest
from sqlalchemy import func, select

from app import pipeline
from app.db import session_scope
from app.models import (
    AttackObservation,
    CollectionRun,
    IntelEvent,
    NetworkPrefix,
    ProviderHealth,
    RawRecord,
    Series,
    SeriesPoint,
    ThreatIndicator,
)
from app.providers import cisa, cloudflare, otx
from app.providers.base import Limit, ProviderClient, ProviderError
from app.providers.registry import PROVIDERS
from tests import payloads


def events(provider: str) -> dict[str, IntelEvent]:
    with session_scope() as db:
        return {
            e.external_id: e
            for e in db.scalars(select(IntelEvent).where(IntelEvent.provider_id == provider)).unique()
        }


def health(provider: str, dataset: str) -> ProviderHealth:
    with session_scope() as db:
        return db.get_one(ProviderHealth, (provider, dataset))


@pytest.mark.parametrize(
    "dataset", [(p, d.id) for p, s in PROVIDERS.items() for d in s.datasets if d.collect]
)
def test_every_dataset_collects_and_is_idempotent(web, dataset):
    first = pipeline.collect(*dataset)
    assert first["status"] == "ok", health(*dataset).last_error
    assert first["fetched"] > 0
    with session_scope() as db:
        before = {
            m: db.scalar(select(func.count()).select_from(m))
            for m in (IntelEvent, ThreatIndicator, SeriesPoint, AttackObservation)
        }
    second = pipeline.collect(*dataset)
    assert (second["created"], second["updated"]) == (0, 0)
    with session_scope() as db:
        assert before == {m: db.scalar(select(func.count()).select_from(m)) for m in before}


def test_cloudflare_anomalies_keep_provider_verdict(web):
    result = pipeline.collect("cloudflare_radar", "traffic_anomalies")
    assert result["rejected"] == 1
    found = events("cloudflare_radar")
    assert found["anom-1"].assertion == "provider_reported"
    assert found["anom-2"].assertion == "unverified"
    assert found["anom-2"].is_ongoing and not found["anom-1"].is_ongoing
    # An ASN's registration country is a weak clue and is labelled as one.
    assert [(x.country_code, x.confidence) for x in found["anom-2"].locations] == [("BR", "low")]
    assert "not by itself an attack" in found["anom-1"].description


def test_cloudflare_outage_cause_and_unsafe_link(web):
    pipeline.collect("cloudflare_radar", "outages")
    found = events("cloudflare_radar")
    assert found["out-1"].outage.cause == "CABLE_CUT" and found["out-1"].severity == "high"
    assert found["out-2"].source_url.startswith("https://radar.cloudflare.com")


def test_an_unsafe_link_is_replaced():
    record = cloudflare.outage(
        payloads.OUTAGES["result"]["annotations"][0] | {"linkedUrl": "javascript:alert(1)"}
    )
    assert record.source_url == "https://radar.cloudflare.com/outage-center"


def test_hijacks_follow_confidence_and_separate_roles(web):
    pipeline.collect("cloudflare_radar", "bgp_hijacks")
    found = events("cloudflare_radar")
    strong, weak = found["9001"], found["9002"]
    assert strong.title.startswith("Possible origin hijack")
    assert (strong.assertion, strong.severity, strong.confidence) == ("provider_reported", "high", 90)
    assert (weak.assertion, weak.severity) == ("unverified", "low")
    assert {(x.country_code, x.role) for x in strong.locations} == {
        ("DE", "origin_infrastructure"),
        ("FR", "affected"),
    }
    assert strong.bgp.rpki == {"provider_tags": ["rpki_new_origin_invalid"]}


def test_scaled_series_are_replaced_and_labelled(web):
    pipeline.collect("cloudflare_radar", "layer3_attacks")
    with session_scope() as db:
        s = db.scalars(select(Series).where(Series.key == "cf.layer3")).one()
        assert s.normalization == "MIN0_MAX" and "Relative" in s.unit
        shares = db.scalars(select(AttackObservation).where(AttackObservation.dimension == "protocol")).all()
        assert {a.key: a.value for a in shares}["UDP"] == 71.2
        # XX is not a country, so it is left out instead of being placed somewhere.
        assert db.scalar(select(func.count()).where(AttackObservation.key == "XX")) == 0


def test_date_range_can_be_an_object():
    assert cloudflare._window({"dateRange": {"startTime": "a", "endTime": "b"}}) == ("a", "b")


def test_ripe_origins_and_country_drop(web):
    pipeline.collect("ripe_ris", "origins")
    with session_scope() as db:
        p = db.get_one(NetworkPrefix, "193.0.0.0/21")
        assert p.origins == [3333] and p.rpki_status == "valid"
    pipeline.collect("ripe_ris", "country_visibility")
    drops = [e for e in events("platform").values() if "Kenya" in e.title]
    assert len(drops) == 1
    assert drops[0].title.startswith("Unusual drop") and drops[0].assertion == "detected_anomaly"
    assert drops[0].locations[0].country_code == "KE" and drops[0].locations[0].confidence == "low"


def test_otx_normalizes_and_rejects(web):
    pipeline.collect("otx", "pulses")
    with session_scope() as db:
        values = set(db.execute(select(ThreatIndicator.type, ThreatIndicator.value)).all())
    assert ("domain", "bad.example.com") in values and ("ipv4", "45.155.205.10") in values
    assert not any(v == "192.168.1.1" for _, v in values)
    pulse = events("otx")["pulse-a"]
    assert pulse.references == ["https://example.org/a"]
    assert [x.country_code for x in pulse.locations] == ["DE"]  # Atlantis is not a country


def test_otx_asks_only_for_changes(web):
    pipeline.collect("otx", "pulses")
    pipeline.collect("otx", "pulses")
    calls = [c.request.url.params["modified_since"] for c in web.calls]
    assert calls[1] > calls[0]


def test_abuseipdb_keeps_geolocation_caveat(web):
    result = pipeline.collect("abuseipdb", "blacklist")
    assert result["rejected"] == 1
    with session_scope() as db:
        i = db.scalars(select(ThreatIndicator).where(ThreatIndicator.value == "103.21.244.9")).one()
        assert (i.country_code, i.confidence, i.assessment) == ("VN", 54, "reported")
        assert "not who controls it" in i.geo_method


def test_kev_falls_back_to_cisa_mirror(web):
    web.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json").respond(
        403
    )
    web.get(
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
    ).respond(json=payloads.kev("CVE-2026-1000", ransomware="Known"))
    assert pipeline.collect("cisa", "kev")["status"] == "degraded"
    assert "GitHub mirror" in health("cisa", "kev").last_error
    found = events("cisa")["CVE-2026-1000"]
    assert (found.assertion, found.severity) == ("confirmed", "critical")
    assert found.locations == []


def test_advisory_paths_are_checked(web):
    pipeline.collect("cisa", "advisories")
    assert list(events("cisa")) == ["ICSA-26-001-01"]
    assert not any("secrets" in str(c.request.url) for c in web.calls)


def test_alert_feed_skips_duplicates_and_rejects_entities():
    parsed, bad = cisa.parse_alerts(payloads.ALERTS)
    assert bad == 0 and len(parsed) == 1
    assert parsed[0].description == "CISA added CVE-2026-1000 & more"
    with pytest.raises(ProviderError):
        cisa.parse_alerts('<!DOCTYPE x [<!ENTITY a "b">]><rss/>')


# --- Failure handling --------------------------------------------------------


def client(**extra) -> ProviderClient:
    return ProviderClient("test", "https://provider.test", **extra)


def test_retries_then_succeeds(web):
    route = web.get("https://provider.test/x")
    route.side_effect = [
        httpx.Response(503),
        httpx.ConnectTimeout("slow"),
        httpx.Response(200, json={"a": 1}),
    ]
    assert client().get_json("x") == {"a": 1}


@pytest.mark.parametrize(
    ("response", "kind", "calls"),
    [
        (httpx.Response(401), "auth", 1),
        (httpx.Response(404), "unavailable", 1),
        (httpx.Response(500), "unavailable", 3),
        (httpx.Response(429, headers={"retry-after": "3600"}), "rate_limited", 1),
        (httpx.Response(302, headers={"location": "http://169.254.169.254/"}), "invalid_response", 1),
        (httpx.Response(200, text="<html>"), "invalid_response", 1),
    ],
)
def test_error_kinds(web, response, kind, calls):
    route = web.get("https://provider.test/x").mock(return_value=response)
    with pytest.raises(ProviderError) as error:
        client().get_json("x")
    assert error.value.kind == kind and route.call_count == calls


def test_local_limit_stops_requests(web):
    route = web.get("https://provider.test/x").respond(json={})
    limited = client(limits=(Limit(2, 3600),), max_wait=0)
    limited.get("x")
    limited.get("x")
    with pytest.raises(ProviderError, match="budget"):
        limited.get("x")
    assert route.call_count == 2


def test_one_failed_provider_does_not_stop_others(web):
    web["cloudflare"].mock(side_effect=None).respond(403)
    assert pipeline.collect("cloudflare_radar", "outages")["status"] == "error"
    assert pipeline.collect("cisa", "kev")["status"] == "ok"
    h = health("cloudflare_radar", "outages")
    assert h.consecutive_failures == 1 and h.last_success_at is None
    assert "cf-secret-token" not in h.last_error
    assert events("cloudflare_radar") == {}


def test_changed_response_format_is_an_error_not_an_empty_success(web):
    web["cloudflare"].mock(side_effect=None).respond(json=payloads.cf({"renamed": []}))
    assert pipeline.collect("cloudflare_radar", "outages")["status"] == "error"
    web["otx"].respond(json={"results": [{"id": 1}], "next": None})
    assert pipeline.collect("otx", "pulses")["status"] == "error"


def test_a_crash_is_recorded_without_details(web, monkeypatch):
    def boom(*_):
        raise RuntimeError("postgres://user:password@host")

    monkeypatch.setattr(pipeline, "store_batch", boom)
    assert pipeline.collect("cisa", "kev")["status"] == "error"
    with session_scope() as db:
        assert "password" not in db.scalars(select(CollectionRun)).one().error


def test_missing_credentials_are_reported_and_nothing_is_requested(web, monkeypatch):
    monkeypatch.setenv("OTX_API_KEY", "")
    pipeline.get_settings.cache_clear()
    assert ("otx", "pulses") not in pipeline.due()
    assert health("otx", "pulses").status == "not_configured"
    assert pipeline.collect("otx", "pulses") == {"status": "skipped"}
    assert not web.calls


def test_partial_cloudflare_failure_is_degraded(web):
    answer = web["cloudflare"].side_effect
    web["cloudflare"].side_effect = lambda r: (
        httpx.Response(404) if r.url.path.endswith("/VECTOR") else answer(r)
    )
    assert pipeline.collect("cloudflare_radar", "layer3_attacks")["status"] == "degraded"
    with session_scope() as db:
        assert db.scalar(select(func.count()).where(AttackObservation.dimension == "protocol")) == 4


def test_raw_payload_is_kept_once_for_audit(web):
    pipeline.collect("cloudflare_radar", "outages")
    pipeline.collect("cloudflare_radar", "outages")
    with session_scope() as db:
        raw = db.scalars(select(RawRecord)).one()
        assert raw.payload == payloads.OUTAGES["result"]


def test_lookup_escapes_values(web):
    otx.lookup("url", "http://x.test/../../user/me")
    assert "%2F..%2F" in str(web.calls[-1].request.url)
