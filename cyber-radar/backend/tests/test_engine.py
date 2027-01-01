from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app import pipeline
from app.db import session_scope
from app.engine.stats import Thresholds, detect, rolling, seasonal, shift
from app.ingest import store_event
from app.models import AnomalyFinding, Correlation, EventObservation, IntelEvent, ThreatIndicator
from app.records import AsnRef, EventRecord, country_code, country_reference, normalize_indicator, to_utc
from tests import payloads

START = datetime(2026, 12, 1, tzinfo=UTC)
T = Thresholds()


def hourly(values):
    return [(START + timedelta(hours=i), float(v)) for i, v in enumerate(values)]


def test_rolling_finds_a_spike_with_its_arithmetic():
    (f,) = rolling(hourly([100, 102, 98, 101] * 20 + [300]), T, 48)
    assert f.observed == 300 and f.baseline == pytest.approx(100.25, abs=0.2)
    assert f.difference == f.observed - f.baseline
    assert f.score == pytest.approx(f.difference / f.spread)
    assert f.confidence == "high"


def test_quiet_and_flat_series_give_nothing():
    assert detect(hourly([100, 103, 97] * 40), T, False) == []
    assert detect(hourly([100] * 99 + [101]), T, False) == []  # a 1% ripple on a flat line
    assert detect(hourly([0] * 100), T, False) == []


def test_short_history_gives_nothing():
    assert detect(hourly([1] * 10 + [999]), T, False) == []


def test_a_long_event_does_not_become_the_baseline():
    found = rolling(hourly([100, 102, 98, 101] * 20 + [300] * 12), T, 48)
    assert len(found) == 12


def test_seasonal_ignores_the_daily_rhythm():
    day = [10] * 12 + [100] * 12
    wave = [v * (1 + 0.02 * (d % 3)) for d in range(10) for v in day]
    assert seasonal(hourly(wave), T, 48) == []
    wave[-20] = 90  # busy at a quiet hour: normal for the day, unusual for that hour
    assert [f.observed for f in seasonal(hourly(wave), T, 48)] == [90]


def test_shift_finds_a_new_level():
    (f,) = shift(hourly([50, 55, 45, 52] * 20 + [90] * 6), T)
    assert f.method == "shift" and f.observed == 90


def test_to_utc():
    assert to_utc("2026-01-01T02:00:00+02:00") == datetime(2026, 1, 1, tzinfo=UTC)
    assert to_utc("2026-01-01T00:00:00") == datetime(2026, 1, 1, tzinfo=UTC)
    assert to_utc(0).year == 1970
    for bad in (None, True, "", "soon", []):
        with pytest.raises((ValueError, TypeError)):
            to_utc(bad)


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        ("ip", "8.8.8.8", ("ipv4", "8.8.8.8")),
        ("ip", "2001:4860:4860::8888", ("ipv6", "2001:4860:4860::8888")),
        ("ip", "127.0.0.1", None),
        ("ip", "999.1.1.1", None),
        ("domain", "EXAMPLE.com.", ("domain", "example.com")),
        ("domain", "bücher.example", ("domain", "xn--bcher-kva.example")),
        ("domain", "localhost", None),
        ("url", "HTTPS://Example.com/A", ("url", "https://example.com/A")),
        ("url", "file:///etc/passwd", None),
        ("prefix", "8.8.8.1/24", ("prefix", "8.8.8.0/24")),
        ("cve", "cve-2026-1", None),
        ("hash", "A" * 64, ("hash", "a" * 64)),
        ("email", "a@b.c", None),
    ],
)
def test_normalize_indicator(kind, value, expected):
    assert normalize_indicator(kind, value) == expected


def test_countries_are_known_or_nothing():
    assert country_code("de") == "DE" and country_code("Germany") == "DE"
    assert country_code("XX") is None and country_code("") is None and country_code(None) is None
    ref = country_reference()
    assert ref["TV"]["lat"] is None  # no shape at this scale, so no made-up point
    assert all(
        -90 <= c["lat"] <= 90 and -180 <= c["lon"] <= 180 for c in ref.values() if c["lat"] is not None
    )


def record(**changes) -> EventRecord:
    base = {
        "external_id": "1",
        "category": "outage",
        "assertion": "provider_reported",
        "title": "T",
        "severity": "low",
        "severity_basis": "x",
        "started_at": "2026-12-01T00:00:00Z",
        "is_ongoing": True,
    }
    return EventRecord(**{**base, **changes})


def test_a_change_updates_the_event_and_keeps_history():
    for r in (record(), record(), record(is_ongoing=False, ended_at="2026-12-02T00:00:00Z", severity="high")):
        with session_scope() as db:
            store_event(db, "cisa", "kev", r, None)
    with session_scope() as db:
        event = db.scalars(select(IntelEvent)).one()
        assert event.severity == "high" and not event.is_ongoing
        rows = db.scalars(select(EventObservation).order_by(EventObservation.id)).all()
        assert len(rows) == 2
        assert rows[1].changes["severity"] == ["low", "high"]


def test_same_asn_on_updated_event_is_not_duplicated():
    for title in ("A", "B"):
        with session_scope() as db:
            from app.ingest import upsert_asns

            refs = [AsnRef(asn=64500), AsnRef(asn=64500)]
            upsert_asns(db, refs, "cisa")
            store_event(db, "cisa", "kev", record(title=title, asns=refs), None)
    with session_scope() as db:
        assert len(db.scalars(select(IntelEvent)).one().asns) == 1


def links(rule: str) -> list[Correlation]:
    with session_scope() as db:
        return list(db.scalars(select(Correlation).where(Correlation.rule == rule)))


def test_corroboration_needs_independent_sources(web):
    pipeline.collect("otx", "pulses")
    with session_scope() as db:
        i = db.scalars(select(ThreatIndicator).where(ThreatIndicator.value == "45.155.205.10")).one()
        assert i.assessment == "reported" and i.confidence == 35  # one provider, two authors
    pipeline.collect("abuseipdb", "blacklist")
    with session_scope() as db:
        i = db.scalars(select(ThreatIndicator).where(ThreatIndicator.value == "45.155.205.10")).one()
        assert i.assessment == "corroborated" and i.source_count == 2
        assert i.confidence == 60 + 20 + 5
        assert "abuseipdb, otx" in i.confidence_basis
    (link,) = links("shared_indicator")
    assert link.evidence["shared"] == ["45.155.205.10"] and "45.155.205.10" in link.reason


def test_vulnerabilities_link_across_sources(web):
    for dataset in ("kev", "advisories", "alerts"):
        pipeline.collect("cisa", dataset)
    pipeline.collect("otx", "pulses")
    found = links("shared_cve")
    assert all(c.evidence["shared"] == ["CVE-2026-1000"] for c in found)
    assert len(found) == 6  # every pair of the four records that name it
    assert ["cisa", "otx"] in [c.sources for c in found]


def test_provider_link_and_no_link_by_country_alone(web):
    pipeline.collect("cloudflare_radar", "outages")
    pipeline.collect("cloudflare_radar", "traffic_anomalies")
    (link,) = links("provider_link")
    assert link.confidence == 95
    pipeline.collect("ripe_ris", "country_visibility")  # also finds an event in Kenya
    with session_scope() as db:
        platform = db.scalars(select(IntelEvent.id).where(IntelEvent.provider_id == "platform")).all()
        assert platform
        assert (
            db.scalar(
                select(func.count()).where(
                    Correlation.event_a.in_(platform) | Correlation.event_b.in_(platform)
                )
            )
            == 0
        )


def test_network_and_time_overlap(web):
    pipeline.collect("cloudflare_radar", "bgp_hijacks")
    pipeline.collect("cloudflare_radar", "bgp_leaks")
    (link,) = links("same_network_time")
    assert link.evidence["asn"] == 64510 and "coincidence" in link.reason and link.confidence < 50


def test_anomaly_findings_show_everything(web):
    pipeline.collect("ripe_ris", "update_activity")
    with session_scope() as db:
        findings = db.scalars(select(AnomalyFinding)).all()
        assert findings
        f = findings[0]
        assert f.observed == 5000 and 100 < f.baseline < 110 and f.sample_size == 72
        assert "standard deviations above" in f.explanation
        event = db.get_one(IntelEvent, f.event_id)
        assert event.severity in ("low", "medium") and "not evidence of an attack" in event.description
    assert payloads.NOW - f.at == timedelta(hours=12)


@pytest.mark.parametrize(("fewest", "found"), [(0, True), (20, False)])
def test_a_few_extra_updates_are_not_a_finding(web, monkeypatch, fewest, found):
    answer = payloads.ripe_answer("bgp-update-activity", {"resource": "x"})
    for i, row in enumerate(answer["data"]["updates"]):
        row["announcements"] = 10 if i == 324 else 2 + i % 2
        row["withdrawals"] = 0
    monkeypatch.setattr(payloads, "ripe_answer", lambda *_: answer)
    monkeypatch.setattr("app.engine.anomalies.FEWEST_UPDATES", fewest)
    pipeline.collect("ripe_ris", "update_activity")
    with session_scope() as db:
        assert bool(db.scalar(select(func.count(AnomalyFinding.id)))) is found
