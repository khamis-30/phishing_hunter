"""Read queries shared by the API and the reports."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import Query
from pydantic import BaseModel, Field
from sqlalchemy import and_, case, exists, func, or_, select
from sqlalchemy.orm import Session

from .models import (
    Assertion,
    AttackObservation,
    Category,
    Country,
    EventAsn,
    EventLocation,
    IndicatorSighting,
    IntelEvent,
    LocationRole,
    ProviderHealth,
    Series,
    SeriesPoint,
    Severity,
    ThreatIndicator,
)

HISTORICAL_AFTER = timedelta(days=7)
ROUTING = (Category.BGP_HIJACK, Category.BGP_LEAK, Category.BGP_ORIGIN_CHANGE)


class EventFilter(BaseModel):
    category: list[Category] = []
    assertion: list[Assertion] = []
    severity: list[Severity] = []
    provider: list[str] = []
    country: list[Annotated[str, Field(pattern="^[A-Za-z]{2}$")]] = []
    asn: int | None = Field(default=None, ge=1, le=4294967295)
    q: str = Field(default="", max_length=200)
    days: int | None = Field(default=None, ge=1, le=3650)
    since: datetime | None = None
    until: datetime | None = None
    ongoing: bool | None = None
    located: bool | None = None


Filters = Annotated[EventFilter, Query()]


def like(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def apply(stmt: Any, f: EventFilter) -> Any:
    if f.category:
        stmt = stmt.where(IntelEvent.category.in_(f.category))
    if f.assertion:
        stmt = stmt.where(IntelEvent.assertion.in_(f.assertion))
    if f.severity:
        stmt = stmt.where(IntelEvent.severity.in_(f.severity))
    if f.provider:
        stmt = stmt.where(IntelEvent.provider_id.in_(f.provider))
    if f.country:
        codes = [c.upper() for c in f.country]
        stmt = stmt.where(
            exists().where(EventLocation.event_id == IntelEvent.id, EventLocation.country_code.in_(codes))
        )
    if f.located:
        stmt = stmt.where(exists().where(EventLocation.event_id == IntelEvent.id))
    if f.asn:
        stmt = stmt.where(exists().where(EventAsn.event_id == IntelEvent.id, EventAsn.asn == f.asn))
    if f.q.strip():
        term = like(f.q.strip())
        stmt = stmt.where(
            or_(IntelEvent.title.ilike(term, escape="\\"), IntelEvent.external_id.ilike(term, escape="\\"))
        )
    since = f.since or (datetime.now(UTC) - timedelta(days=f.days) if f.days else None)
    if since:
        # An event that began earlier still counts while it is ongoing.
        stmt = stmt.where(or_(IntelEvent.started_at >= since, IntelEvent.is_ongoing))
    if f.until:
        stmt = stmt.where(IntelEvent.started_at <= f.until)
    if f.ongoing is not None:
        stmt = stmt.where(IntelEvent.is_ongoing == f.ongoing)
    return stmt


def event_summary(e: IntelEvent) -> dict[str, Any]:
    end = e.ended_at or e.started_at
    return {
        "id": str(e.id),
        "external_id": e.external_id,
        "provider": e.provider_id,
        "provider_name": e.provider.name,
        "dataset": e.dataset,
        "category": e.category,
        "assertion": e.assertion,
        "verification": e.verification,
        "title": e.title,
        "severity": e.severity,
        "confidence": e.confidence,
        "started_at": e.started_at,
        "ended_at": e.ended_at,
        "is_ongoing": e.is_ongoing,
        "is_historical": not e.is_ongoing and end < datetime.now(UTC) - HISTORICAL_AFTER,
        "first_observed_at": e.first_observed_at,
        "last_observed_at": e.last_observed_at,
        "source_url": e.source_url,
        "locations": [
            {
                "country": x.country_code,
                "name": x.country.name,
                "role": x.role,
                "method": x.method,
                "confidence": x.confidence,
            }
            for x in e.locations
        ],
        "asns": [
            {"asn": x.asn, "name": x.entity.name, "country": x.entity.country_code, "role": x.role}
            for x in e.asns
        ],
        "bgp": {
            "kind": e.bgp.kind,
            "prefixes": [str(p) for p in e.bgp.prefixes],
            "expected_origins": e.bgp.expected_origins,
            "observed_origins": e.bgp.observed_origins,
            "peer_count": e.bgp.peer_count,
            "message_count": e.bgp.message_count,
            "prefix_count": e.bgp.prefix_count,
            "rpki": e.bgp.rpki,
        }
        if e.bgp
        else None,
        "outage": {"cause": e.outage.cause, "type": e.outage.outage_type, "scope": e.outage.scope}
        if e.outage
        else None,
    }


SORTS = {
    "started_at": IntelEvent.started_at,
    "first_observed_at": IntelEvent.first_observed_at,
    "title": IntelEvent.title,
    "confidence": IntelEvent.confidence,
    "severity": case({s: i for i, s in enumerate(reversed(Severity))}, value=IntelEvent.severity),
}


def list_events(
    db: Session,
    f: EventFilter,
    limit: int = 50,
    offset: int = 0,
    sort: str = "started_at",
    order: Literal["asc", "desc"] = "desc",
) -> tuple[list[IntelEvent], int]:
    total = db.scalar(apply(select(func.count(IntelEvent.id)), f)) or 0
    column = SORTS[sort]
    ordering = column.desc().nulls_last() if order == "desc" else column.asc().nulls_last()
    rows = db.scalars(
        apply(select(IntelEvent), f).order_by(ordering, IntelEvent.id).limit(limit).offset(offset)
    )
    return list(rows.unique()), total


def count_by(db: Session, column: Any, f: EventFilter) -> dict[str, int]:
    return {
        str(k): n for k, n in db.execute(apply(select(column, func.count(IntelEvent.id)), f).group_by(column))
    }


def timeline(
    db: Session, f: EventFilter, bucket: Literal["hour", "day", "week", "month"]
) -> list[dict[str, Any]]:
    at = func.date_trunc(bucket, IntelEvent.started_at, "UTC")
    stmt = apply(select(at, IntelEvent.category, func.count(IntelEvent.id)), f)
    rows: dict[datetime, dict[str, Any]] = {}
    for when, category, n in db.execute(stmt.group_by(at, IntelEvent.category).order_by(at)):
        rows.setdefault(when, {"at": when})[str(category)] = n
    return list(rows.values())


def by_country(db: Session, f: EventFilter) -> list[dict[str, Any]]:
    role = EventLocation.role
    stmt = apply(
        select(
            EventLocation.country_code,
            Country.name,
            func.count(func.distinct(IntelEvent.id)),
            func.count(func.distinct(IntelEvent.id)).filter(role == LocationRole.AFFECTED),
            func.count(func.distinct(IntelEvent.id)).filter(role == LocationRole.ORIGIN_INFRASTRUCTURE),
            func.count(func.distinct(IntelEvent.id)).filter(role == LocationRole.TARGETED),
        )
        .join(EventLocation, EventLocation.event_id == IntelEvent.id)
        .join(Country, Country.code == EventLocation.country_code),
        f,
    ).group_by(EventLocation.country_code, Country.name)
    rows = [
        {"country": c, "name": name, "events": n, "affected": a, "origin_infrastructure": o, "targeted": t}
        for c, name, n, a, o, t in db.execute(stmt)
    ]
    return sorted(rows, key=lambda r: -r["events"])


def latest_breakdown(
    db: Session, layer: str, dimension: str, direction: str = "", limit: int = 20
) -> dict[str, Any] | None:
    match = and_(
        AttackObservation.layer == layer,
        AttackObservation.dimension == dimension,
        AttackObservation.direction == direction,
    )
    newest = select(func.max(AttackObservation.window_end)).where(match).scalar_subquery()
    rows = db.scalars(
        select(AttackObservation)
        .where(match, AttackObservation.window_end == newest)
        .order_by(AttackObservation.value.desc())
        .limit(limit)
    ).all()
    if not rows:
        return None
    return {
        "dimension": dimension,
        "direction": direction,
        "unit": rows[0].unit,
        "window_start": rows[0].window_start,
        "window_end": rows[0].window_end,
        "provider": rows[0].provider_id,
        "collected_at": rows[0].collected_at,
        "rows": [{"key": r.key, "label": r.label, "value": r.value} for r in rows],
    }


def series_data(db: Session, key: str, days: int = 90) -> dict[str, Any] | None:
    s = db.scalar(select(Series).where(Series.key == key))
    if not s:
        return None
    since = datetime.now(UTC) - timedelta(days=days)
    points = db.execute(
        select(SeriesPoint.at, SeriesPoint.value)
        .where(SeriesPoint.series_id == s.id, SeriesPoint.at >= since)
        .order_by(SeriesPoint.at)
    ).all()
    return {
        "key": s.key,
        "title": s.title,
        "unit": s.unit,
        "normalization": s.normalization,
        "interval_seconds": s.interval_seconds,
        "provider": s.provider_id,
        "source_url": s.source_url,
        "updated_at": s.updated_at,
        "points": [{"at": a, "value": v} for a, v in points],
    }


def health_rows(db: Session) -> list[dict[str, Any]]:
    now = datetime.now(UTC)
    rows = []
    for h in db.scalars(select(ProviderHealth).order_by(ProviderHealth.provider_id, ProviderHealth.dataset)):
        age = (now - h.last_success_at).total_seconds() if h.last_success_at else None
        rows.append(
            {
                "provider": h.provider_id,
                "dataset": h.dataset,
                "label": h.label,
                "timeliness": h.timeliness,
                "interval_seconds": h.interval_seconds,
                "status": h.status,
                "stale": age is not None and age > h.interval_seconds * 2.5,
                "last_attempt_at": h.last_attempt_at,
                "last_success_at": h.last_success_at,
                "data_as_of": h.data_as_of,
                "last_error": h.last_error,
                "consecutive_failures": h.consecutive_failures,
                "records_last_run": h.records_last_run,
            }
        )
    return rows


class IndicatorFilter(BaseModel):
    type: list[Literal["ipv4", "ipv6", "domain", "url", "cve", "hash", "prefix"]] = []
    provider: list[str] = []
    assessment: Literal["reported", "corroborated"] | None = None
    country: Annotated[str, Field(pattern="^[A-Za-z]{2}$")] | None = None
    asn: int | None = Field(default=None, ge=1, le=4294967295)
    min_confidence: int = Field(default=0, ge=0, le=100)
    q: str = Field(default="", max_length=300)
    days: int | None = Field(default=None, ge=1, le=3650)


def apply_indicators(stmt: Any, f: IndicatorFilter) -> Any:
    t = ThreatIndicator
    if f.type:
        stmt = stmt.where(t.type.in_(f.type))
    if f.provider:
        stmt = stmt.where(
            exists().where(
                IndicatorSighting.indicator_id == t.id, IndicatorSighting.provider_id.in_(f.provider)
            )
        )
    if f.assessment:
        stmt = stmt.where(t.assessment == f.assessment)
    if f.country:
        stmt = stmt.where(t.country_code == f.country.upper())
    if f.asn:
        stmt = stmt.where(t.asn == f.asn)
    if f.min_confidence:
        stmt = stmt.where(t.confidence >= f.min_confidence)
    if f.q.strip():
        stmt = stmt.where(t.value.ilike(like(f.q.strip()), escape="\\"))
    if f.days:
        stmt = stmt.where(t.last_observed >= datetime.now(UTC) - timedelta(days=f.days))
    return stmt


def indicator_summary(i: ThreatIndicator) -> dict[str, Any]:
    return {
        "id": i.id,
        "type": i.type,
        "value": i.value,
        "first_observed": i.first_observed,
        "last_observed": i.last_observed,
        "source_count": i.source_count,
        "assessment": i.assessment,
        "confidence": i.confidence,
        "confidence_basis": i.confidence_basis,
        "country": i.country_code,
        "geo_method": i.geo_method,
        "asn": i.asn,
        "asn_name": i.entity.name if i.entity else "",
        "network": str(i.network) if i.network else None,
    }


def provider_counts(db: Session) -> dict[str, dict[str, int]]:
    events = db.execute(select(IntelEvent.provider_id, func.count()).group_by(IntelEvent.provider_id)).all()
    seen = db.execute(
        select(
            IndicatorSighting.provider_id, func.count(func.distinct(IndicatorSighting.indicator_id))
        ).group_by(IndicatorSighting.provider_id)
    ).all()
    out: dict[str, dict[str, int]] = {}
    for p, n in events:
        out.setdefault(p, {"events": 0, "indicators": 0})["events"] = n
    for p, n in seen:
        out.setdefault(p, {"events": 0, "indicators": 0})["indicators"] = n
    return out
