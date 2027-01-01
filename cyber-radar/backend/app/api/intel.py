import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select

from .. import queries as q
from ..config import get_settings
from ..engine.correlate import RULES
from ..models import (
    AnalystNote,
    AnomalyFinding,
    Category,
    Correlation,
    Country,
    EventObservation,
    IndicatorSighting,
    IntelEvent,
    Investigation,
    OutageEvent,
    RawRecord,
    Role,
    Series,
    ThreatIndicator,
    User,
)
from ..queries import Filters
from ..security import Analyst, CurrentUser, Db, audit

router = APIRouter(tags=["intelligence"])
Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0, le=100_000)]


@router.get("/overview")
def overview(user: CurrentUser, db: Db, days: Annotated[int, Query(ge=1, le=365)] = 30) -> dict[str, Any]:
    f = q.EventFilter(days=days)
    categories = q.count_by(db, IntelEvent.category, f)
    platform = [Category.STATISTICAL_ANOMALY, Category.BGP_ORIGIN_CHANGE]
    recent, _ = q.list_events(db, f, 12, sort="started_at")
    indicators = db.execute(
        select(func.count(), func.count().filter(ThreatIndicator.assessment == "corroborated")).select_from(
            ThreatIndicator
        )
    ).one()
    health = q.health_rows(db)
    return {
        "days": days,
        "generated_at": datetime.now(UTC),
        "totals": {
            "reported_events": sum(n for c, n in categories.items() if c not in platform),
            "platform_findings": sum(categories.get(c, 0) for c in platform),
            "active_anomalies": db.scalar(
                select(func.count()).where(
                    IntelEvent.is_ongoing,
                    IntelEvent.category.in_([Category.TRAFFIC_ANOMALY, Category.STATISTICAL_ANOMALY]),
                )
            ),
            "ongoing_outages": db.scalar(
                select(func.count()).where(IntelEvent.is_ongoing, IntelEvent.category == Category.OUTAGE)
            ),
            "outages": categories.get(Category.OUTAGE, 0),
            "bgp_anomalies": sum(categories.get(c, 0) for c in q.ROUTING),
            "indicators": indicators[0],
            "corroborated_indicators": indicators[1],
        },
        "by_category": categories,
        "by_assertion": q.count_by(db, IntelEvent.assertion, f),
        "by_severity": q.count_by(db, IntelEvent.severity, f),
        "by_provider": q.count_by(db, IntelEvent.provider_id, f),
        "timeline": q.timeline(db, f, "day" if days <= 90 else "week"),
        "history": q.timeline(db, q.EventFilter(days=730), "month"),
        "countries": q.by_country(db, f)[:15],
        "layer3_protocols": q.latest_breakdown(db, "layer3", "protocol"),
        "layer3_vectors": q.latest_breakdown(db, "layer3", "vector", limit=10),
        "layer3_series": q.series_data(db, "cf.layer3"),
        "layer7_series": q.series_data(db, "cf.layer7"),
        "recent": [q.event_summary(e) for e in recent],
        "health": health,
        "last_success_at": max((h["last_success_at"] for h in health if h["last_success_at"]), default=None),
    }


@router.get("/events")
def events(
    user: CurrentUser,
    db: Db,
    f: Filters,
    limit: Limit = 50,
    offset: Offset = 0,
    sort: Literal["started_at", "first_observed_at", "title", "confidence", "severity"] = "started_at",
    order: Literal["asc", "desc"] = "desc",
) -> dict[str, Any]:
    rows, total = q.list_events(db, f, limit, offset, sort, order)
    states = {
        i.event_id: i
        for i in db.scalars(
            select(Investigation).where(
                Investigation.organization_id == user.organization_id,
                Investigation.event_id.in_([r.id for r in rows]),
            )
        )
    }
    items = []
    for r in rows:
        state = states.get(r.id)
        items.append(
            {
                **q.event_summary(r),
                "investigation": {"status": state.status, "needs_review": state.needs_review}
                if state
                else None,
            }
        )
    return {"total": total, "items": items}


@router.get("/events/timeline")
def events_timeline(
    user: CurrentUser, db: Db, f: Filters, bucket: Literal["hour", "day", "week", "month"] = "day"
) -> list[dict[str, Any]]:
    return q.timeline(db, f, bucket)


@router.get("/events/facets")
def facets(user: CurrentUser, db: Db, f: Filters) -> dict[str, Any]:
    return {
        "category": q.count_by(db, IntelEvent.category, f),
        "assertion": q.count_by(db, IntelEvent.assertion, f),
        "severity": q.count_by(db, IntelEvent.severity, f),
        "provider": q.count_by(db, IntelEvent.provider_id, f),
    }


@router.get("/investigations")
def investigations(
    user: CurrentUser,
    db: Db,
    status: Literal["new", "investigating", "resolved", "dismissed"] | None = None,
    needs_review: bool | None = None,
    limit: Limit = 50,
    offset: Offset = 0,
) -> dict[str, Any]:
    where = [Investigation.organization_id == user.organization_id]
    if status:
        where.append(Investigation.status == status)
    if needs_review is not None:
        where.append(Investigation.needs_review == needs_review)
    rows = db.execute(
        select(Investigation, IntelEvent)
        .join(IntelEvent, IntelEvent.id == Investigation.event_id)
        .where(*where)
        .order_by(Investigation.needs_review.desc(), Investigation.updated_at.desc())
        .limit(limit)
        .offset(offset)
    ).unique()
    return {
        "total": db.scalar(select(func.count()).select_from(Investigation).where(*where)),
        "items": [
            {
                **q.event_summary(e),
                "investigation": {
                    "status": i.status,
                    "needs_review": i.needs_review,
                    "updated_at": i.updated_at,
                    "updated_by": i.updated_by,
                },
            }
            for i, e in rows
        ],
    }


def get_event(db: Db, event_id: uuid.UUID) -> IntelEvent:
    event = db.get(IntelEvent, event_id)
    if not event:
        raise HTTPException(404, "No such event")
    return event


def note_out(n: AnalystNote, user: User) -> dict[str, Any]:
    return {
        "id": n.id,
        "author": n.author,
        "body": n.body,
        "created_at": n.created_at,
        "can_delete": n.user_id == user.id or user.role == Role.ADMIN,
    }


def event_detail(db: Db, user: User, event: IntelEvent) -> dict[str, Any]:
    """Everything known about one event, with provider facts and platform analysis in separate parts."""
    observations = db.execute(
        select(EventObservation, RawRecord.url, RawRecord.sha256, RawRecord.fetched_at)
        .outerjoin(RawRecord, RawRecord.id == EventObservation.raw_record_id)
        .where(EventObservation.event_id == event.id)
        .order_by(EventObservation.observed_at.desc())
        .limit(100)
    ).all()
    links = db.scalars(
        select(Correlation)
        .where(or_(Correlation.event_a == event.id, Correlation.event_b == event.id))
        .order_by(Correlation.confidence.desc(), Correlation.id)
        .limit(50)
    ).all()
    others = {c.event_b if c.event_a == event.id else c.event_a for c in links}
    related = {e.id: e for e in db.scalars(select(IntelEvent).where(IntelEvent.id.in_(others))).unique()}
    indicators = db.scalars(
        select(ThreatIndicator)
        .join(IndicatorSighting, IndicatorSighting.indicator_id == ThreatIndicator.id)
        .where(IndicatorSighting.event_id == event.id)
        .order_by(ThreatIndicator.confidence.desc(), ThreatIndicator.id)
        .limit(200)
    ).unique()
    findings = db.scalars(
        select(AnomalyFinding)
        .where(AnomalyFinding.event_id == event.id)
        .order_by(AnomalyFinding.at)
        .limit(100)
    ).all()
    state = db.get(Investigation, (user.organization_id, event.id))
    notes = db.scalars(
        select(AnalystNote)
        .where(AnalystNote.event_id == event.id, AnalystNote.organization_id == user.organization_id)
        .order_by(AnalystNote.created_at)
    )
    key = event.attributes.get("series_key")
    return {
        **q.event_summary(event),
        "description": event.description,
        "references": [*dict.fromkeys(filter(None, [event.source_url, *event.references]))],
        "attributes": event.attributes,
        "severity_basis": event.severity_basis,
        "confidence_basis": event.confidence_basis,
        "provider_attribution": event.provider.attribution,
        "provider_limitations": event.provider.limitations,
        "observations": [
            {
                "observed_at": o.observed_at,
                "changes": o.changes,
                "content_hash": o.content_hash,
                "raw": {"url": url, "sha256": sha, "fetched_at": at} if url else None,
            }
            for o, url, sha, at in observations
        ],
        "indicators": [q.indicator_summary(i) for i in indicators],
        "analysis": {
            "correlations": [
                {
                    "rule": c.rule,
                    "rule_text": RULES.get(c.rule, c.rule),
                    "reason": c.reason,
                    "evidence": c.evidence,
                    "sources": c.sources,
                    "confidence": c.confidence,
                    "event": q.event_summary(related[c.event_b if c.event_a == event.id else c.event_a]),
                }
                for c in links
            ],
            "findings": [finding_out(x) for x in findings],
            "series": q.series_data(db, key) if key else None,
        },
        "investigation": {
            "status": state.status if state else "new",
            "needs_review": state.needs_review if state else False,
            "updated_at": state.updated_at if state else None,
            "updated_by": state.updated_by if state else "",
        },
        "notes": [note_out(n, user) for n in notes],
        "raw_retention_days": get_settings().raw_retention_days,
    }


@router.get("/events/{event_id}")
def event(event_id: uuid.UUID, user: CurrentUser, db: Db) -> dict[str, Any]:
    return event_detail(db, user, get_event(db, event_id))


class InvestigationChange(BaseModel):
    status: Literal["new", "investigating", "resolved", "dismissed"] | None = None
    needs_review: bool | None = None


@router.patch("/events/{event_id}/investigation")
def change_investigation(
    event_id: uuid.UUID, body: InvestigationChange, request: Request, user: Analyst, db: Db
) -> dict[str, Any]:
    event = get_event(db, event_id)
    state = db.get(Investigation, (user.organization_id, event.id))
    if not state:
        state = Investigation(
            organization_id=user.organization_id, event_id=event.id, status="new", needs_review=False
        )
        db.add(state)
    for name, value in body.model_dump(exclude_none=True).items():
        setattr(state, name, value)
    state.updated_by = user.email
    audit(db, request, user, "investigation_updated", str(event.id), **body.model_dump(exclude_none=True))
    db.commit()
    return {"status": state.status, "needs_review": state.needs_review, "updated_by": state.updated_by}


class NewNote(BaseModel):
    body: str = Field(min_length=1, max_length=10_000)


def add_note(db: Db, request: Request, user: User, body: str, **subject: Any) -> dict[str, Any]:
    note = AnalystNote(
        organization_id=user.organization_id, user_id=user.id, author=user.email, body=body, **subject
    )
    db.add(note)
    audit(db, request, user, "note_added", str(next(iter(subject.values()))))
    db.commit()
    return note_out(note, user)


@router.post("/events/{event_id}/notes", status_code=201)
def add_event_note(
    event_id: uuid.UUID, body: NewNote, request: Request, user: Analyst, db: Db
) -> dict[str, Any]:
    return add_note(db, request, user, body.body, event_id=get_event(db, event_id).id)


@router.delete("/notes/{note_id}", status_code=204)
def delete_note(note_id: int, request: Request, user: Analyst, db: Db) -> None:
    note = db.get(AnalystNote, note_id)
    if not note or note.organization_id != user.organization_id:
        raise HTTPException(404, "No such note")
    if note.user_id != user.id and user.role != Role.ADMIN:
        raise HTTPException(403, "Only the author or an administrator can delete a note")
    db.delete(note)
    audit(db, request, user, "note_deleted", str(note_id))
    db.commit()


# --- Map ---------------------------------------------------------------------


@router.get("/map")
def threat_map(user: CurrentUser, db: Db, f: Filters) -> dict[str, Any]:
    """Events drawn at country level. Events with no reported country are counted, not placed."""
    located = f.model_copy(update={"located": True})
    rows, total = q.list_events(db, located, 2000)
    all_events = db.scalar(q.apply(select(func.count(IntelEvent.id)), f)) or 0
    infrastructure = db.execute(
        select(ThreatIndicator.country_code, Country.name, func.count())
        .join(Country, Country.code == ThreatIndicator.country_code)
        .group_by(ThreatIndicator.country_code, Country.name)
        .order_by(func.count().desc())
    )
    points = {c.code: [c.lon, c.lat] for c in db.scalars(select(Country)) if c.lat is not None}
    return {
        "events": [q.event_summary(e) for e in rows],
        "located": total,
        "shown": len(rows),
        "without_location": all_events - total,
        "countries": q.by_country(db, f),
        "indicator_countries": [{"country": c, "name": n, "indicators": k} for c, n, k in infrastructure],
        "reference_points": points,
        "precision": "country",
    }


# --- Attacks -----------------------------------------------------------------

BREAKDOWNS = {
    "layer3": ("protocol", "vector", "bitrate", "duration", "industry"),
    "layer7": ("http_method", "mitigation_product", "http_version", "managed_rules", "industry"),
}


@router.get("/attacks/{layer}")
def attacks(layer: Literal["layer3", "layer7"], user: CurrentUser, db: Db) -> dict[str, Any]:
    health = next(h for h in q.health_rows(db) if h["dataset"] == f"{layer}_attacks")
    return {
        "layer": layer,
        "series": q.series_data(db, f"cf.{layer}"),
        "breakdowns": {d: q.latest_breakdown(db, layer, d) for d in BREAKDOWNS[layer]},
        "origins": q.latest_breakdown(db, layer, "location", "origin", 100),
        "targets": q.latest_breakdown(db, layer, "location", "target", 100),
        "health": health,
    }


@router.get("/traffic")
def traffic(user: CurrentUser, db: Db) -> dict[str, Any]:
    return {
        "series": [s for k in ("cf.http", "cf.dns", "cf.bots", "cf.bgp") if (s := q.series_data(db, k))],
        "breakdowns": [
            b
            for layer, d in (
                ("http", "bot_class"),
                ("bots", "bot_category"),
                ("dns", "query_type"),
                ("dns", "response_code"),
            )
            if (b := q.latest_breakdown(db, layer, d, limit=12))
        ],
    }


# --- Statistical anomalies ---------------------------------------------------


def finding_out(x: AnomalyFinding) -> dict[str, Any]:
    return {
        "id": x.id,
        "event_id": str(x.event_id) if x.event_id else None,
        "at": x.at,
        "method": x.method,
        "baseline": x.baseline,
        "observed": x.observed,
        "difference": x.difference,
        "score": x.score,
        "threshold": x.threshold,
        "sample_size": x.sample_size,
        "confidence": x.confidence,
        "explanation": x.explanation,
        "series_key": x.series.key,
        "series_title": x.series.title,
        "provider": x.series.provider_id,
        "unit": x.series.unit,
    }


@router.get("/anomalies")
def anomaly_list(
    user: CurrentUser,
    db: Db,
    days: Annotated[int, Query(ge=1, le=365)] = 30,
    limit: Limit = 50,
    offset: Offset = 0,
) -> dict[str, Any]:
    where = AnomalyFinding.at >= datetime.now(UTC) - timedelta(days=days)
    rows = db.scalars(
        select(AnomalyFinding).where(where).order_by(AnomalyFinding.at.desc()).limit(limit).offset(offset)
    )
    return {
        "total": db.scalar(select(func.count(AnomalyFinding.id)).where(where)),
        "series_monitored": db.scalar(select(func.count(Series.id))),
        "items": [finding_out(x) for x in rows],
    }


# --- Outages -----------------------------------------------------------------


@router.get("/outages/summary")
def outage_summary(
    user: CurrentUser, db: Db, days: Annotated[int, Query(ge=1, le=3650)] = 365
) -> dict[str, Any]:
    f = q.EventFilter(days=days, category=[Category.OUTAGE])
    causes = db.execute(
        q.apply(
            select(OutageEvent.cause, func.count()).join(IntelEvent, IntelEvent.id == OutageEvent.event_id), f
        )
        .group_by(OutageEvent.cause)
        .order_by(func.count().desc())
    )
    return {
        "causes": [{"cause": c, "count": n} for c, n in causes],
        "countries": q.by_country(db, f),
        "timeline": q.timeline(db, f, "day" if days <= 60 else "month"),
        "ongoing": q.list_events(db, q.EventFilter(category=[Category.OUTAGE], ongoing=True), 1)[1],
        "total": q.list_events(db, f, 1)[1],
    }
