import ipaddress
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy import func, select

from .. import queries as q
from ..models import AnalystNote, Asn, IndicatorSighting, IntelEvent, ThreatIndicator
from ..pipeline import set_network
from ..providers import abuseipdb, otx, ripe
from ..providers.base import ProviderError
from ..providers.registry import PROVIDERS, readiness
from ..security import Analyst, CurrentUser, Db, audit, rate_limit
from .intel import Limit, NewNote, Offset, add_note, note_out

router = APIRouter(tags=["indicators"])


@router.get("/indicators")
def indicators(
    user: CurrentUser,
    db: Db,
    f: Annotated[q.IndicatorFilter, Query()],
    limit: Limit = 50,
    offset: Offset = 0,
    sort: Literal["last_observed", "confidence", "source_count", "value"] = "last_observed",
    order: Literal["asc", "desc"] = "desc",
) -> dict[str, Any]:
    column = getattr(ThreatIndicator, sort)
    rows = db.scalars(
        q.apply_indicators(select(ThreatIndicator), f)
        .order_by(column.desc() if order == "desc" else column.asc(), ThreatIndicator.id)
        .limit(limit)
        .offset(offset)
    )
    return {
        "total": db.scalar(q.apply_indicators(select(func.count(ThreatIndicator.id)), f)),
        "items": [q.indicator_summary(i) for i in rows],
    }


@router.get("/indicators/summary")
def summary(user: CurrentUser, db: Db) -> dict[str, Any]:
    def grouped(column: Any, limit: int = 20) -> list[dict[str, Any]]:
        stmt = (
            select(column, func.count())
            .where(column.is_not(None))
            .group_by(column)
            .order_by(func.count().desc())
        )
        return [{"key": str(k), "count": n} for k, n in db.execute(stmt.limit(limit))]

    networks = db.execute(
        select(ThreatIndicator.asn, Asn.name, Asn.country_code, func.count())
        .join(Asn, Asn.asn == ThreatIndicator.asn)
        .group_by(ThreatIndicator.asn, Asn.name, Asn.country_code)
        .order_by(func.count().desc())
        .limit(50)
    )
    return {
        "types": grouped(ThreatIndicator.type),
        "assessments": grouped(ThreatIndicator.assessment),
        "countries": grouped(ThreatIndicator.country_code),
        "networks": [{"asn": a, "name": n, "country": c, "count": k} for a, n, c, k in networks],
        "prefixes": [{"prefix": p["key"], "count": p["count"]} for p in grouped(ThreatIndicator.network, 50)],
    }


def get_indicator(db: Db, indicator_id: int) -> ThreatIndicator:
    found = db.get(ThreatIndicator, indicator_id)
    if not found:
        raise HTTPException(404, "No such indicator")
    return found


@router.get("/indicators/{indicator_id}")
def indicator(indicator_id: int, user: CurrentUser, db: Db) -> dict[str, Any]:
    i = get_indicator(db, indicator_id)
    rows = (
        db.execute(
            select(IndicatorSighting, IntelEvent)
            .outerjoin(IntelEvent, IntelEvent.id == IndicatorSighting.event_id)
            .where(IndicatorSighting.indicator_id == i.id)
            .order_by(IndicatorSighting.last_seen.desc())
            .limit(100)
        )
        .unique()
        .all()
    )
    event_ids = [s.event_id for s, _ in rows if s.event_id]
    related: list[dict[str, Any]] = []
    if event_ids:
        shared = db.execute(
            select(ThreatIndicator, func.count(func.distinct(IndicatorSighting.event_id)).label("n"))
            .join(IndicatorSighting, IndicatorSighting.indicator_id == ThreatIndicator.id)
            .where(IndicatorSighting.event_id.in_(event_ids), ThreatIndicator.id != i.id)
            .group_by(ThreatIndicator.id)
            .order_by(func.count(func.distinct(IndicatorSighting.event_id)).desc(), ThreatIndicator.id)
            .limit(50)
        ).unique()
        for other, n in shared:
            reason = "Listed in the same report" if n == 1 else f"Listed together in {n} reports"
            related.append({**q.indicator_summary(other), "reason": reason})
    if i.network:
        same = select(ThreatIndicator).where(ThreatIndicator.network == i.network, ThreatIndicator.id != i.id)
        for other in db.scalars(same.limit(50)):
            related.append(
                {**q.indicator_summary(other), "reason": f"In the same announced prefix, {i.network}"}
            )
    notes = db.scalars(
        select(AnalystNote)
        .where(AnalystNote.indicator_id == i.id, AnalystNote.organization_id == user.organization_id)
        .order_by(AnalystNote.created_at)
    )
    return {
        **q.indicator_summary(i),
        "enriched_at": i.enriched_at,
        "sightings": [
            {
                "provider": s.provider_id,
                "provider_name": PROVIDERS[s.provider_id].name
                if s.provider_id in PROVIDERS
                else s.provider_id,
                "first_seen": s.first_seen,
                "last_seen": s.last_seen,
                "score": s.score,
                "context": s.context,
                "event": {"id": str(e.id), "title": e.title, "category": e.category} if e else None,
            }
            for s, e in rows
        ],
        "related": related,
        "notes": [note_out(n, user) for n in notes],
    }


@router.post("/indicators/{indicator_id}/notes", status_code=201)
def add_indicator_note(
    indicator_id: int, body: NewNote, request: Request, user: Analyst, db: Db
) -> dict[str, Any]:
    return add_note(db, request, user, body.body, indicator_id=get_indicator(db, indicator_id).id)


@router.post("/indicators/{indicator_id}/lookup")
def lookup(indicator_id: int, request: Request, user: Analyst, db: Db) -> list[dict[str, Any]]:
    """Ask the providers about a stored indicator now. Only fixed provider hosts are contacted."""
    rate_limit(f"lookup:{user.id}", 20, 60)
    i = get_indicator(db, indicator_id)
    audit(db, request, user, "indicator_lookup", i.value)
    db.commit()
    is_ip = i.type in ("ipv4", "ipv6")
    results: list[dict[str, Any]] = []

    def ask(provider: str, name: str, call: Any) -> Any:
        try:
            data = call()
            results.append({"provider": provider, "name": name, "status": "ok", "data": data})
            return data
        except ProviderError as exc:
            results.append({"provider": provider, "name": name, "status": "error", "message": str(exc)})
        except (ValueError, TypeError, KeyError):
            results.append(
                {"provider": provider, "name": name, "status": "error", "message": "Unexpected response"}
            )
        return None

    if i.type != "prefix" and otx.SPEC.enabled():
        ask(otx.ID, otx.SPEC.name, lambda: otx.lookup(i.type, i.value))
    if is_ip:
        if readiness(abuseipdb.SPEC) is None:
            ask(abuseipdb.ID, abuseipdb.SPEC.name, lambda: abuseipdb.check(i.value))
        else:
            results.append(
                {"provider": abuseipdb.ID, "name": abuseipdb.SPEC.name, "status": "not_configured",
                 "message": "Set ABUSEIPDB_API_KEY to use this source"}
            )  # fmt: skip
        if readiness(ripe.SPEC) is None:

            def network() -> dict[str, Any]:
                asn, prefix = ripe.network_info(i.value)
                set_network(db, i.id, asn, prefix)
                db.commit()
                return {"asn": asn, "prefix": prefix}

            ask(ripe.ID, ripe.SPEC.name, network)
    return results


@router.get("/search")
def search(
    user: CurrentUser, db: Db, term: Annotated[str, Query(min_length=2, max_length=200)]
) -> dict[str, Any]:
    """Find events, indicators and networks for the search box."""
    text = term.strip()
    events, _ = q.list_events(db, q.EventFilter(q=text), 8)
    found = db.scalars(
        q.apply_indicators(select(ThreatIndicator), q.IndicatorFilter(q=text))
        .order_by(ThreatIndicator.confidence.desc(), ThreatIndicator.id)
        .limit(8)
    )
    digits = text.upper().removeprefix("AS")
    match: Any = Asn.name.ilike(q.like(text), escape="\\")
    if digits.isdigit() and int(digits) <= 4294967295:
        match = match | (Asn.asn == int(digits))
    networks = db.scalars(select(Asn).where(match).order_by(Asn.asn).limit(6))
    prefix = None
    try:
        prefix = str(ipaddress.ip_network(text, strict=False)) if "/" in text else None
    except ValueError:
        pass
    return {
        "events": [
            {"id": str(e.id), "title": e.title, "category": e.category, "severity": e.severity}
            for e in events
        ],
        "indicators": [{"id": i.id, "type": i.type, "value": i.value} for i in found],
        "networks": [{"asn": a.asn, "name": a.name} for a in networks],
        "prefix": prefix,
    }
