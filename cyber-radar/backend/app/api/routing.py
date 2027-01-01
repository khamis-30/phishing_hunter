import ipaddress
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Path, Query, Request
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from .. import queries as q
from ..cache import get_redis
from ..models import Asn, BgpEvent, BgpUpdate, IntelEvent, NetworkPrefix, Series, ThreatIndicator, Watch
from ..providers import ripe
from ..providers.base import ProviderError
from ..providers.registry import readiness
from ..security import Analyst, CurrentUser, Db, audit, rate_limit
from ..stream import RELOAD_KEY
from .intel import Limit, Offset

router = APIRouter(prefix="/bgp", tags=["routing"])
AsnPath = Annotated[int, Path(ge=1, le=4294967295)]
MAX_WATCHES = 50


def update_out(u: BgpUpdate) -> dict[str, Any]:
    return {
        "id": u.id,
        "at": u.at,
        "kind": u.kind,
        "prefix": str(u.prefix),
        "origin_asn": u.origin_asn,
        "path": u.path,
        "peer_asn": u.peer_asn,
        "peer_ip": u.peer_ip,
        "collector": u.collector,
    }


@router.get("/summary")
def summary(user: CurrentUser, db: Db) -> dict[str, Any]:
    since = datetime.now(UTC) - timedelta(hours=24)
    minute = func.date_trunc("hour", BgpUpdate.at, "UTC")
    activity: dict[Any, dict[str, Any]] = {}
    for at, kind, n in db.execute(
        select(minute, BgpUpdate.kind, func.count())
        .where(BgpUpdate.at >= since)
        .group_by(minute, BgpUpdate.kind)
        .order_by(minute)
    ):
        row = activity.setdefault(at, {"at": at, "announcements": 0, "withdrawals": 0})
        row["announcements" if kind == "A" else "withdrawals"] = n
    kinds = db.execute(
        select(BgpEvent.kind, func.count())
        .join(IntelEvent, IntelEvent.id == BgpEvent.event_id)
        .where(IntelEvent.started_at >= datetime.now(UTC) - timedelta(days=30))
        .group_by(BgpEvent.kind)
    )
    return {
        "events_30d": {k: n for k, n in kinds},
        "live_activity": list(activity.values()),
        "global_series": q.series_data(db, "cf.bgp"),
        "health": [
            h
            for h in q.health_rows(db)
            if h["provider"].startswith("ripe") or h["dataset"].startswith("bgp_")
        ],
    }


@router.get("/updates")
def updates(
    user: CurrentUser,
    db: Db,
    kind: Literal["A", "W"] | None = None,
    prefix: Annotated[str, Query(max_length=60)] = "",
    asn: Annotated[int | None, Query(ge=1, le=4294967295)] = None,
    limit: Limit = 50,
    offset: Offset = 0,
) -> dict[str, Any]:
    where = []
    if kind:
        where.append(BgpUpdate.kind == kind)
    if prefix:
        where.append(BgpUpdate.prefix.op("<<=")(parse_prefix(prefix)))
    if asn:
        where.append(BgpUpdate.origin_asn == asn)
    rows = db.scalars(
        select(BgpUpdate)
        .where(*where)
        .order_by(BgpUpdate.at.desc(), BgpUpdate.id)
        .limit(limit)
        .offset(offset)
    )
    return {
        "total": db.scalar(select(func.count(BgpUpdate.id)).where(*where)),
        "items": [update_out(u) for u in rows],
    }


# --- Watch list --------------------------------------------------------------


def parse_prefix(value: str) -> str:
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise HTTPException(422, "Enter a network such as 193.0.0.0/21 or 2001:7fd::/48") from None
    if not net.is_global:
        raise HTTPException(422, "Private and reserved networks are not in public routing")
    return str(net)


class NewWatch(BaseModel):
    kind: Literal["prefix", "asn"]
    value: str = Field(min_length=1, max_length=60)
    label: str = Field(default="", max_length=200)

    @field_validator("value")
    @classmethod
    def strip(cls, v: str) -> str:
        return v.strip()

    @model_validator(mode="after")
    def canonical(self) -> "NewWatch":
        if self.kind == "asn":
            digits = self.value.upper().removeprefix("AS")
            if not digits.isdigit() or not 1 <= int(digits) <= 4294967295:
                raise ValueError("Enter a network number such as AS3333")
            self.value = f"AS{int(digits)}"
        return self


@router.get("/watches")
def watches(user: CurrentUser, db: Db) -> list[dict[str, Any]]:
    known = {str(p.prefix): p for p in db.scalars(select(NetworkPrefix))}
    out = []
    for w in db.scalars(select(Watch).order_by(Watch.id)):
        p = known.get(w.value)
        mine = (
            BgpUpdate.prefix.op("<<=")(w.value)
            if w.kind == "prefix"
            else BgpUpdate.origin_asn == ripe.parse_asn(w.value)
        )
        n, last = db.execute(
            select(func.count(), func.max(BgpUpdate.at)).where(
                mine, BgpUpdate.at >= datetime.now(UTC) - timedelta(hours=24)
            )
        ).one()
        out.append(
            {"id": w.id, "kind": w.kind, "value": w.value, "label": w.label, "origins": p.origins if p else [],
             "rpki_status": p.rpki_status if p else None, "rpki_checked_at": p.rpki_checked_at if p else None,
             "updates_24h": n, "last_update_at": last}
        )  # fmt: skip
    return out


@router.post("/watches", status_code=201)
def add_watch(body: NewWatch, request: Request, user: Analyst, db: Db) -> dict[str, Any]:
    value = parse_prefix(body.value) if body.kind == "prefix" else body.value
    if (db.scalar(select(func.count(Watch.id))) or 0) >= MAX_WATCHES:
        raise HTTPException(409, f"The watch list is limited to {MAX_WATCHES} networks")
    watch = Watch(kind=body.kind, value=value, label=body.label)
    db.add(watch)
    audit(db, request, user, "watch_added", value)
    try:
        db.commit()
    except IntegrityError:
        raise HTTPException(409, "This network is already on the watch list") from None
    get_redis().set(RELOAD_KEY, "1")
    return {"id": watch.id, "kind": watch.kind, "value": watch.value, "label": watch.label}


@router.delete("/watches/{watch_id}", status_code=204)
def delete_watch(watch_id: int, request: Request, user: Analyst, db: Db) -> None:
    watch = db.get(Watch, watch_id)
    if not watch:
        raise HTTPException(404, "No such watch")
    db.delete(watch)
    audit(db, request, user, "watch_removed", watch.value)
    db.commit()
    get_redis().set(RELOAD_KEY, "1")


# --- Investigation pages -----------------------------------------------------


def cached_lookup(user_id: int, key: str, call: Callable[[], Any]) -> dict[str, Any]:
    """A provider lookup made while a person waits. Cached for 15 minutes, and a failure is part of the answer."""
    if state := readiness(ripe.SPEC):
        return {"status": state}
    if hit := get_redis().get(f"lookup:{key}"):
        return json.loads(hit)
    rate_limit(f"lookup:{user_id}", 20, 60)
    try:
        out = {"status": "ok", "fetched_at": datetime.now(UTC).isoformat(), "data": call()}
    except ProviderError as exc:
        return {"status": "error", "message": str(exc)}
    get_redis().set(f"lookup:{key}", json.dumps(out, default=str), ex=900)
    return out


@router.get("/asn/{asn}")
def asn_page(asn: AsnPath, user: CurrentUser, db: Db) -> dict[str, Any]:
    row = db.get(Asn, asn)
    events, total = q.list_events(db, q.EventFilter(asn=asn), 50)
    live = cached_lookup(
        user.id, f"asn:{asn}", lambda: {**ripe.as_overview(asn), "routing": ripe.routing_status(f"AS{asn}")}
    )
    return {
        "asn": asn,
        "name": (row.name if row else "") or (live.get("data") or {}).get("holder", ""),
        "country": row.country_code if row else None,
        "country_note": "Country where the network is registered",
        "known": row is not None,
        "live": live,
        "events": [q.event_summary(e) for e in events],
        "events_total": total,
        "prefixes": [
            {"prefix": str(p.prefix), "rpki_status": p.rpki_status}
            for p in db.scalars(select(NetworkPrefix).where(NetworkPrefix.origins.contains([asn])).limit(100))
        ],
        "indicators": db.scalar(select(func.count()).where(ThreatIndicator.asn == asn)),
        "series": [
            s for k in db.scalars(select(Series.key).where(Series.asn == asn)) if (s := q.series_data(db, k))
        ],
        "updates": [
            update_out(u)
            for u in db.scalars(
                select(BgpUpdate).where(BgpUpdate.origin_asn == asn).order_by(BgpUpdate.at.desc()).limit(50)
            )
        ],
    }


@router.get("/prefix")
def prefix_page(user: CurrentUser, db: Db, prefix: Annotated[str, Query(max_length=60)]) -> dict[str, Any]:
    value = parse_prefix(prefix)
    row = db.get(NetworkPrefix, value)

    def live() -> dict[str, Any]:
        routing = ripe.routing_status(value)
        origins = [ripe.parse_asn(o["origin"]) for o in routing.get("origins") or [] if "origin" in o]
        return {"routing": routing, "rpki": {str(o): ripe.rpki_status(o, value) for o in origins[:5]}}

    events = db.scalars(
        select(IntelEvent)
        .join(BgpEvent, BgpEvent.event_id == IntelEvent.id)
        .where(BgpEvent.prefixes.contains([value]))
        .order_by(IntelEvent.started_at.desc())
        .limit(50)
    ).unique()
    return {
        "prefix": value,
        "known": {"origins": row.origins, "rpki_status": row.rpki_status, "checked_at": row.rpki_checked_at}
        if row
        else None,
        "live": cached_lookup(user.id, f"prefix:{value}", live),
        "events": [q.event_summary(e) for e in events],
        "indicators": [
            q.indicator_summary(i)
            for i in db.scalars(
                select(ThreatIndicator).where(ThreatIndicator.network == value).limit(50)
            ).unique()
        ],
        "series": [
            s
            for k in db.scalars(select(Series.key).where(Series.prefix == value))
            if (s := q.series_data(db, k))
        ],
        "updates": [
            update_out(u)
            for u in db.scalars(
                select(BgpUpdate).where(BgpUpdate.prefix == value).order_by(BgpUpdate.at.desc()).limit(50)
            )
        ],
    }
