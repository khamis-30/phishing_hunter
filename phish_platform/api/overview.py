from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Query
from sqlalchemy import func, select
from sqlalchemy.orm import contains_eager, joinedload

from ..models import OPEN_CASES, SCAN_ACTIVE, Brand, Domain, DomainEvent, Investigation, Scan, utcnow
from ..security import Viewer
from .domains import _query, _row
from .scans import view

router = APIRouter(tags=["overview"])


@router.get("/overview")
def overview(ctx: Viewer, days: int = Query(30, ge=7, le=180)) -> dict:
    """Everything on the dashboard, counted from the database on each request."""
    db, org = ctx.db, ctx.org_id
    now = utcnow()

    def count(*where) -> int:
        return db.scalar(select(func.count()).select_from(Domain).join(Domain.case).where(Domain.org_id == org, *where))

    levels = dict(db.execute(select(Domain.level, func.count()).where(Domain.org_id == org, Domain.active)
                             .group_by(Domain.level)).all())
    start = (now - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    day = func.to_char(func.timezone("UTC", Domain.first_seen), "YYYY-MM-DD")
    activity = {(start + timedelta(days=i)).strftime("%Y-%m-%d"): {"high": 0, "medium": 0, "low": 0}
                for i in range(days)}
    for d, level, n in db.execute(select(day, Domain.level, func.count()).where(
            Domain.org_id == org, Domain.first_seen >= start).group_by(day, Domain.level)):
        if d in activity:
            activity[d][level] = n
    scans = db.scalars(select(Scan).where(Scan.org_id == org).order_by(Scan.queued_at.desc()).limit(6)).all()
    events = db.scalars(select(DomainEvent).join(DomainEvent.domain).where(DomainEvent.org_id == org,
                        DomainEvent.kind != "new").options(
        contains_eager(DomainEvent.domain), joinedload(DomainEvent.user))
        .order_by(DomainEvent.at.desc(), DomainEvent.id.desc()).limit(10)).all()
    suspicious = db.scalars(_query([Domain.org_id == org, Domain.active, Domain.level != "low"],
                                   "first_seen", "desc").limit(8)).all()
    techniques = db.execute(select(Domain.technique, func.count()).where(Domain.org_id == org, Domain.active)
                            .group_by(Domain.technique).order_by(func.count().desc())).all()
    return {
        "totals": {
            "brands": db.scalar(select(func.count()).select_from(Brand).where(Brand.org_id == org)),
            "monitored": db.scalar(select(func.count()).select_from(Brand).where(Brand.org_id == org,
                                                                                 Brand.monitoring)),
            "domains": count(), "active": sum(levels.values()),
            "high": levels.get("high", 0), "medium": levels.get("medium", 0), "low": levels.get("low", 0),
            "new_this_week": count(Domain.first_seen >= now - timedelta(days=7)),
            "needs_investigation": count(Domain.active, Domain.level != "low", Investigation.status.in_(OPEN_CASES)),
            "active_scans": db.scalar(select(func.count()).select_from(Scan).where(Scan.org_id == org,
                                                                                   Scan.status.in_(SCAN_ACTIVE)))},
        "activity": [{"date": k, **v} for k, v in activity.items()],
        "techniques": [{"technique": t, "count": n} for t, n in techniques],
        "suspicious": [_row(d) for d in suspicious],
        "scans": [view(s) for s in scans],
        "events": [{"id": e.id, "at": e.at, "kind": e.kind, "before": e.before, "after": e.after,
                    "user": e.user.name if e.user else None,
                    "domain": {"id": e.domain.id, "name": e.domain.name}} for e in events]}
