from __future__ import annotations

import csv
import io
import uuid
from datetime import date, datetime, time, timedelta, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, StringConstraints
from sqlalchemy import func, or_, select
from sqlalchemy.orm import contains_eager, joinedload, selectinload

from phish_hunter.domains import analyse_idn
from phish_hunter.report import recommend
from phish_hunter.score import CATEGORIES

from ..models import (
    CASE_STATUSES,
    OPEN_CASES,
    Brand,
    Domain,
    DomainEvent,
    Investigation,
    Membership,
    Note,
    Observation,
    RiskAssessment,
    utcnow,
)
from ..security import Analyst, Context, Viewer

router = APIRouter(tags=["threat intelligence"])
CaseStatus = Literal[CASE_STATUSES]
SORTS = {"score": Domain.score, "domain": Domain.name, "brand": func.lower(Brand.name), "source": Domain.source,
         "registered": Domain.registered_at, "certificate": Domain.certificate_at, "first_seen": Domain.first_seen,
         "last_seen": Domain.last_seen, "status": Investigation.status}


def _row(d: Domain) -> dict:
    return {"id": d.id, "domain": d.name, "unicode": d.unicode_name, "brand": {"id": d.brand.id, "name": d.brand.name},
            "official_domain": d.brand.primary_domain,
            "score": d.score, "level": d.level, "confidence": d.confidence, "technique": d.technique,
            "source": d.source, "registered_at": d.registered_at, "certificate_at": d.certificate_at,
            "active": d.active, "dns_status": d.dns_status, "first_seen": d.first_seen, "last_seen": d.last_seen,
            "status": d.case.status,
            "assignee": {"id": d.case.assignee_id, "name": d.case.assignee.name} if d.case.assignee else None}


class Filters:
    def __init__(self, q: Annotated[str, Query(max_length=253)] = "",
                 brand_id: uuid.UUID | None = None,
                 level: Annotated[list[Literal["high", "medium", "low"]] | None, Query()] = None,
                 source: Literal["generated", "certificate log", "earlier scan"] | None = None,
                 status: Annotated[list[CaseStatus] | None, Query()] = None,
                 state: Literal["active", "inactive", "any"] = "active",
                 needs_attention: bool = False,
                 assigned_to_me: bool = False,
                 seen_from: date | None = None, seen_to: date | None = None):
        self.__dict__.update({k: v for k, v in locals().items() if k != "self"})

    def apply(self, ctx: Context) -> list:
        where = [Domain.org_id == ctx.org_id]
        if self.q.strip():
            term = self.q.strip().lower().replace("[.]", ".")
            where.append(or_(Domain.name.icontains(term, autoescape=True),
                             Domain.unicode_name.icontains(term, autoescape=True)))
        if self.brand_id:
            where.append(Domain.brand_id == self.brand_id)
        if self.level:
            where.append(Domain.level.in_(self.level))
        if self.source:
            where.append(Domain.source == self.source)
        if self.status:
            where.append(Investigation.status.in_(self.status))
        if self.state != "any":
            where.append(Domain.active.is_(self.state == "active"))
        if self.needs_attention:
            where += [Domain.level != "low", Investigation.status.in_(OPEN_CASES)]
        if self.assigned_to_me:
            where.append(Investigation.assignee_id == ctx.user.id)
        if self.seen_from:
            where.append(Domain.first_seen >= datetime.combine(self.seen_from, time.min, timezone.utc))
        if self.seen_to:
            where.append(Domain.first_seen < datetime.combine(self.seen_to, time.min, timezone.utc) + timedelta(days=1))
        return where


def _query(where: list, sort: str, order: str):
    column = SORTS[sort]
    ordered = column.asc().nulls_last() if order == "asc" else column.desc().nulls_last()
    return (select(Domain).join(Domain.brand).join(Domain.case).where(*where).order_by(ordered, Domain.name)
            .options(contains_eager(Domain.brand), contains_eager(Domain.case).joinedload(Investigation.assignee)))


Sort = Literal[tuple(SORTS)]


@router.get("/domains")
def list_domains(ctx: Viewer, filters: Annotated[Filters, Depends()], sort: Sort = "score",
                 order: Literal["asc", "desc"] = "desc", page: int = Query(1, ge=1, le=10_000),
                 size: int = Query(25, ge=1, le=100)) -> dict:
    where = filters.apply(ctx)
    total = ctx.db.scalar(select(func.count()).select_from(Domain).join(Domain.case).where(*where))
    rows = ctx.db.scalars(_query(where, sort, order).offset((page - 1) * size).limit(size)).all()
    return {"total": total, "page": page, "size": size, "items": [_row(d) for d in rows]}


def _cell(value) -> str:
    """Stop spreadsheets from running a cell as a formula."""
    text = "" if value is None else value.isoformat() if isinstance(value, datetime) else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.get("/domains.csv")
def export(ctx: Viewer, filters: Annotated[Filters, Depends()], sort: Sort = "score",
           order: Literal["asc", "desc"] = "desc") -> Response:
    """The same table and filters as a spreadsheet, up to 10,000 rows."""
    out = io.StringIO()
    sheet = csv.writer(out)
    sheet.writerow(["domain", "displayed_as", "brand", "score", "level", "confidence", "technique", "source",
                    "registered_at", "newest_certificate_at", "active", "first_seen", "last_seen", "status",
                    "assignee"])
    for d in ctx.db.scalars(_query(filters.apply(ctx), sort, order).limit(10_000)):
        r = _row(d)
        sheet.writerow([_cell(v) for v in (
            r["domain"], r["unicode"], d.brand.name, d.score, d.level, d.confidence, d.technique, d.source,
            d.registered_at, d.certificate_at, d.active, d.first_seen, d.last_seen, r["status"],
            r["assignee"]["name"] if r["assignee"] else "")])
    kind = "demo-" if ctx.org.is_demo else ""
    return Response("\ufeff" + out.getvalue(), media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="phish-hunter-{kind}domains-{utcnow():%Y-%m-%d}.csv"'})


def get_domain(ctx: Context, domain_id: uuid.UUID) -> Domain:
    domain = ctx.db.scalar(select(Domain).where(Domain.id == domain_id, Domain.org_id == ctx.org_id)
                           .options(joinedload(Domain.brand), joinedload(Domain.case)))
    if domain is None:
        raise HTTPException(404, "This domain does not exist, or belongs to another organization.")
    return domain


def _observation(o: Observation) -> dict:
    a = o.assessment
    dns: dict[str, list[str]] = {}
    for r in o.dns:
        dns.setdefault(r.record_type, []).append(r.value)
    return {
        "id": o.id, "scan_id": o.scan_id, "observed_at": o.observed_at, "dns_status": o.dns_status,
        "dns": {k: sorted(v) for k, v in dns.items()}, "registration": o.registration,
        "registration_error": o.registration_error, "page_checked": o.page_checked, "page_error": o.page_error,
        "website": o.website, "reputation": o.reputation,
        "certificates": [{"source": c.source, "issuer": c.issuer, "subject": c.subject, "serial": c.serial,
                          "not_before": c.not_before, "not_after": c.not_after, "names": c.names, "valid": c.valid,
                          "error": c.error} for c in o.certificates],
        "risk": {"score": a.score, "level": a.level, "confidence": a.confidence,
                 "confidence_value": a.confidence_value, "checks": a.checks, "scoring_version": a.scoring_version,
                 "contributions": [{"key": e.key, "category": e.category, "category_label": CATEGORIES[e.category],
                                    "kind": e.kind, "points": e.points, "label": e.label,
                                    "explanation": e.explanation} for e in a.evidence]}}


@router.get("/domains/{domain_id}")
def show(domain_id: uuid.UUID, ctx: Viewer, observation: uuid.UUID | None = None) -> dict:
    """The full case: latest evidence (or a chosen earlier observation), score history, timeline and notes."""
    d = get_domain(ctx, domain_id)
    history = ctx.db.execute(
        select(Observation.id, Observation.observed_at, Observation.scan_id, RiskAssessment.score, RiskAssessment.level)
        .join(Observation.assessment).where(Observation.domain_id == d.id)
        .order_by(Observation.observed_at.desc()).limit(200)).all()
    wanted = observation or (history[0].id if history else None)
    chosen = ctx.db.scalar(select(Observation).where(Observation.id == wanted, Observation.domain_id == d.id).options(
        selectinload(Observation.dns), selectinload(Observation.certificates),
        joinedload(Observation.assessment).selectinload(RiskAssessment.evidence))) if wanted else None
    if observation and chosen is None:
        raise HTTPException(404, "That observation no longer exists.")
    seen = _observation(chosen) if chosen else None
    events = ctx.db.scalars(select(DomainEvent).where(DomainEvent.domain_id == d.id).options(
        joinedload(DomainEvent.user)).order_by(DomainEvent.at.desc(), DomainEvent.id.desc()).limit(200)).all()
    notes = ctx.db.scalars(select(Note).where(Note.domain_id == d.id).options(joinedload(Note.author))
                           .order_by(Note.created_at.desc())).all()
    idn = analyse_idn(d.name)
    steps = recommend({"level": seen["risk"]["level"], "contributions": seen["risk"]["contributions"],
                       "accepts_mail": bool(seen["dns"].get("MX")), "website": seen["website"],
                       "page_checked": seen["page_checked"]}) if seen else []
    return {
        **_row(d), "registrable": d.registrable, "technique_detail": d.technique_detail,
        "idn": {"is_idn": idn.is_idn, "scripts": idn.scripts, "mixed_scripts": idn.mixed_scripts,
                "confusables": idn.confusables, "reads_as": idn.reads_as},
        "observation": seen, "recommendations": steps,
        "history": [{"id": h.id, "observed_at": h.observed_at, "scan_id": h.scan_id, "score": h.score,
                     "level": h.level} for h in history],
        "timeline": [{"id": e.id, "at": e.at, "kind": e.kind, "before": e.before, "after": e.after,
                      "scan_id": e.scan_id, "user": e.user.name if e.user else None} for e in events],
        "notes": [{"id": n.id, "body": n.body, "created_at": n.created_at,
                   "author": n.author.name if n.author else "Former member",
                   "can_delete": ctx.role == "admin" or (ctx.role == "analyst" and n.author_id == ctx.user.id)}
                  for n in notes]}


class CaseIn(BaseModel):
    """Send only what should change. A null assignee unassigns the case."""

    status: CaseStatus | None = None
    assignee_id: uuid.UUID | None = None


class NoteIn(BaseModel):
    body: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=10_000)]


@router.patch("/domains/{domain_id}/case")
def update_case(domain_id: uuid.UUID, body: CaseIn, ctx: Analyst) -> dict:
    d = get_domain(ctx, domain_id)
    case = d.case

    def event(kind: str, before: dict, after: dict) -> None:
        ctx.db.add(DomainEvent(org_id=ctx.org_id, domain_id=d.id, user_id=ctx.user.id, kind=kind, before=before,
                               after=after))

    if body.status and body.status != case.status:
        event("status", {"status": case.status}, {"status": body.status})
        ctx.audit("case.status", d.name, before=case.status, after=body.status)
        case.status = body.status
    if "assignee_id" in body.model_fields_set and body.assignee_id != case.assignee_id:
        name = None
        if body.assignee_id:
            member = ctx.db.scalar(select(Membership).where(Membership.org_id == ctx.org_id,
                                                            Membership.user_id == body.assignee_id))
            if member is None:
                raise HTTPException(422, "That person is not in this organization.")
            if member.role == "viewer":
                raise HTTPException(422, "Viewers cannot work on cases. Choose an analyst or administrator.")
            name = member.user.name
        event("assignee", {"name": case.assignee.name if case.assignee else None}, {"name": name})
        case.assignee_id = body.assignee_id
        ctx.audit("case.assigned", d.name, to=name)
    ctx.db.commit()
    ctx.db.expire_all()
    return show(domain_id, ctx)


@router.post("/domains/{domain_id}/notes", status_code=201)
def add_note(domain_id: uuid.UUID, body: NoteIn, ctx: Analyst) -> dict:
    d = get_domain(ctx, domain_id)
    note = Note(org_id=ctx.org_id, domain_id=d.id, author_id=ctx.user.id, body=body.body.replace("\x00", ""))
    ctx.db.add(note)
    ctx.db.add(DomainEvent(org_id=ctx.org_id, domain_id=d.id, user_id=ctx.user.id, kind="note"))
    ctx.audit("case.note_added", d.name)
    ctx.db.commit()
    return {"id": note.id}


@router.delete("/domains/{domain_id}/notes/{note_id}", status_code=204)
def delete_note(domain_id: uuid.UUID, note_id: uuid.UUID, ctx: Analyst) -> None:
    d = get_domain(ctx, domain_id)
    note = ctx.db.scalar(select(Note).where(Note.id == note_id, Note.domain_id == d.id, Note.org_id == ctx.org_id))
    if note is None:
        raise HTTPException(404, "That note no longer exists.")
    if note.author_id != ctx.user.id and ctx.role != "admin":
        raise HTTPException(403, "Only its author or an administrator can delete a note.")
    ctx.db.delete(note)
    ctx.audit("case.note_deleted", d.name)
    ctx.db.commit()
