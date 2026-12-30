from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, StringConstraints, field_validator
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.exc import IntegrityError

from phish_hunter.demo import TARGETS
from phish_hunter.domains import LURE_WORDS, SWAP_TLDS, TECHNIQUES, brand_domain, normalise, registrable
from phish_hunter.score import describe_method

from ..config import settings
from ..models import (
    OPEN_CASES,
    SCAN_ACTIVE,
    Brand,
    BrandDomain,
    Domain,
    DomainEvent,
    Investigation,
    Scan,
    utcnow,
)
from ..queue import enqueue
from ..security import Analyst, Context, Viewer, limit
from .auth import Name

router = APIRouter(tags=["brands"])
# Reserved names can never be real, and the demo's fictional brands use them.
RESERVED = {"example", "test", "invalid", "localhost", "local", "internal", "onion", "arpa"}
Word = Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True,
                                        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,28}[a-zA-Z0-9]$")]


class OwnedDomain(BaseModel):
    domain: str = Field(max_length=253)
    kind: Literal["official", "owned"] = "official"

    @field_validator("domain")
    @classmethod
    def _valid(cls, value: str) -> str:
        return registrable(normalise(value))


class BrandIn(BaseModel):
    name: Name
    primary_domain: str = Field(max_length=253)
    description: str = Field("", max_length=2000)
    keywords: list[Word] = Field([], max_length=30)
    domains: list[OwnedDomain] = Field([], max_length=200)
    monitoring: bool = False
    interval_hours: int = Field(24, ge=6, le=720)
    use_ct: bool = True
    fetch_pages: bool = True
    techniques: list[str] | None = None
    tlds: list[str] | None = Field(None, max_length=60)

    @field_validator("primary_domain")
    @classmethod
    def _valid(cls, value: str) -> str:
        return brand_domain(value)

    @field_validator("techniques")
    @classmethod
    def _known(cls, value):
        if value is not None and (not value or set(value) - set(TECHNIQUES)):
            raise ValueError("choose at least one technique from the list")
        return sorted(set(value)) if value else None

    @field_validator("tlds")
    @classmethod
    def _tlds(cls, value):
        clean = [normalise(f"x.{t.strip().lstrip('.')}")[2:] for t in value or [] if t.strip()]
        return list(dict.fromkeys(clean)) or None


class ScanIn(BaseModel):
    """Leave a field out to use the brand's own setting."""

    use_ct: bool | None = None
    fetch_pages: bool | None = None


@router.get("/meta")
def meta(ctx: Viewer) -> dict:
    """Choices for forms, and the scoring rules in force."""
    from ..worker import STAGES
    return {"stages": STAGES, "lure_words": LURE_WORDS, "tlds": SWAP_TLDS, "scoring": describe_method(),
            "sources": {"virustotal": bool(settings().virustotal_api_key)}}


def get_brand(ctx: Context, brand_id: uuid.UUID) -> Brand:
    brand = ctx.db.scalar(select(Brand).where(Brand.id == brand_id, Brand.org_id == ctx.org_id))
    if brand is None:
        raise HTTPException(404, "This brand does not exist, or belongs to another organization.")
    return brand


def _stats(ctx: Context, ids: list[uuid.UUID]) -> dict[uuid.UUID, dict]:
    stats = {i: {"high": 0, "medium": 0, "low": 0, "open_cases": 0, "last_scan": None, "active_scan": None}
             for i in ids}
    rows = ctx.db.execute(select(Domain.brand_id, Domain.level, func.count()).where(
        Domain.org_id == ctx.org_id, Domain.active).group_by(Domain.brand_id, Domain.level))
    for brand_id, level, n in rows:
        if brand_id in stats:
            stats[brand_id][level] = n
    rows = ctx.db.execute(select(Domain.brand_id, func.count()).join(Domain.case).where(
        Domain.org_id == ctx.org_id, Domain.active, Domain.level != "low", Investigation.status.in_(OPEN_CASES))
        .group_by(Domain.brand_id))
    for brand_id, n in rows:
        if brand_id in stats:
            stats[brand_id]["open_cases"] = n
    rows = ctx.db.scalars(select(Scan).ext(distinct_on(Scan.brand_id)).where(Scan.org_id == ctx.org_id)
                          .order_by(Scan.brand_id, Scan.queued_at.desc()))
    for scan in rows:
        if scan.brand_id in stats:
            stats[scan.brand_id]["last_scan"] = {"id": scan.id, "status": scan.status, "queued_at": scan.queued_at,
                                                 "finished_at": scan.finished_at}
            if scan.status in SCAN_ACTIVE:
                stats[scan.brand_id]["active_scan"] = scan.id
    return stats


def _view(b: Brand, stats: dict) -> dict:
    return {"id": b.id, "name": b.name, "primary_domain": b.primary_domain, "description": b.description,
            "keywords": b.keywords, "monitoring": b.monitoring, "interval_hours": b.interval_hours,
            "next_scan_at": b.next_scan_at if b.monitoring else None, "use_ct": b.use_ct,
            "fetch_pages": b.fetch_pages, "techniques": b.techniques, "tlds": b.tlds, "created_at": b.created_at,
            "domains": [{"domain": d.domain, "kind": d.kind} for d in b.domains], "stats": stats[b.id]}


@router.get("/brands")
def list_brands(ctx: Viewer) -> list[dict]:
    rows = ctx.db.scalars(select(Brand).where(Brand.org_id == ctx.org_id).order_by(func.lower(Brand.name))).all()
    stats = _stats(ctx, [b.id for b in rows])
    return [_view(b, stats) for b in rows]


@router.get("/brands/{brand_id}")
def show(brand_id: uuid.UUID, ctx: Viewer) -> dict:
    return _view(get_brand(ctx, brand_id), _stats(ctx, [brand_id]))


def _apply(ctx: Context, brand: Brand, body: BrandIn) -> None:
    if ctx.org.is_demo and body.primary_domain not in TARGETS:
        raise HTTPException(422, {"message": "The demo workspace only knows its fictional brands.", "fields": {
            "primary_domain": f"Use {' or '.join(TARGETS)}, or switch to a real organization."}})
    if not ctx.org.is_demo and body.primary_domain.rsplit(".", 1)[-1] in RESERVED:
        raise HTTPException(422, {"message": "That domain cannot exist on the internet.", "fields": {
            "primary_domain": "Its ending is reserved. Use the demo workspace for made-up brands."}})
    for key, value in body.model_dump(exclude={"domains"}).items():
        setattr(brand, key, value)
    if body.monitoring and brand.next_scan_at is None:
        brand.next_scan_at = utcnow()
    if not body.monitoring:
        brand.next_scan_at = None
    wanted = {d.domain: d.kind for d in body.domains if d.domain != body.primary_domain}
    kept = [d for d in brand.domains if d.domain in wanted]
    for d in kept:
        d.kind = wanted[d.domain]
    brand.domains[:] = kept + [BrandDomain(domain=n, kind=k) for n, k in wanted.items()
                               if n not in {d.domain for d in kept}]


def _save(ctx: Context) -> None:
    try:
        ctx.db.flush()
    except IntegrityError as exc:
        raise HTTPException(409, {"message": "Another brand already protects this domain.",
                                  "fields": {"primary_domain": "Already registered."}}) from exc


@router.post("/brands", status_code=201)
def create(body: BrandIn, ctx: Analyst) -> dict:
    brand = Brand(org_id=ctx.org_id, name=body.name, primary_domain=body.primary_domain)
    _apply(ctx, brand, body)
    ctx.db.add(brand)
    _save(ctx)
    ctx.audit("brand.created", brand.primary_domain)
    ctx.db.commit()
    return show(brand.id, ctx)


@router.put("/brands/{brand_id}")
def update(brand_id: uuid.UUID, body: BrandIn, ctx: Analyst) -> dict:
    brand = get_brand(ctx, brand_id)
    if body.primary_domain != brand.primary_domain and ctx.db.scalar(
            select(Domain.id).where(Domain.brand_id == brand.id).limit(1)):
        raise HTTPException(409, {"message": "This brand already has findings for its current domain.", "fields": {
            "primary_domain": "Add a new brand to protect a different main domain."}})
    _apply(ctx, brand, body)
    _save(ctx)
    # Findings that turn out to be the organisation's own are closed, and their history is kept.
    owned = [d.domain for d in brand.domains]
    for domain in ctx.db.scalars(select(Domain).join(Domain.case).where(
            Domain.brand_id == brand.id, Domain.registrable.in_(owned), Investigation.status != "dismissed")):
        ctx.db.add(DomainEvent(org_id=ctx.org_id, domain_id=domain.id, user_id=ctx.user.id, kind="status",
                               before={"status": domain.case.status},
                               after={"status": "dismissed", "reason": "added to the owned domains"}))
        domain.case.status = "dismissed"
    ctx.audit("brand.updated", brand.primary_domain)
    ctx.db.commit()
    return show(brand.id, ctx)


@router.delete("/brands/{brand_id}", status_code=204)
def delete(brand_id: uuid.UUID, ctx: Analyst) -> None:
    """Deletes the brand with its findings, scans and reports."""
    brand = get_brand(ctx, brand_id)
    if ctx.db.scalar(select(Scan.id).where(Scan.brand_id == brand.id, Scan.status == "running")):
        raise HTTPException(409, "A scan of this brand is running. Cancel it first.")
    ctx.audit("brand.deleted", brand.primary_domain)
    ctx.db.delete(brand)
    ctx.db.commit()


@router.post("/brands/{brand_id}/scans", status_code=202)
def start_scan(brand_id: uuid.UUID, body: ScanIn, ctx: Analyst) -> dict:
    return {"id": launch(ctx, get_brand(ctx, brand_id), overrides=body.model_dump(exclude_none=True)).id}


def launch(ctx: Context, brand: Brand, **kw) -> Scan:
    limit(ctx.db, f"scan:{ctx.org_id}", 30, 3600)
    busy = ctx.db.scalar(select(func.count()).select_from(Scan).where(Scan.org_id == ctx.org_id,
                                                                      Scan.status.in_(SCAN_ACTIVE)))
    if busy >= settings().org_active_scans:
        raise HTTPException(409, f"{busy} scans are already waiting or running. Wait for one to finish.")
    try:
        scan = enqueue(ctx.db, brand, user_id=ctx.user.id, **kw)
    except IntegrityError as exc:
        ctx.db.rollback()
        raise HTTPException(409, "A scan of this brand is already waiting or running.") from exc
    ctx.audit("scan.started", brand.primary_domain, scan_id=str(scan.id))
    ctx.db.commit()
    return scan
