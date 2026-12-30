from __future__ import annotations

import re
import uuid
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Response
from sqlalchemy import func, select
from sqlalchemy.orm import undefer

from phish_hunter.compare import CHANGES, compare_reports
from phish_hunter.scan import STAGES

from ..models import SCAN_ACTIVE, Scan, ScanReport, utcnow
from ..security import Analyst, Context, Viewer
from ..store import load_report
from .brands import get_brand, launch

router = APIRouter(tags=["scans"])
DONE = ("completed", "partial")


def get_scan(ctx: Context, scan_id: uuid.UUID, lock: bool = False) -> Scan:
    query = select(Scan).where(Scan.id == scan_id, Scan.org_id == ctx.org_id)
    scan = ctx.db.scalar(query.with_for_update() if lock else query)
    if scan is None:
        raise HTTPException(404, "This scan does not exist, or belongs to another organization.")
    return scan


def view(s: Scan) -> dict:
    stages = [{"key": k, "label": label, **{"done": 0, "total": None, "started_at": None, "finished_at": None},
               **s.stages.get(k, {})} for k, label in STAGES.items()]
    return {"id": s.id, "brand": {"id": s.brand.id, "name": s.brand.name, "primary_domain": s.brand.primary_domain},
            "status": "cancelling" if s.cancel_requested and s.status == "running" else s.status,
            "trigger": s.trigger, "requested_by": s.requester.name if s.requester else None, "retry_of": s.retry_of,
            "options": s.options, "stage": s.stage, "stages": stages, "attempts": s.attempts,
            "queued_at": s.queued_at, "started_at": s.started_at, "finished_at": s.finished_at, "error": s.error,
            "warnings": s.warnings, "sources": s.sources, "counts": s.counts}


@router.get("/scans")
def list_scans(ctx: Viewer, brand_id: uuid.UUID | None = None,
               status: Literal["active", "finished", "failed", "cancelled"] | None = None,
               page: int = Query(1, ge=1, le=10_000), size: int = Query(20, ge=1, le=100)) -> dict:
    where = [Scan.org_id == ctx.org_id]
    if brand_id:
        where.append(Scan.brand_id == brand_id)
    if status:
        where.append(Scan.status.in_({"active": SCAN_ACTIVE, "finished": DONE}.get(status, (status,))))
    rows = ctx.db.scalars(select(Scan).where(*where).order_by(Scan.queued_at.desc())
                          .offset((page - 1) * size).limit(size)).all()
    return {"total": ctx.db.scalar(select(func.count()).select_from(Scan).where(*where)), "page": page, "size": size,
            "items": [view(s) for s in rows]}


@router.get("/scans/{scan_id}")
def show(scan_id: uuid.UUID, ctx: Viewer) -> dict:
    scan = get_scan(ctx, scan_id)
    earlier = ctx.db.scalar(select(Scan.id).where(
        Scan.brand_id == scan.brand_id, Scan.status.in_(DONE), Scan.queued_at < scan.queued_at)
        .order_by(Scan.queued_at.desc()).limit(1))
    return {**view(scan), "previous_scan_id": earlier}


@router.get("/scans/{scan_id}/findings")
def findings(scan_id: uuid.UUID, ctx: Viewer) -> list[dict]:
    """What this scan saw, as it was at the time."""
    data = load_report(ctx.db, get_scan(ctx, scan_id).id)
    keep = ("domain", "displayed_as", "score", "level", "confidence", "technique", "source", "new",
            "registered_days_ago", "page_title")
    return [{k: f.get(k) for k in keep} for f in (data or {}).get("findings", [])]


@router.post("/scans/{scan_id}/cancel")
def cancel(scan_id: uuid.UUID, ctx: Analyst) -> dict:
    scan = get_scan(ctx, scan_id, lock=True)
    if scan.status not in SCAN_ACTIVE:
        raise HTTPException(409, "This scan has already ended.")
    if scan.status == "queued":
        scan.status, scan.finished_at = "cancelled", utcnow()
    scan.cancel_requested = True
    ctx.audit("scan.cancelled", scan.brand.primary_domain, scan_id=str(scan.id))
    ctx.db.commit()
    return view(scan)


@router.post("/scans/{scan_id}/retry", status_code=202)
def retry(scan_id: uuid.UUID, ctx: Analyst) -> dict:
    scan = get_scan(ctx, scan_id)
    if scan.status not in ("failed", "cancelled", "partial"):
        raise HTTPException(409, "Only failed, cancelled or partial scans can be retried.")
    overrides = {k: scan.options[k] for k in ("use_ct", "fetch_pages") if k in scan.options}
    return {"id": launch(ctx, get_brand(ctx, scan.brand_id), trigger="retry", retry_of=scan.id, overrides=overrides).id}


@router.get("/scans/{scan_id}/compare")
def compare(scan_id: uuid.UUID, other: uuid.UUID, ctx: Viewer) -> dict:
    """What changed from the scan `other` to this one. The order is put right if needed."""
    pair = sorted((get_scan(ctx, scan_id), get_scan(ctx, other)), key=lambda s: s.queued_at)
    if pair[0].id == pair[1].id or pair[0].brand_id != pair[1].brand_id:
        raise HTTPException(422, "Choose two different scans of the same brand.")
    old, new = (load_report(ctx.db, s.id) for s in pair)
    if old is None or new is None:
        raise HTTPException(409, "Both scans must be finished to compare them.")
    brief = [{"id": s.id, "finished_at": s.finished_at, "counts": s.counts, "status": s.status} for s in pair]
    return {"older": brief[0], "newer": brief[1], "labels": CHANGES, **compare_reports(old, new)}


@router.get("/scans/{scan_id}/report.{fmt}")
def download(scan_id: uuid.UUID, fmt: Literal["html", "json", "pdf"], ctx: Viewer, inline: bool = False) -> Response:
    scan = get_scan(ctx, scan_id)
    report = ctx.db.get(ScanReport, (scan.id, fmt), options=[undefer(ScanReport.content)])
    if report is None:
        raise HTTPException(404, "This scan has no report. Only finished scans do.")
    kind = {"html": "text/html; charset=utf-8", "json": "application/json", "pdf": "application/pdf"}[fmt]
    stamp = scan.finished_at.strftime("%Y-%m-%d") if scan.finished_at else "report"
    name = re.sub(r"[^a-z0-9.-]", "_", f"phish-hunter-{scan.brand.primary_domain}-{stamp}.{fmt}")
    return Response(report.content, media_type=kind, headers={
        "Content-Disposition": f'{"inline" if inline else "attachment"}; filename="{name}"',
        # The report quotes hostile pages. It is escaped, and this makes sure nothing in it can run.
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox"})
