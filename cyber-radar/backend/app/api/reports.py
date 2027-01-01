import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response

from .. import reports
from ..security import CurrentUser, Db, audit, rate_limit
from .intel import event_detail, get_event

router = APIRouter(prefix="/reports", tags=["reports"])
Format = Literal["pdf", "csv", "json", "html"]


def send(report: reports.Report, fmt: Format, name: str) -> Response:
    media, render = reports.FORMATS[fmt]
    filename = f"cyber-radar-{name}-{datetime.now(UTC):%Y%m%d-%H%M}.{fmt}"
    return Response(
        render(report),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("")
def kinds(user: CurrentUser) -> list[dict[str, Any]]:
    return [{"id": k, "title": title} for k, (title, _) in reports.KINDS.items()]


@router.get("/event/{event_id}")
def event_report(
    event_id: uuid.UUID, request: Request, user: CurrentUser, db: Db, format: Format = "pdf"
) -> Response:
    rate_limit(f"report:{user.id}", 20, 60)
    report = reports.event_report(db, event_detail(db, user, get_event(db, event_id)))
    audit(db, request, user, "report_exported", f"event {event_id}", format=format)
    db.commit()
    return send(report, format, f"event-{str(event_id)[:8]}")


@router.get("/{kind}")
def report(
    kind: str,
    request: Request,
    user: CurrentUser,
    db: Db,
    format: Format = "pdf",
    days: Annotated[int, Query(ge=1, le=3650)] = 30,
) -> Response:
    if kind not in reports.KINDS:
        raise HTTPException(404, "No such report")
    rate_limit(f"report:{user.id}", 20, 60)
    built = reports.KINDS[kind][1](db, days)
    audit(db, request, user, "report_exported", kind, format=format, days=days)
    db.commit()
    return send(built, format, kind)
