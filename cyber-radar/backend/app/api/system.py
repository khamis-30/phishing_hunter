import asyncio
import json
import logging
from typing import Annotated, Any

import redis.asyncio as aioredis
from fastapi import APIRouter, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from sqlalchemy import select, text

from .. import __version__
from .. import queries as q
from ..cache import CHANNEL, get_redis
from ..config import get_settings
from ..db import get_sessionmaker, session_scope
from ..models import CollectionRun, Provider
from ..providers.registry import PLATFORM_ID, PROVIDERS, find, readiness
from ..security import COOKIE, Admin, CurrentUser, Db, allowed_origins, audit, rate_limit, session_user
from ..settings_store import DetectionSettings, detection, save_detection

log = logging.getLogger(__name__)
router = APIRouter(tags=["system"])
public = APIRouter(tags=["health"])


@public.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@public.get("/readyz")
def readyz() -> dict[str, str]:
    try:
        with session_scope() as db:
            db.execute(text("SELECT 1"))
        get_redis().ping()
    except Exception:
        log.exception("not ready")
        raise HTTPException(503, "Database or Redis is not reachable") from None
    return {"status": "ready"}


@router.get("/providers")
def providers(user: CurrentUser, db: Db) -> list[dict[str, Any]]:
    health = q.health_rows(db)
    counts = q.provider_counts(db)
    out = []
    for p in db.scalars(select(Provider)):
        spec = PROVIDERS.get(p.id)
        out.append(
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "homepage": p.homepage,
                "attribution": p.attribution,
                "limitations": p.limitations,
                # Only the name of the variable. The value is never sent to the browser.
                "credential_env": p.credential_env,
                "state": (readiness(spec) or "ready") if spec else "ready",
                "internal": p.id == PLATFORM_ID,
                "counts": counts.get(p.id, {"events": 0, "indicators": 0}),
                "datasets": [h for h in health if h["provider"] == p.id],
            }
        )
    order = [*PROVIDERS, PLATFORM_ID]
    return sorted(out, key=lambda x: order.index(x["id"]) if x["id"] in order else 99)


@router.get("/providers/runs")
def runs(
    user: CurrentUser,
    db: Db,
    provider: Annotated[str, Query(max_length=40)] = "",
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[dict[str, Any]]:
    stmt = select(CollectionRun).order_by(CollectionRun.id.desc()).limit(limit)
    if provider:
        stmt = stmt.where(CollectionRun.provider_id == provider)
    return [
        {
            "id": r.id,
            "provider": r.provider_id,
            "dataset": r.dataset,
            "started_at": r.started_at,
            "finished_at": r.finished_at,
            "status": r.status,
            "fetched": r.fetched,
            "created": r.created,
            "updated": r.updated,
            "rejected": r.rejected,
            "error": r.error,
        }
        for r in db.scalars(stmt)
    ]


@router.post("/providers/{provider}/{dataset}/collect", status_code=202)
def collect_now(provider: str, dataset: str, request: Request, admin: Admin, db: Db) -> dict[str, str]:
    from ..worker import collect

    try:
        spec, d = find(provider, dataset)
    except (KeyError, StopIteration):
        raise HTTPException(404, "No such dataset") from None
    if d.collect is None:
        raise HTTPException(409, "This dataset is a live stream and is always running")
    if state := readiness(spec):
        raise HTTPException(409, f"{spec.name} is {state.replace('_', ' ')}")
    # Free plans allow few requests, so a person cannot spend them by clicking.
    rate_limit(f"collect:{provider}:{dataset}", 1, 300)
    audit(db, request, admin, "collection_requested", f"{provider}/{dataset}")
    db.commit()
    collect.delay(provider, dataset)
    return {"status": "queued"}


@router.get("/settings")
def settings(user: CurrentUser, db: Db) -> dict[str, Any]:
    s = get_settings()
    return {
        "version": __version__,
        "environment": s.environment,
        "detection": detection(db).model_dump(),
        "retention": {
            "raw_days": s.raw_retention_days,
            "bgp_update_days": s.bgp_update_retention_days,
            "observation_days": s.observation_retention_days,
        },
    }


@router.put("/settings/detection")
def update_detection(body: DetectionSettings, request: Request, admin: Admin, db: Db) -> DetectionSettings:
    save_detection(db, body)
    audit(db, request, admin, "detection_settings_changed", **body.model_dump())
    db.commit()
    return body


def _socket_user(token: str | None) -> int | None:
    with get_sessionmaker()() as db:
        user = session_user(db, token)
        return user.id if user else None


@router.websocket("/ws")
async def live(ws: WebSocket) -> None:
    """Forward pipeline messages to a signed-in browser. Nothing is sent unless something happened."""
    token = ws.cookies.get(COOKIE)
    if ws.headers.get("origin") not in allowed_origins() or not await asyncio.to_thread(_socket_user, token):
        await ws.close(1008)
        return
    await ws.accept()
    client = aioredis.Redis.from_url(get_settings().redis_url, decode_responses=True)
    pubsub = client.pubsub()

    async def forward() -> None:
        last_check = asyncio.get_running_loop().time()
        while True:
            message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=15)
            if message:
                await ws.send_text(message["data"])
            if asyncio.get_running_loop().time() - last_check >= 60:
                last_check = asyncio.get_running_loop().time()
                if not await asyncio.to_thread(_socket_user, token):
                    await ws.close(1008)
                    return
                await ws.send_text(json.dumps({"type": "ping"}))

    async def drain() -> None:
        while True:
            await ws.receive_text()

    tasks: list[asyncio.Task[None]] = []
    try:
        await pubsub.subscribe(CHANNEL)
        await ws.send_text(json.dumps({"type": "ready"}))
        tasks = [asyncio.create_task(forward()), asyncio.create_task(drain())]
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in done:
            if (error := t.exception()) and not isinstance(error, WebSocketDisconnect | RuntimeError):
                log.warning("live connection ended: %s", type(error).__name__)
    except WebSocketDisconnect:
        pass
    finally:
        for t in tasks:
            t.cancel()
        await pubsub.aclose()
        await client.aclose()
