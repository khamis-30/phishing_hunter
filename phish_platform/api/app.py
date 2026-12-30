from __future__ import annotations

import logging
import time
import uuid
from datetime import timedelta

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import func, select

from phish_hunter import __version__

from ..config import settings
from ..logs import configure
from ..models import WorkerBeat, utcnow
from ..security import Db
from . import auth, brands, domains, organization, overview, scans

configure(settings().log_level)
log = logging.getLogger("phish_platform.api")

app = FastAPI(
    title="Phish-Hunter API", version=__version__, docs_url="/api/docs", redoc_url=None,
    openapi_url="/api/openapi.json",
    description="Brand protection and domain threat intelligence. Sign in with POST /api/auth/login, then send the "
                "session cookie. Requests that change something also need the X-CSRF-Token header, whose value is in "
                "GET /api/auth/me.")
for module in (auth, organization, brands, scans, domains, overview):
    app.include_router(module.router, prefix="/api")


def _error(status: int, message: str, fields: dict | None = None, headers: dict | None = None) -> JSONResponse:
    return JSONResponse({"error": {"message": message, "fields": fields or {}}}, status, headers=headers)


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    if isinstance(exc.detail, dict):
        return _error(exc.status_code, exc.detail["message"], exc.detail.get("fields"), exc.headers)
    return _error(exc.status_code, str(exc.detail), None, exc.headers)


@app.exception_handler(404)
async def not_found(request: Request, exc):
    detail = getattr(exc, "detail", "")
    return _error(404, detail if detail and detail != "Not Found" else "Nothing was found at this address.")


@app.exception_handler(RequestValidationError)
async def invalid(request: Request, exc: RequestValidationError):
    # The library's own answer repeats what was sent, passwords included. Send back only the problem.
    fields = {}
    for e in exc.errors():
        place = [str(p) for p in e["loc"] if p not in ("body", "query", "path")]
        fields.setdefault(".".join(place) or "request", e["msg"].removeprefix("Value error, "))
    return _error(422, "Some fields need attention.", fields)


@app.middleware("http")
async def guard(request: Request, call_next):
    started = time.perf_counter()
    request_id = uuid.uuid4().hex[:12]
    length = request.headers.get("content-length", "")
    chunked = "chunked" in request.headers.get("transfer-encoding", "").lower()
    if chunked or (length and (not length.isdigit() or int(length) > settings().max_body_bytes)):
        response = _error(413, "The request is too large.")
    else:
        try:
            response = await call_next(request)
        except Exception:
            log.exception("request failed", extra={"request_id": request_id, "path": request.url.path})
            response = _error(500, f"Something went wrong on our side. Reference: {request_id}")
    headers = response.headers
    headers["X-Request-ID"] = request_id
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Frame-Options"] = "DENY"
    headers["Referrer-Policy"] = "no-referrer"
    headers.setdefault("Cache-Control", "no-store")
    if not request.url.path.startswith("/api/docs"):
        headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    if settings().cookies_secure:
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if not request.url.path.startswith("/api/health"):
        log.info("request", extra={"request_id": request_id, "method": request.method, "path": request.url.path,
                                   "status": response.status_code,
                                   "ms": round((time.perf_counter() - started) * 1000, 1)})
    return response


@app.get("/api/health/live", tags=["health"])
def live() -> dict:
    """The process is up."""
    return {"status": "ok", "version": __version__}


@app.get("/api/health/ready", tags=["health"])
def ready(db: Db) -> dict:
    """The database answers, and whether a scan worker has reported in lately."""
    last = db.scalar(select(func.max(WorkerBeat.at)))
    return {"status": "ok", "database": "ok",
            "worker": "ok" if last and last > utcnow() - timedelta(seconds=30) else "not running"}
