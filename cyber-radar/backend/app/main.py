import logging
import uuid

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import Response

from . import __version__
from .api import auth, indicators, intel, reports, routing, system
from .config import get_settings
from .logs import setup_logging
from .security import allowed_origins

log = logging.getLogger(__name__)
MAX_REQUEST = 256 * 1024
HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
}


def create_app() -> FastAPI:
    setup_logging()
    s = get_settings()
    s.require_production_safety()
    docs = s.environment != "production"
    app = FastAPI(
        title="Global Cyber Threat Radar",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if docs else None,
    )

    @app.middleware("http")
    async def guard(request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = uuid.uuid4().hex[:12]
        try:
            response = check(request) or await call_next(request)
        except Exception:
            log.exception("request %s failed: %s %s", request_id, request.method, request.url.path)
            response = JSONResponse({"detail": f"Something went wrong. Reference {request_id}"}, 500)
        for name, value in HEADERS.items():
            response.headers[name] = value
        response.headers["X-Request-ID"] = request_id
        if s.cookie_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    def check(request: Request) -> Response | None:
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return None
        # Browsers always send Origin on these requests, so another site cannot act for a signed-in user.
        if request.headers.get("origin") not in allowed_origins():
            return JSONResponse({"detail": f"Open the application at {s.public_origin} and try again"}, 403)
        length = request.headers.get("content-length", "")
        if "transfer-encoding" in request.headers or (not length.isdigit() and length):
            return JSONResponse({"detail": "Send a Content-Length"}, 411)
        if length and int(length) > MAX_REQUEST:
            return JSONResponse({"detail": "Request is too large"}, 413)
        return None

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Leave out the input, because it can hold a password.
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"][1:])
        message = str(first["msg"]).removeprefix("Value error, ")
        return JSONResponse({"detail": f"{where}: {message}" if where else message}, 422)

    app.include_router(system.public)
    for module in (auth, intel, indicators, routing, system, reports):
        app.include_router(module.router, prefix="/api/v1")
    return app


app = create_app()
