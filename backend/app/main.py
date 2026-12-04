"""CyberX PT application: API + static frontend, local-only by default.

Run:  python -m app.main   (from backend/, see README)
"""
from __future__ import annotations

import hmac
import ipaddress
import os
import threading

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .ai.service import AIService
from .api.ai_routes import build_ai_router
from .api.routes import build_router
from .assessments.service import ApiError, AssessmentService
from .config import Settings, settings as default_settings
from .db import Database
from .security.scope import ScopePolicy
from .tool_registry.registry import ToolRegistry

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}
CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")


def _err(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status_code=status)


def create_app(settings: Settings | None = None, transport=None, ai_providers: dict | None = None) -> FastAPI:
    s = settings or default_settings
    db = Database(s.db_path)
    registry = ToolRegistry(db, s.tool_dirs, mock=s.mock_tools)
    policy = ScopePolicy(lab_networks=s.lab_networks, target_allowlist=s.target_allowlist, self_port=s.port)
    svc = AssessmentService(db, s, registry, policy, transport=transport)
    svc.recover()
    ai = AIService(db, provider_factories=ai_providers)  # advisory only; separate from the scan worker
    threading.Thread(target=registry.refresh, daemon=True, name="ws-tool-detect").start()

    app = FastAPI(title="CyberX PT", version="3.0.0", docs_url=None, redoc_url=None, openapi_url="/api/openapi.json")
    app.state.svc, app.state.db, app.state.registry, app.state.settings, app.state.ai = svc, db, registry, s, ai
    allowed_hosts = LOOPBACK_HOSTS | {h.lower() for h in s.allowed_hosts}

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = (request.headers.get("host") or "").lower()
        hostname = host.rsplit(":", 1)[0] if not host.endswith("]") else host
        if hostname not in allowed_hosts and host != "testserver":  # anti DNS-rebinding
            return _err(400, "bad_host", "Unexpected Host header.")
        path = request.url.path
        if path.startswith("/api/"):
            if request.method not in ("GET", "HEAD") and request.headers.get("x-cyberx-pt") != "1":
                return _err(403, "csrf", "Missing X-CyberX-PT header.")
            if s.api_token:
                auth = request.headers.get("authorization", "")
                supplied = auth[7:] if auth.startswith("Bearer ") else ""
                if not supplied and request.method == "GET" and (path.endswith("/stream") or path.endswith("/report.csv")):
                    supplied = request.query_params.get("token", "")  # EventSource / download links cannot set headers
                if not hmac.compare_digest(supplied.encode(), s.api_token.encode()):
                    return _err(401, "unauthorized", "A valid API token is required.")
        resp = await call_next(request)
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        if path.startswith("/api/"):
            resp.headers.setdefault("Cache-Control", "no-store")
        else:
            resp.headers["Cache-Control"] = "no-cache"  # always revalidate UI files so edits show immediately
        return resp

    @app.exception_handler(ApiError)
    async def api_error(_, e: ApiError):
        return _err(e.status, e.code, e.message)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_, e: RequestValidationError):
        first = e.errors()[0] if e.errors() else {}
        loc = ".".join(str(x) for x in first.get("loc", []) if x != "body")
        return _err(400, "validation_error", f"Invalid request{(' field ' + loc) if loc else ''}: {first.get('msg', 'invalid')}")

    app.include_router(build_router(svc, registry, ai))
    app.include_router(build_ai_router(ai))

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(f"{s.frontend_dir}/index.html")

    app.mount("/", StaticFiles(directory=s.frontend_dir), name="frontend")
    return app


def main() -> None:
    import uvicorn

    s = default_settings
    try:
        loopback = ipaddress.ip_address(s.host).is_loopback
    except ValueError:
        loopback = s.host == "localhost"
    # Inside the container the server must bind 0.0.0.0; docker-compose publishes it on host loopback only.
    container_ok = os.environ.get("WS_CONTAINER_LOOPBACK_PUBLISH") == "1"
    if not loopback and not s.api_token and not container_ok:
        raise SystemExit("Refusing to listen on a non-loopback address without WS_API_TOKEN (shared deployments require authentication).")
    uvicorn.run(create_app(s), host=s.host, port=s.port, log_level="info")


if __name__ == "__main__":
    main()
