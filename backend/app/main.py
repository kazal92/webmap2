"""FastAPI application factory with Host/Loopback/CSRF security middlewares."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from .launcher_config import AppConfig, CYTOSCAPE_ROOT, PRISM_ROOT, WEB_ROOT, load_config
from .routers import audit, capture, projects, sessions, sites
from .services.capture_session import CaptureSessionManager
from .settings import (
    is_allowed_client,
    is_valid_extension_origin,
    origin_of,
    valid_host_header,
)
from .store.project_store import ProjectStore

_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_ALLOWED_ACTIONS = frozenset({"sync", "review"})


def create_app(config: AppConfig | None = None) -> FastAPI:
    cfg = config or load_config()
    project_store = ProjectStore(cfg.storage.projects_dir)
    if not project_store.list_projects():
        project_store.ensure_project("default", "Default Project")
    session_manager = CaptureSessionManager(project_store, cfg.analysis)

    app = FastAPI(title="WebMap2 Recon Workbench", version="0.1.0")
    app.state.config = cfg
    app.state.project_store = project_store
    app.state.session_manager = session_manager

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        host_header = request.headers.get("host")
        if not valid_host_header(
            host_header,
            allow_test_host=cfg.allow_test_host,
            bind_host=cfg.server.host,
        ):
            return JSONResponse(status_code=403, content={"detail": "Invalid Host header"})

        path = request.url.path
        origin = (request.headers.get("origin") or "").strip()
        client_host = request.client.host if request.client else None
        is_capture_api = path.startswith("/api/v1/chrome/capture/")
        is_chrome_session_api = (
            path == "/api/v1/chrome/sessions" or path.startswith("/api/v1/chrome/sessions/")
        )
        is_ext_projects_api = (
            path == "/api/v1/projects"
            and request.method.upper() in {"GET", "POST", "OPTIONS"}
        )
        is_ext_allowed = (
            (is_capture_api or is_chrome_session_api or is_ext_projects_api)
            and bool(origin)
            and is_valid_extension_origin(origin)
            and is_allowed_client(client_host, bind_host=cfg.server.host)
        )

        if request.method.upper() == "OPTIONS" and is_ext_allowed:
            return Response(
                status_code=204,
                headers={
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                    "Access-Control-Allow-Headers": "Content-Type, x-webmap-action, X-WebMap-Browser-Token",
                    "Vary": "Origin",
                },
            )

        if is_capture_api:
            if not is_allowed_client(client_host, bind_host=cfg.server.host):
                return JSONResponse(status_code=403, content={"detail": "Loopback client required"})
            response = await call_next(request)
            if is_ext_allowed:
                response.headers["Access-Control-Allow-Origin"] = origin
                response.headers["Vary"] = "Origin"
            return response

        if path.startswith("/api/") and request.method.upper() in _WRITE_METHODS:
            action = (request.headers.get("x-webmap-action") or "").strip().lower()
            if action not in _ALLOWED_ACTIONS:
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Missing or invalid x-webmap-action CSRF header"},
                )
            if origin:
                req_origin = origin_of(str(request.base_url))
                same_local_origin = (
                    origin_of(origin) == req_origin
                    or valid_host_header(
                        origin.split("://", 1)[-1],
                        allow_test_host=cfg.allow_test_host,
                        bind_host=cfg.server.host,
                    )
                )
                if not same_local_origin and not is_ext_allowed:
                    return JSONResponse(status_code=403, content={"detail": "Cross-origin write blocked"})

        response = await call_next(request)
        if is_ext_allowed:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
        return response

    @app.get("/api/v1/health")
    def health() -> dict:
        return {
            "status": "ok",
            "version": "0.1.0",
            "projects_dir": str(cfg.storage.projects_dir),
        }

    app.include_router(projects.router)
    app.include_router(sessions.router)
    app.include_router(capture.router)
    app.include_router(sites.router)
    app.include_router(audit.router)

    if PRISM_ROOT.is_dir():
        app.mount("/vendor/prism", StaticFiles(directory=str(PRISM_ROOT)), name="prism")

    if CYTOSCAPE_ROOT.is_dir():
        app.mount("/vendor/cytoscape", StaticFiles(directory=str(CYTOSCAPE_ROOT)), name="cytoscape")

    if WEB_ROOT.is_dir():
        app.mount("/", StaticFiles(directory=str(WEB_ROOT), html=True), name="web")

    return app
