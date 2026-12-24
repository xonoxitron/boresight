"""FastAPI application factory, pure ASGI security headers & optional bearer auth, CORS, and offline SPA mount."""

from __future__ import annotations

import hmac
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Optional

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

from . import APP_NAME, TAGLINE, __version__
from .api.anthropic_compat import build_anthropic_router
from .api.atlas import build_atlas_router
from .api.mcp import build_mcp_router
from .api.ollama_compat import build_ollama_router
from .api.openai_compat import build_openai_router
from .api.v1 import build_v1_router
from .config import BoresightSettings, get_settings
from .core.db import Database
from .core.subdomains import SubdomainStore
from .core.tools import ToolRuntime
from .engine.asmie_runtime import AsmieRuntime
from .engine.embeddings import HybridSearchEngine

_OFFLINE_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

_SECURITY_HEADERS = (
    (b"content-security-policy", _OFFLINE_CSP.encode("ascii")),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
)


class _SecurityHeadersMiddleware:
    """Pure ASGI security headers middleware (zero StreamingResponse/receive wrapping)."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def _send_with_headers(message: Dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers") or [])
                present = {k.lower() for k, _ in headers}
                for hk, hv in _SECURITY_HEADERS:
                    if hk not in present:
                        headers.append((hk, hv))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, _send_with_headers)


class _BearerAuthMiddleware:
    """Pure ASGI Bearer / x-api-key auth middleware preserving native streaming disconnect."""

    def __init__(self, app: Any, expected_token: str) -> None:
        self.app = app
        self.expected = expected_token

    async def __call__(self, scope: Dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope.get("type") != "http" or scope.get("method") == "OPTIONS":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "")
        if (path.startswith("/api/") or path.startswith("/v1/")) and path != "/api/v1/system/health":
            hdrs = {k.lower(): v.decode("latin-1") for k, v in (scope.get("headers") or [])}
            auth = hdrs.get(b"authorization", "")
            x_api_key = hdrs.get(b"x-api-key", "").strip()
            token: Optional[str] = None
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()
            elif x_api_key:
                token = x_api_key
            if not token:
                resp = JSONResponse({"error": "Missing Bearer token or x-api-key header."}, status_code=401)
                await resp(scope, receive, send)
                return
            if not hmac.compare_digest(token, self.expected):
                resp = JSONResponse({"error": "Invalid API token."}, status_code=403)
                await resp(scope, receive, send)
                return

        await self.app(scope, receive, send)


def create_app(
    settings: Optional[BoresightSettings] = None,
    *,
    db_path: Optional[str | Path] = None,
    readonly: bool = False,
) -> FastAPI:
    cfg = settings or (BoresightSettings.from_env(db_path=db_path) if db_path is not None else get_settings())
    effective_readonly = bool(readonly or getattr(cfg, "readonly", False))
    db = Database(cfg.db_path, readonly=effective_readonly, settings=cfg)
    search_engine = HybridSearchEngine(db, embedder_dir=cfg.embedder_dir, settings=cfg)
    subdomains = SubdomainStore(db)
    tools = ToolRuntime(db, search_engine, subdomains)
    llm = AsmieRuntime(cfg)

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            try:
                llm.close()
            except Exception:
                pass
            try:
                db.close()
            except Exception:
                pass

    app = FastAPI(
        title=APP_NAME,
        description=TAGLINE,
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
        lifespan=_lifespan,
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.search_engine = search_engine
    app.state.subdomains = subdomains
    app.state.tools = tools
    app.state.llm = llm
    app.state.started_at = time.time()

    # Localhost dev CORS + user-configured origins
    cors_origins = list(
        dict.fromkeys(
            [
                "http://127.0.0.1:5173",
                "http://localhost:5173",
                "http://127.0.0.1:8787",
                "http://localhost:8787",
                *cfg.allowed_origins,
            ]
        )
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )
    if cfg.api_token:
        app.add_middleware(_BearerAuthMiddleware, expected_token=cfg.api_token)
    app.add_middleware(_SecurityHeadersMiddleware)

    app.include_router(build_mcp_router())
    app.include_router(build_openai_router())
    app.include_router(build_anthropic_router())
    app.include_router(build_ollama_router())
    app.include_router(build_v1_router())
    app.include_router(build_atlas_router())

    # 100% offline SPA static serving from frontend/dist/ with client-side route fallback
    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str) -> Response:
        if full_path.startswith(("api/", "v1/", "logos/")) or full_path in ("api", "v1", "logos"):
            return JSONResponse({"error": "Not found."}, status_code=404)
        dist_dir = cfg.frontend_dist_dir
        if not dist_dir or not dist_dir.exists():
            return JSONResponse(
                {
                    "product": APP_NAME,
                    "version": __version__,
                    "tagline": TAGLINE,
                    "offline": cfg.offline,
                    "spa_built": False,
                    "endpoints": {
                        "health": "/api/v1/system/health",
                        "ingest_status": "/api/v1/ingest/status",
                        "openapi": "/api/v1/openapi.json",
                        "mcp": "/api/mcp",
                        "hunt": "/api/v1/hunt",
                        "enrich": "/api/v1/enrich",
                        "openai_models": "/v1/models",
                        "anthropic_messages": "/v1/messages",
                        "anthropic_count_tokens": "/v1/messages/count_tokens",
                        "ollama_tags": "/api/tags",
                        "semantic_map": "/api/semantic-map",
                        "program_matrix": "/api/program-matrix",
                        "cve_matrix": "/api/cve-matrix",
                        "graph": "/api/graph",
                    },
                }
            )
        dist_resolved = dist_dir.resolve()
        if full_path:
            candidate = (dist_resolved / full_path).resolve()
            try:
                candidate.relative_to(dist_resolved)
                if candidate.is_file():
                    return FileResponse(str(candidate))
            except ValueError:
                return JSONResponse({"error": "Invalid path."}, status_code=400)
        index_html = dist_resolved / "index.html"
        if index_html.is_file():
            return FileResponse(str(index_html))
        return JSONResponse({"error": "Frontend index.html not found."}, status_code=404)

    return app


def __getattr__(name: str) -> Any:
    if name == "app":
        return create_app()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
