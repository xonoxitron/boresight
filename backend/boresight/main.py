"""FastAPI application factory, optional bearer auth, CORS, and offline SPA mount."""

from __future__ import annotations

import hmac
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Optional

from fastapi import FastAPI, Request, Response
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


def create_app(
    settings: Optional[BoresightSettings] = None,
    *,
    db_path: Optional[str | Path] = None,
    readonly: bool = False,
) -> FastAPI:
    cfg = settings or (BoresightSettings.from_env(db_path=db_path) if db_path is not None else get_settings())
    db = Database(cfg.db_path, readonly=readonly, settings=cfg)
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
        expected = cfg.api_token

        @app.middleware("http")
        async def _bearer_auth(request: Request, call_next: Any) -> Response:
            if request.method == "OPTIONS":
                return await call_next(request)
            path = request.url.path
            if (path.startswith("/api/") or path.startswith("/v1/")) and path != "/api/v1/system/health":
                auth = request.headers.get("authorization") or ""
                x_api_key = (request.headers.get("x-api-key") or "").strip()
                token: Optional[str] = None
                if auth.lower().startswith("bearer "):
                    token = auth[7:].strip()
                elif x_api_key:
                    token = x_api_key
                if not token:
                    return JSONResponse(
                        {"error": "Missing Bearer token or x-api-key header."},
                        status_code=401,
                    )
                if not hmac.compare_digest(token, expected):
                    return JSONResponse({"error": "Invalid API token."}, status_code=403)
            return await call_next(request)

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
                        "openai_models": "/v1/models",
                        "anthropic_messages": "/v1/messages",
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
