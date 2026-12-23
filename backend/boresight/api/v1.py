"""Boresight REST v1 API: OpenAPI 3.1, Hybrid Search, Ask, ReAct Agent, Triage, Custom Docs, Receipts, Health & 14 Tools."""

from __future__ import annotations

import json
import time
from typing import Any, AsyncIterator, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from .. import APP_NAME, __version__
from ..core.custom_docs import delete_custom_doc, get_custom_doc, list_custom_docs, upsert_custom_doc
from ..core.db import Database
from ..core.tools import INSTRUCTIONS, TOOLS, ToolError, ToolRuntime
from ..engine.agent import (
    delete_session,
    get_session_detail,
    list_sessions,
    run_agent_stream,
    run_ask_stream,
    run_ask_sync_payload,
    run_triage,
)
from ..engine.asmie_runtime import AsmieRuntime
from ..engine.embeddings import HybridSearchEngine
from ..engine.receipts import list_receipts, record_receipt


def _sse_event(event: str, data: Any) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False, default=str)}\n\n"


class SemanticSearchBody(BaseModel):
    query: str = Field(..., min_length=1, max_length=4096)
    scope: str = "all"
    source: Optional[str] = Field(default=None, max_length=128)
    mode: str = "hybrid"
    rrf_k: Optional[int] = Field(default=None, ge=1, le=500)
    alpha: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    topic: Optional[str] = Field(default=None, max_length=200)
    program: Optional[str] = Field(default=None, max_length=200)
    min_severity: Optional[str] = Field(default=None, max_length=32)
    status: Optional[str] = Field(default=None, max_length=64)
    limit: int = Field(default=10, ge=1, le=50)


class AskBody(BaseModel):
    question: str = Field(..., min_length=1, max_length=4096)
    program: Optional[str] = Field(default=None, max_length=200)
    topic: Optional[str] = Field(default=None, max_length=200)
    scope: str = "all"
    mode: str = "hybrid"
    limit: int = Field(default=6, ge=1, le=20)
    max_tokens: int = Field(default=512, ge=32, le=2048)
    temperature: float = Field(default=0.15, ge=0.0, le=1.5)
    stream: bool = True


class AgentRunBody(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=4096)
    session_id: Optional[str] = Field(default=None, max_length=128)
    mode: str = "agent"
    program: Optional[str] = Field(default=None, max_length=200)
    max_steps: int = Field(default=3, ge=1, le=6)
    max_tokens: int = Field(default=640, ge=64, le=2048)
    temperature: float = Field(default=0.15, ge=0.0, le=1.5)
    stream: bool = True


class TriageBody(BaseModel):
    title: str = Field(..., min_length=1, max_length=600)
    description: str = Field(default="", max_length=16_384)
    program: Optional[str] = Field(default=None, max_length=200)
    weakness: Optional[str] = Field(default=None, max_length=200)
    severity_claim: Optional[str] = Field(default=None, max_length=32)


class CustomDocBody(BaseModel):
    slug: str = Field(..., min_length=1, max_length=128)
    title: str = Field(..., min_length=1, max_length=400)
    content: str = Field(..., min_length=1, max_length=200_000)
    program: Optional[str] = Field(default=None, max_length=200)
    vuln_class: Optional[str] = Field(default=None, max_length=64)
    severity: Optional[str] = Field(default=None, max_length=32)
    tags: List[str] = Field(default_factory=list)
    source_path: Optional[str] = Field(default=None, max_length=512)


def build_v1_router() -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["boresight-v1"])

    @router.get("/openapi.json")
    async def v1_openapi(request: Request) -> Dict[str, Any]:
        settings = request.app.state.settings
        base = settings.public_url or str(request.base_url).rstrip("/")
        paths: Dict[str, Any] = {}
        for t in TOOLS:
            short = t.short_name
            paths[f"/api/v1/{short}"] = {
                "post": {
                    "operationId": short,
                    "summary": t.title,
                    "description": t.description,
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": t.input_schema}},
                    },
                    "responses": {
                        "200": {
                            "description": "Result",
                            "content": {"application/json": {"schema": {"type": "object", "additionalProperties": True}}},
                        },
                        "400": {"description": "Validation error with `error` message."},
                    },
                }
            }
        spec: Dict[str, Any] = {
            "openapi": "3.1.0",
            "info": {"title": APP_NAME, "version": __version__, "description": INSTRUCTIONS},
            "servers": [{"url": base}],
            "paths": paths,
            "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        }
        if settings.api_token:
            spec["security"] = [{"bearer": []}]
        return spec

    # ---- Hybrid Semantic + BM25 RRF Search ----
    @router.post("/semantic_search")
    async def semantic_search_post(body: SemanticSearchBody, request: Request) -> Dict[str, Any]:
        if not body.query.strip():
            raise HTTPException(status_code=400, detail="query must be non-empty.")
        se: HybridSearchEngine = request.app.state.search_engine
        db: Database = request.app.state.db
        t0 = time.perf_counter()
        try:
            res = se.hybrid_search(
                body.query,
                scope=body.scope,
                source=body.source,
                mode=body.mode,
                rrf_k=body.rrf_k,
                alpha=body.alpha,
                topic=body.topic,
                program=body.program,
                min_severity=body.min_severity,
                status=body.status,
                limit=body.limit,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        rcpt = record_receipt(
            db,
            caller="rest",
            tool_name="boresight_semantic_search",
            args=body.model_dump(exclude_none=True),
            result={"count": len(res["results"]), "mode": res["effective_mode"]},
            duration_ms=int((time.perf_counter() - t0) * 1000),
            summary=f"{len(res['results'])} {res['effective_mode']} hits for {body.query[:120]}",
        )
        return {**res, "receipt": rcpt}

    @router.get("/semantic_search")
    async def semantic_search_get(
        request: Request,
        query: str = Query(..., alias="query", min_length=1, max_length=4096),
        scope: str = Query(default="all", max_length=32),
        source: Optional[str] = Query(default=None, max_length=128),
        mode: str = Query(default="hybrid", max_length=32),
        rrf_k: Optional[int] = Query(default=None, ge=1, le=500),
        alpha: Optional[float] = Query(default=None, ge=0.0, le=1.0),
        topic: Optional[str] = Query(default=None, max_length=200),
        program: Optional[str] = Query(default=None, max_length=200),
        min_severity: Optional[str] = Query(default=None, max_length=32),
        status: Optional[str] = Query(default=None, max_length=64),
        limit: int = Query(default=10, ge=1, le=50),
    ) -> Dict[str, Any]:
        if not query.strip():
            raise HTTPException(status_code=400, detail="query must be non-empty.")
        body = SemanticSearchBody(
            query=query,
            scope=scope,
            source=source,
            mode=mode,
            rrf_k=rrf_k,
            alpha=alpha,
            topic=topic,
            program=program,
            min_severity=min_severity,
            status=status,
            limit=limit,
        )
        return await semantic_search_post(body, request)

    @router.get("/similar/{report_id}")
    async def similar_reports(
        report_id: int,
        request: Request,
        limit: int = Query(default=8, ge=1, le=30),
    ) -> Dict[str, Any]:
        if report_id <= 0:
            raise HTTPException(status_code=400, detail="report_id must be a positive integer.")
        se: HybridSearchEngine = request.app.state.search_engine
        res = se.similar_reports(report_id, limit=limit)
        if not res.get("found"):
            raise HTTPException(status_code=404, detail=f"Report {report_id} not found.")
        return res

    # ---- Grounded Local Q&A (/ask) ----
    @router.post("/ask")
    async def ask_endpoint(body: AskBody, request: Request) -> Any:
        if not body.question.strip():
            raise HTTPException(status_code=400, detail="question must be non-empty.")
        rt: ToolRuntime = request.app.state.tools
        llm: AsmieRuntime = request.app.state.llm
        if not llm.available:
            raise HTTPException(status_code=503, detail="Local ASMIE LLM model files are not available.")

        if body.stream:
            async def _gen() -> AsyncIterator[str]:
                async for ev in run_ask_stream(
                    rt,
                    llm,
                    question=body.question,
                    program=body.program,
                    topic=body.topic,
                    scope=body.scope,
                    mode=body.mode,
                    limit=body.limit,
                    max_tokens=body.max_tokens,
                    temperature=body.temperature,
                ):
                    yield _sse_event(ev["event"], ev["data"])

            return StreamingResponse(_gen(), media_type="text/event-stream")

        out = await run_ask_sync_payload(
            rt,
            llm,
            question=body.question,
            program=body.program,
            topic=body.topic,
            scope=body.scope,
            mode=body.mode,
            limit=body.limit,
            max_tokens=body.max_tokens,
            temperature=body.temperature,
        )
        return JSONResponse(out)

    # ---- Multi-Step ReAct Agent (/agent/run) & Sessions ----
    @router.post("/agent/run")
    async def agent_run(body: AgentRunBody, request: Request) -> Any:
        if not body.prompt.strip():
            raise HTTPException(status_code=400, detail="prompt must be non-empty.")
        rt: ToolRuntime = request.app.state.tools
        llm: AsmieRuntime = request.app.state.llm
        if not llm.available:
            raise HTTPException(status_code=503, detail="Local ASMIE LLM model files are not available.")

        if body.stream:
            async def _gen() -> AsyncIterator[str]:
                async for ev in run_agent_stream(
                    rt,
                    llm,
                    prompt=body.prompt,
                    session_id=body.session_id,
                    mode=body.mode,
                    program=body.program,
                    max_steps=body.max_steps,
                    max_tokens=body.max_tokens,
                    temperature=body.temperature,
                ):
                    yield _sse_event(ev["event"], ev["data"])

            return StreamingResponse(_gen(), media_type="text/event-stream")

        events: List[Dict[str, Any]] = []
        done_payload: Dict[str, Any] = {}
        async for ev in run_agent_stream(
            rt,
            llm,
            prompt=body.prompt,
            session_id=body.session_id,
            mode=body.mode,
            program=body.program,
            max_steps=body.max_steps,
            max_tokens=body.max_tokens,
            temperature=body.temperature,
        ):
            if ev["event"] in ("tool_call", "tool_result"):
                events.append(ev)
            elif ev["event"] == "done":
                done_payload = ev["data"]
            elif ev["event"] == "error":
                raise HTTPException(status_code=500, detail=ev["data"]["error"])
        return JSONResponse({**done_payload, "trace": events})

    @router.get("/agent/sessions")
    async def agent_sessions_list(
        request: Request,
        limit: int = Query(default=30, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
    ) -> Dict[str, Any]:
        return list_sessions(request.app.state.db, limit=limit, offset=offset)

    @router.get("/agent/sessions/{session_id}")
    async def agent_session_get(session_id: str, request: Request) -> Dict[str, Any]:
        detail = get_session_detail(request.app.state.db, session_id)
        if not detail:
            raise HTTPException(status_code=404, detail=f"Session {session_id} not found.")
        return detail

    @router.delete("/agent/sessions/{session_id}")
    async def agent_session_delete(session_id: str, request: Request) -> Dict[str, Any]:
        try:
            ok = delete_session(request.app.state.db, session_id)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        if not ok:
            raise HTTPException(status_code=404, detail=f"Session {session_id} not found.")
        return {"deleted": True, "session_id": session_id}

    # ---- Cryptographic Tool Receipts ----
    @router.get("/receipts")
    async def receipts_list(
        request: Request,
        session_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        caller: Optional[str] = None,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> Dict[str, Any]:
        return list_receipts(
            request.app.state.db,
            session_id=session_id,
            tool_name=tool_name,
            caller=caller,
            limit=limit,
            offset=offset,
        )

    # ---- Pre-Submission Triage ----
    @router.post("/triage")
    async def triage_endpoint(body: TriageBody, request: Request) -> Dict[str, Any]:
        if not body.title.strip():
            raise HTTPException(status_code=400, detail="title must be non-empty.")
        rt: ToolRuntime = request.app.state.tools
        llm: AsmieRuntime = request.app.state.llm
        if not llm.available:
            raise HTTPException(status_code=503, detail="Local ASMIE LLM model files are not available.")
        return await run_triage(
            rt,
            llm,
            title=body.title,
            description=body.description,
            program=body.program,
            weakness=body.weakness,
            severity_claim=body.severity_claim,
        )

    # ---- Custom Local Researcher Notes (`custom_docs`) ----
    @router.get("/docs")
    async def docs_list(
        request: Request,
        program: Optional[str] = Query(default=None, max_length=200),
        vuln_class: Optional[str] = Query(default=None, max_length=64),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=1_000_000),
    ) -> Dict[str, Any]:
        return list_custom_docs(
            request.app.state.db, program=program, vuln_class=vuln_class, limit=limit, offset=offset
        )

    @router.post("/docs")
    async def docs_upsert(body: CustomDocBody, request: Request) -> Dict[str, Any]:
        db: Database = request.app.state.db
        se: HybridSearchEngine = request.app.state.search_engine
        try:
            doc = upsert_custom_doc(
                db,
                slug=body.slug,
                title=body.title,
                content=body.content,
                program=body.program,
                vuln_class=body.vuln_class,
                severity=body.severity,
                tags=body.tags,
                source_path=body.source_path,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        embedded = False
        if se.embedder.available:
            try:
                embedded = se.embed_custom_doc(doc)
            except Exception:
                embedded = False
        return {**doc, "embedded": embedded}

    @router.get("/docs/{slug}")
    async def docs_get(slug: str, request: Request) -> Dict[str, Any]:
        if not slug.strip() or len(slug) > 128 or ".." in slug or "\x00" in slug:
            raise HTTPException(status_code=400, detail="Invalid custom doc slug.")
        doc = get_custom_doc(request.app.state.db, slug)
        if not doc:
            raise HTTPException(status_code=404, detail=f"Custom doc '{slug}' not found.")
        return doc

    @router.delete("/docs/{slug}")
    async def docs_delete(slug: str, request: Request) -> Dict[str, Any]:
        if not slug.strip() or len(slug) > 128 or ".." in slug or "\x00" in slug:
            raise HTTPException(status_code=400, detail="Invalid custom doc slug.")
        try:
            ok = delete_custom_doc(request.app.state.db, slug)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        if not ok:
            raise HTTPException(status_code=404, detail=f"Custom doc '{slug}' not found.")
        request.app.state.search_engine.invalidate("custom_docs")
        return {"deleted": True, "slug": slug}

    # ---- Corpus / Ingest / Trainset / Pack Status & System Health ----
    @router.get("/ingest/status")
    async def ingest_status_endpoint(request: Request) -> Dict[str, Any]:
        return request.app.state.db.ingest_status()

    @router.get("/system/health")
    async def system_health(request: Request) -> Dict[str, Any]:
        db: Database = request.app.state.db
        llm: AsmieRuntime = request.app.state.llm
        se: HybridSearchEngine = request.app.state.search_engine
        settings = request.app.state.settings
        started_at: float = getattr(request.app.state, "started_at", time.time())

        sqlite_ok = True
        sqlite_version = ""
        journal_mode = ""
        try:
            sqlite_version = str(db.fetchone("SELECT sqlite_version() AS v")["v"])
            journal_mode = str(db.fetchone("PRAGMA journal_mode")["journal_mode"])
        except Exception:
            sqlite_ok = False

        return {
            "status": "ok" if sqlite_ok else "degraded",
            "product": APP_NAME,
            "version": __version__,
            "offline_mode": settings.offline,
            "uptime_s": round(time.time() - started_at, 1),
            "sqlite": {
                "ok": sqlite_ok,
                "version": sqlite_version,
                "journal_mode": journal_mode,
                "db_path": str(db.db_path),
                "db_exists": db.db_path.exists(),
                "db_bytes": db.db_path.stat().st_size if db.db_path.exists() else 0,
                "readonly": db.readonly,
            },
            "asmie": llm.health_info(),
            "embeddings": se.stats(),
            "tools_count": len(TOOLS),
            "spa_built": bool(settings.frontend_dist_dir and (settings.frontend_dist_dir / "index.html").exists()),
        }

    # ---- Catch-all HexBrain/Boresight REST Tools (`GET|POST /api/v1/{tool}`) ----
    @router.get("/{tool}")
    async def tool_get(tool: str, request: Request) -> Any:
        rt: ToolRuntime = request.app.state.tools
        tdef = rt.resolve_tool(tool)
        if not tdef:
            return JSONResponse(
                {"error": f'Unknown tool "{tool}".', "available": [t.short_name for t in TOOLS]},
                status_code=404,
            )
        args = dict(request.query_params)
        try:
            out = rt.execute(tdef.name, args, caller="rest", record_audit=True)
            return JSONResponse(out["data"])
        except (ToolError, ValueError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    @router.post("/{tool}")
    async def tool_post(tool: str, request: Request) -> Any:
        rt: ToolRuntime = request.app.state.tools
        tdef = rt.resolve_tool(tool)
        if not tdef:
            return JSONResponse(
                {"error": f'Unknown tool "{tool}".', "available": [t.short_name for t in TOOLS]},
                status_code=404,
            )
        raw = await request.body()
        if raw.strip():
            try:
                parsed = json.loads(raw.decode("utf-8"))
                args = parsed if isinstance(parsed, dict) else {}
            except Exception:
                return JSONResponse({"error": "Invalid JSON request body."}, status_code=400)
        else:
            args = {}
        try:
            out = rt.execute(tdef.name, args, caller="rest", record_audit=True)
            return JSONResponse(out["data"])
        except (ToolError, ValueError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return router
