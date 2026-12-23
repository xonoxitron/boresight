"""Radial-Dial Atlas and UI Read APIs (`/api/*` + `/logos/{filename}`).

100% offline: serves local SQLite data, local gzipped subdomains, and local logos.
"""

from __future__ import annotations

import gzip
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse

from ..core import cves as cve_mod
from ..core.db import Database
from ..core.defences import DEFENCES, defence_by_id
from ..core.subdomains import SubdomainStore, surface_to_dict
from ..core.taxonomy import class_of, status_label
from ..core.tools import request_lines
from ..engine.embeddings import HybridSearchEngine

_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{1,12}$", re.I)
_MAX_QUERY_LEN = 4096


def build_atlas_router() -> APIRouter:
    router = APIRouter(tags=["atlas"])

    @router.get("/api/semantic-map")
    async def api_semantic_map(
        request: Request,
        include_lateral: int = Query(default=1, ge=0, le=1),
        include_kev: int = Query(default=1, ge=0, le=1),
    ) -> Response:
        se: HybridSearchEngine = request.app.state.search_engine
        raw_bytes = se.semantic_map_json_bytes(
            include_lateral=bool(include_lateral),
            include_kev=bool(include_kev),
        )
        return Response(
            content=raw_bytes,
            media_type="application/json",
            headers={"Cache-Control": "private, max-age=120"},
        )

    @router.get("/api/semantic-neighbors/{report_id}")
    async def api_semantic_neighbors(
        report_id: int,
        request: Request,
        limit: int = Query(default=10, ge=1, le=30),
    ) -> Dict[str, Any]:
        if report_id <= 0:
            raise HTTPException(status_code=400, detail="report_id must be a positive integer.")
        se: HybridSearchEngine = request.app.state.search_engine
        res = se.semantic_neighbors(report_id, limit=limit)
        if not res.get("found"):
            raise HTTPException(status_code=404, detail=f"Report {report_id} not found.")
        return res

    @router.get("/api/program-matrix")
    async def api_program_matrix(
        request: Request,
        limit: int = Query(default=120, ge=1, le=500),
    ) -> JSONResponse:
        db: Database = request.app.state.db
        return JSONResponse(
            db.get_program_matrix(limit=limit),
            headers={"Cache-Control": "private, max-age=120"},
        )

    @router.get("/api/cve-matrix")
    async def api_cve_matrix(
        request: Request,
        limit: int = Query(default=6000, ge=1, le=20000),
    ) -> JSONResponse:
        db: Database = request.app.state.db
        return JSONResponse(
            db.get_cve_matrix(limit=limit),
            headers={"Cache-Control": "private, max-age=300"},
        )

    @router.get("/api/graph")
    async def api_graph(request: Request) -> JSONResponse:
        db: Database = request.app.state.db
        return JSONResponse(db.get_graph(), headers={"Cache-Control": "private, max-age=120"})

    @router.get("/api/leaves")
    async def api_leaves(
        request: Request,
        program: Optional[str] = None,
        cls: Optional[str] = Query(default=None, alias="class"),
        weakness: Optional[str] = None,
    ) -> JSONResponse:
        db: Database = request.app.state.db
        if program:
            out = db.get_program_leaves(program[:200], (cls or "")[:40])
        else:
            names = [w for w in (weakness or "").split("|") if w]
            out = db.get_leaves(names)
        return JSONResponse(out, headers={"Cache-Control": "private, max-age=120"})

    @router.get("/api/program-dots")
    async def api_program_dots(request: Request, program: str = "") -> JSONResponse:
        db: Database = request.app.state.db
        out = db.get_program_dots(program) if program else {}
        return JSONResponse(out, headers={"Cache-Control": "private, max-age=120"})

    @router.get("/api/chains")
    async def api_chains(request: Request, limit: int = Query(default=60, ge=1, le=200)) -> JSONResponse:
        db: Database = request.app.state.db
        return JSONResponse(db.get_attack_chains(limit=limit), headers={"Cache-Control": "private, max-age=120"})

    @router.get("/api/reports")
    async def api_reports(
        request: Request,
        q: Optional[str] = Query(default=None, max_length=_MAX_QUERY_LEN),
        weakness: Optional[str] = Query(default=None, max_length=2000),
        cls: Optional[str] = Query(default=None, alias="class", max_length=64),
        program: Optional[str] = Query(default=None, max_length=256),
        status: Optional[str] = Query(default=None, max_length=64),
        min_severity: Optional[str] = Query(default=None, max_length=32),
        min_bounty: Optional[float] = Query(default=None, ge=0.0, le=1e9),
        search_writeups: bool = False,
        sort: Optional[str] = Query(default=None, max_length=32),
        offset: int = Query(default=0, ge=0, le=1_000_000),
        limit: int = Query(default=30, ge=1, le=100),
    ) -> Dict[str, Any]:
        db: Database = request.app.state.db
        return db.list_reports(
            q=q,
            weakness=weakness,
            cls=cls,
            program=program,
            status=status,
            min_severity=min_severity,
            min_bounty=min_bounty,
            in_writeups=search_writeups,
            sort=sort,
            offset=offset,
            limit=limit,
        )

    @router.get("/api/report/{report_id}")
    async def api_report_detail(report_id: int, request: Request) -> Dict[str, Any]:
        if report_id <= 0:
            raise HTTPException(status_code=400, detail="report_id must be a positive integer.")
        db: Database = request.app.state.db
        rep = db.get_report(report_id)
        if not rep:
            raise HTTPException(status_code=404, detail=f"Report {report_id} not found.")
        eff_weak = rep.get("weakness") or rep.get("weakness_guess")
        cdef = class_of(eff_weak)
        return {
            **rep,
            "vuln_class_id": cdef.id,
            "vuln_class_name": cdef.name,
            "status_label": status_label(rep.get("substate")),
            "requests_seen": request_lines(rep.get("body") or ""),
            "related": db.related_reports(rep, limit=6),
        }

    @router.get("/api/bypasses")
    async def api_bypasses(request: Request) -> Dict[str, Any]:
        db: Database = request.app.state.db
        counts = db.defence_counts()
        items = [
            {
                "id": d.id,
                "name": d.name,
                "about": d.about,
                "count": counts.get(d.id, 0),
            }
            for d in DEFENCES
        ]
        items.sort(key=lambda x: (-x["count"], x["id"]))
        return {"total_tags": sum(counts.values()), "defences": items}

    @router.get("/api/bypasses/{tag}")
    async def api_bypass_tag(
        tag: str,
        request: Request,
        limit: int = Query(default=100, ge=1, le=250),
    ) -> Dict[str, Any]:
        d = defence_by_id(tag)
        if not d:
            raise HTTPException(status_code=404, detail=f"Unknown bypass tag '{tag}'.")
        db: Database = request.app.state.db
        reports = db.reports_by_defence(tag, limit=limit)
        return {
            "id": d.id,
            "name": d.name,
            "about": d.about,
            "count": len(reports),
            "reports": reports,
        }

    @router.get("/api/payloads")
    async def api_payloads(request: Request, source: Optional[str] = None) -> Dict[str, Any]:
        db: Database = request.app.state.db
        topics = db.technique_topics(source=source)
        sources = db.technique_sources()
        return {
            "source": source,
            "total_topics": len(topics),
            "total_passages": sum(int(t["n"]) for t in topics),
            "sources": sources,
            "topics": topics,
        }

    @router.get("/api/payloads/{topic:path}")
    async def api_payload_topic(
        topic: str,
        request: Request,
        source: Optional[str] = Query(default=None, max_length=128),
    ) -> Dict[str, Any]:
        if not topic or len(topic) > 512 or "\x00" in topic:
            raise HTTPException(status_code=400, detail="Invalid payload topic.")
        db: Database = request.app.state.db
        rows = db.techniques_of(topic, source=source)
        if not rows:
            # Case-insensitive fallback
            all_topics = db.technique_topics(source=source)
            matched = next((t["topic"] for t in all_topics if t["topic"].lower() == topic.lower()), None)
            if matched:
                rows = db.techniques_of(matched, source=source)
                topic = matched
        if not rows:
            raise HTTPException(status_code=404, detail=f"Payload topic '{topic}' not found.")
        row_sources = sorted({r["source"] for r in rows if r.get("source")})
        return {
            "topic": topic,
            "source": rows[0].get("source"),
            "sources": row_sources,
            "class_id": rows[0].get("class_id"),
            "count": len(rows),
            "passages": rows,
        }

    @router.get("/api/cves")
    async def api_cves(
        request: Request,
        q: Optional[str] = Query(default=None, max_length=_MAX_QUERY_LEN),
        product: Optional[str] = Query(default=None, max_length=128),
        kev: bool = False,
        with_check: bool = False,
        severity: Optional[str] = Query(default=None, max_length=32),
        offset: int = Query(default=0, ge=0, le=1_000_000),
        limit: int = Query(default=40, ge=1, le=100),
    ) -> Dict[str, Any]:
        db: Database = request.app.state.db
        listing = cve_mod.list_cves(
            db,
            q=q,
            product=product,
            kev_only=kev,
            with_check=with_check,
            severity=severity,
            offset=offset,
            limit=limit,
        )
        return {
            **listing,
            "stats": cve_mod.cve_stats(db),
            "top_products": cve_mod.cve_products(db, limit=30),
        }

    @router.get("/api/cve/{cve_id}")
    async def api_cve_detail(cve_id: str, request: Request) -> Dict[str, Any]:
        cid = (cve_id or "").strip().upper()
        if len(cid) > 32 or not _CVE_ID_RE.match(cid):
            raise HTTPException(status_code=400, detail="Invalid CVE identifier.")
        db: Database = request.app.state.db
        c = cve_mod.get_cve(db, cid)
        if c:
            return {"found": True, "stub": False, **c}
        stub = cve_mod.get_cve_stub(db, cid)
        if stub:
            return {"found": True, "stub": True, **stub}
        raise HTTPException(status_code=404, detail=f"CVE {cid} not found.")

    @router.get("/api/cve-band")
    async def api_cve_band(
        request: Request,
        year: int = Query(default=0),
        month: int = Query(default=0),
        band: int = Query(default=-1),
        q: str = Query(default="", max_length=_MAX_QUERY_LEN),
        offset: int = Query(default=0, ge=0, le=1_000_000),
        limit: int = Query(default=60, ge=1, le=1500),
    ) -> JSONResponse:
        ok = (1990 <= year <= 2100) and (0 <= month <= 12) and (0 <= band <= 4)
        out = (
            cve_mod.cve_band(request.app.state.db, year, month, band, q=q, offset=offset, limit=limit)
            if ok
            else {"total": 0, "rows": []}
        )
        return JSONResponse(out, headers={"Cache-Control": "private, max-age=120"})

    @router.get("/api/cve-core")
    async def api_cve_core(request: Request) -> JSONResponse:
        return JSONResponse(
            cve_mod.cve_core(request.app.state.db),
            headers={"Cache-Control": "private, max-age=600"},
        )

    @router.get("/api/cve-find")
    async def api_cve_find(
        request: Request,
        q: str = Query(default="", max_length=_MAX_QUERY_LEN),
    ) -> List[Dict[str, Any]]:
        if len(q.strip()) <= 1:
            return []
        try:
            return cve_mod.find_cves(request.app.state.db, q)
        except Exception:
            return []

    @router.get("/api/subdomains")
    async def api_subdomains(
        request: Request,
        program: str = Query(default="", max_length=256),
        suffix: str = Query(default="", max_length=253),
        q: str = Query(default="", max_length=256),
        offset: int = Query(default=0, ge=0, le=10_000_000),
        limit: int = Query(default=120, ge=1, le=2400),
    ) -> Dict[str, Any]:
        store: SubdomainStore = request.app.state.subdomains
        s = store.surface_of(program)
        if not s:
            return {"total": 0, "rows": [], "surface": None}
        found = store.pick(s.handle, suffix[:253], q[:80])
        return {
            "total": len(found),
            "rows": found[offset : offset + limit],
            "surface": surface_to_dict(s),
            "in_scope_guaranteed": False,
        }

    @router.get("/api/subdomains/download")
    async def api_subdomains_download(
        request: Request,
        program: str = Query(default="", max_length=256),
        suffix: str = Query(default="", max_length=253),
    ) -> Response:
        store: SubdomainStore = request.app.state.subdomains
        s = store.surface_of(program)
        if not s:
            return JSONResponse({"error": "No subdomains are stored for this program."}, status_code=404)
        clean_suffix = re.sub(r"[^a-z0-9._-]", "", suffix[:253].lower())
        filename = f"{clean_suffix or s.handle}-subdomains.txt"
        headers = {
            "Content-Type": "text/plain; charset=utf-8",
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        }
        try:
            if not clean_suffix:
                data = gzip.decompress(store.packed(s.handle))
                return Response(content=data, headers=headers)
            names = store.pick(s.handle, clean_suffix, "")
        except OSError:
            return JSONResponse({"error": "Subdomain archive could not be read."}, status_code=404)
        if not names:
            return JSONResponse({"error": "No subdomains are stored under that domain."}, status_code=404)
        return Response(content=("\n".join(names) + "\n").encode("utf-8"), headers=headers)

    @router.get("/api/search/quick")
    async def api_search_quick(
        request: Request,
        q: str = Query(default="", max_length=_MAX_QUERY_LEN),
        limit: int = Query(default=8, ge=1, le=25),
    ) -> Dict[str, Any]:
        return request.app.state.db.quick_search(q, limit=limit)

    @router.get("/logos/{filename}")
    async def serve_logo(filename: str, request: Request) -> Response:
        if not _SAFE_FILENAME_RE.match(filename) or ".." in filename:
            raise HTTPException(status_code=400, detail="Invalid filename.")
        settings = request.app.state.settings
        db: Database = request.app.state.db
        for base in [db.db_path.parent / "logos", settings.logos_dir]:
            if base is None:
                continue
            fpath: Path = base / filename
            if fpath.is_file():
                return FileResponse(str(fpath), headers={"Cache-Control": "public, max-age=86400"})
        raise HTTPException(status_code=404, detail="Logo not found.")

    return router
