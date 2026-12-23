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

_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d+$", re.I)


def build_atlas_router() -> APIRouter:
    router = APIRouter(tags=["atlas"])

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
        q: Optional[str] = None,
        weakness: Optional[str] = None,
        cls: Optional[str] = Query(default=None, alias="class"),
        program: Optional[str] = None,
        status: Optional[str] = None,
        min_severity: Optional[str] = None,
        min_bounty: Optional[float] = None,
        search_writeups: bool = False,
        sort: Optional[str] = None,
        offset: int = 0,
        limit: int = 30,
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
        source: Optional[str] = None,
    ) -> Dict[str, Any]:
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
        q: Optional[str] = None,
        product: Optional[str] = None,
        kev: bool = False,
        with_check: bool = False,
        severity: Optional[str] = None,
        offset: int = 0,
        limit: int = 40,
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
        cid = cve_id.upper()
        if not _CVE_ID_RE.match(cid):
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
        q: str = "",
        offset: int = 0,
        limit: int = 60,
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
    async def api_cve_find(request: Request, q: str = "") -> List[Dict[str, Any]]:
        if len(q.strip()) <= 1:
            return []
        try:
            return cve_mod.find_cves(request.app.state.db, q)
        except Exception:
            return []

    @router.get("/api/subdomains")
    async def api_subdomains(
        request: Request,
        program: str = "",
        suffix: str = "",
        q: str = "",
        offset: int = 0,
        limit: int = 120,
    ) -> Dict[str, Any]:
        store: SubdomainStore = request.app.state.subdomains
        s = store.surface_of(program)
        if not s:
            return {"total": 0, "rows": [], "surface": None}
        found = store.pick(s.handle, suffix[:253], q[:80])
        off = max(0, int(offset or 0))
        lim = min(max(int(limit or 120), 1), 2400)
        return {
            "total": len(found),
            "rows": found[off : off + lim],
            "surface": surface_to_dict(s),
            "in_scope_guaranteed": False,
        }

    @router.get("/api/subdomains/download")
    async def api_subdomains_download(
        request: Request,
        program: str = "",
        suffix: str = "",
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
        if not clean_suffix:
            data = gzip.decompress(store.packed(s.handle))
            return Response(content=data, headers=headers)
        names = store.pick(s.handle, clean_suffix, "")
        if not names:
            return JSONResponse({"error": "No subdomains are stored under that domain."}, status_code=404)
        return Response(content=("\n".join(names) + "\n").encode("utf-8"), headers=headers)

    @router.get("/api/search/quick")
    async def api_search_quick(
        request: Request,
        q: str = "",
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
