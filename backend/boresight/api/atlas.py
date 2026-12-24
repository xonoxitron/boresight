"""Radial-Dial Atlas and UI Read APIs (`/api/*` + `/logos/{filename}`).

100% offline: serves local SQLite data, streaming gzipped subdomains, and local logos.
All blocking SQLite/ONNX/PCA/gzip handlers execute on the dedicated read thread pool.
"""

from __future__ import annotations

import asyncio
import functools
import gzip
import json
import os
import re
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse

from ..core import cves as cve_mod
from ..core.db import PROGRAM_SQL, WEAK_SQL, Database
from ..core.defences import DEFENCES, defence_by_id
from ..core.subdomains import SubdomainStore, surface_to_dict
from ..core.taxonomy import OTHER, SEVERITIES, class_of, sev_index, status_label
from ..core.tools import request_lines
from ..engine.embeddings import HybridSearchEngine

_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{1,12}$", re.I)
_MAX_QUERY_LEN = 4096
_STREAM_CHUNK_BYTES = 64 * 1024  # 64 KiB streaming decompression chunks


async def _run_read(request: Request, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    loop = asyncio.get_running_loop()
    executor = getattr(request.app.state, "read_executor", None)
    return await loop.run_in_executor(executor, functools.partial(fn, *args, **kwargs))


def _norm_logo_url(logo_file: Optional[str]) -> Optional[str]:
    if not logo_file:
        return None
    if logo_file.startswith("/") or logo_file.startswith("data:"):
        return logo_file
    return f"/logos/{logo_file}"


def _program_detail_fallback(db: Database, store: SubdomainStore, handle_or_name: str) -> Optional[Dict[str, Any]]:
    """Lightweight single-program lookup matching handle or display name case-insensitively."""
    needle = (handle_or_name or "").strip()
    if not needle:
        return None
    low = needle.lower()

    rows = db.fetchall(
        f"SELECT {PROGRAM_SQL} AS pname, program AS handle, severity, {WEAK_SQL} AS weakness, "
        "bounty, substate, (body IS NOT NULL AND length(body) > 0) AS has_body "
        "FROM reports "
        "WHERE lower(COALESCE(program, '')) = ? OR lower(COALESCE(program_name, '')) = ?",
        (low, low),
    )
    if not rows:
        return None

    display_name = str(rows[0]["pname"] or needle)
    handle = next((str(r["handle"]).strip().lower() for r in rows if r["handle"]), low)

    prog_row = db.fetchone(
        "SELECT name, handle, logo_file FROM programs WHERE lower(COALESCE(handle, '')) = ? OR lower(name) = ? LIMIT 1",
        (handle, display_name.lower()),
    )
    logo_file = prog_row["logo_file"] if prog_row else None
    if prog_row and prog_row["name"]:
        display_name = str(prog_row["name"])
    if prog_row and prog_row["handle"]:
        handle = str(prog_row["handle"]).strip().lower()

    full_writeups = 0
    total_bounty = 0.0
    bounties: List[float] = []
    max_bounty = 0.0
    valid_n = 0
    known_substate_n = 0
    classes_cnt: Dict[str, int] = {}
    classes_sev: Dict[str, str] = {}
    sev_counts = [0, 0, 0, 0, 0]
    closed_map: Dict[str, int] = {}

    for r in rows:
        if r["has_body"]:
            full_writeups += 1
        b = float(r["bounty"] or 0.0)
        if b > 0:
            total_bounty += b
            bounties.append(b)
            if b > max_bounty:
                max_bounty = b
        sub = r["substate"]
        if sub:
            known_substate_n += 1
            if sub == "resolved":
                valid_n += 1
        lbl = status_label(sub)
        closed_map[lbl] = closed_map.get(lbl, 0) + 1
        cid = class_of(r["weakness"]).id
        sidx = sev_index(r["severity"])
        classes_cnt[cid] = classes_cnt.get(cid, 0) + 1
        classes_sev[cid] = classes_sev.get(cid, "") + str(sidx)
        sev_counts[sidx] += 1

    bounties.sort()
    if bounties:
        mid = len(bounties) // 2
        med = bounties[mid] if len(bounties) % 2 == 1 else (bounties[mid - 1] + bounties[mid]) / 2.0
    else:
        med = 0.0
    valid_rate = round(100.0 * valid_n / known_substate_n, 1) if known_substate_n > 0 else 0.0
    cls_sorted = sorted(classes_cnt.items(), key=lambda kv: (-kv[1], kv[0]))
    top_cls = cls_sorted[0][0] if cls_sorted else OTHER.id
    by_class = sorted(classes_sev.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    closed_as = [{"status": k, "reports": v} for k, v in sorted(closed_map.items(), key=lambda kv: (-kv[1], kv[0]))]

    surf = store.surface_of(display_name) or store.surface_of(handle)
    surf_dict = surface_to_dict(surf) if surf else None
    sub_total = int(surf.total) if surf else 0
    if sub_total == 0:
        pa_row = db.fetchone("SELECT total FROM program_assets WHERE lower(handle) = ? LIMIT 1", (handle,))
        if pa_row:
            sub_total = int(pa_row["total"] or 0)

    return {
        "name": display_name,
        "handle": handle,
        "logo": _norm_logo_url(logo_file),
        "logo_file": logo_file,
        "reports": len(rows),
        "count": len(rows),
        "full_writeups": full_writeups,
        "total_bounty": round(total_bounty, 2),
        "bounty": round(total_bounty, 2),
        "median_bounty": round(med, 2),
        "max_bounty": round(max_bounty, 2),
        "valid_rate": valid_rate,
        "top_class": top_cls,
        "classes": [[k, v] for k, v in cls_sorted],
        "byClass": [[k, v] for k, v in by_class],
        "sev_counts": sev_counts,
        "severities": list(SEVERITIES),
        "closed_as": closed_as,
        "subdomains": sub_total,
        "surface": surf_dict,
    }


def _get_program_detail(db: Database, store: SubdomainStore, handle_or_name: str) -> Optional[Dict[str, Any]]:
    fn = getattr(db, "get_program_detail", None)
    if callable(fn):
        try:
            detail = fn(handle_or_name)
            if detail is None:
                return None
            out = dict(detail)
            # Ensure frontend-expected compatibility aliases are always populated
            out.setdefault("count", out.get("reports", 0))
            out.setdefault("reports", out.get("count", 0))
            out.setdefault("bounty", out.get("total_bounty", 0.0))
            out.setdefault("total_bounty", out.get("bounty", 0.0))
            if "logo" not in out:
                out["logo"] = _norm_logo_url(out.get("logo_file"))
            if "surface" not in out or out["surface"] is None:
                surf = store.surface_of(str(out.get("name") or handle_or_name)) or store.surface_of(
                    str(out.get("handle") or handle_or_name)
                )
                out["surface"] = surface_to_dict(surf) if surf else None
            return out
        except Exception:
            pass
    return _program_detail_fallback(db, store, handle_or_name)


def build_atlas_router() -> APIRouter:
    router = APIRouter(tags=["atlas"])

    @router.get("/api/semantic-map")
    async def api_semantic_map(
        request: Request,
        include_lateral: int = Query(default=1, ge=0, le=1),
        include_kev: int = Query(default=1, ge=0, le=1),
    ) -> Response:
        se: HybridSearchEngine = request.app.state.search_engine
        raw_bytes = await _run_read(
            request,
            se.semantic_map_json_bytes,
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
        res = await _run_read(request, se.semantic_neighbors, report_id, limit=limit)
        if not res.get("found"):
            raise HTTPException(status_code=404, detail=f"Report {report_id} not found.")
        return res

    @router.get("/api/program-matrix")
    async def api_program_matrix(
        request: Request,
        limit: int = Query(default=120, ge=1, le=500),
    ) -> JSONResponse:
        db: Database = request.app.state.db
        data = await _run_read(request, db.get_program_matrix, limit=limit)
        return JSONResponse(
            data,
            headers={"Cache-Control": "private, max-age=120"},
        )

    @router.get("/api/program/{handle}")
    async def api_program_detail(handle: str, request: Request) -> JSONResponse:
        clean = (handle or "").strip()
        if not clean or len(clean) > 200 or "\x00" in clean:
            raise HTTPException(status_code=400, detail="Invalid program identifier.")
        db: Database = request.app.state.db
        store: SubdomainStore = request.app.state.subdomains
        detail = await _run_read(request, _get_program_detail, db, store, clean)
        if detail is None:
            raise HTTPException(status_code=404, detail=f"Program '{clean}' not found.")
        return JSONResponse(detail, headers={"Cache-Control": "private, max-age=120"})

    @router.get("/api/cve-matrix")
    async def api_cve_matrix(
        request: Request,
        limit: int = Query(default=6000, ge=1, le=20000),
    ) -> JSONResponse:
        db: Database = request.app.state.db
        data = await _run_read(request, db.get_cve_matrix, limit=limit)
        return JSONResponse(
            data,
            headers={"Cache-Control": "private, max-age=300"},
        )

    @router.get("/api/graph")
    async def api_graph(request: Request) -> JSONResponse:
        db: Database = request.app.state.db
        data = await _run_read(request, db.get_graph)
        return JSONResponse(data, headers={"Cache-Control": "private, max-age=120"})

    @router.get("/api/leaves")
    async def api_leaves(
        request: Request,
        program: Optional[str] = None,
        cls: Optional[str] = Query(default=None, alias="class"),
        weakness: Optional[str] = None,
    ) -> JSONResponse:
        db: Database = request.app.state.db
        if program:
            out = await _run_read(request, db.get_program_leaves, program[:200], (cls or "")[:40])
        else:
            names = [w for w in (weakness or "").split("|") if w]
            out = await _run_read(request, db.get_leaves, names)
        return JSONResponse(out, headers={"Cache-Control": "private, max-age=120"})

    @router.get("/api/program-dots")
    async def api_program_dots(request: Request, program: str = "") -> JSONResponse:
        db: Database = request.app.state.db
        out = await _run_read(request, db.get_program_dots, program) if program else {}
        return JSONResponse(out, headers={"Cache-Control": "private, max-age=120"})

    @router.get("/api/chains")
    async def api_chains(request: Request, limit: int = Query(default=60, ge=1, le=200)) -> JSONResponse:
        db: Database = request.app.state.db
        data = await _run_read(request, db.get_attack_chains, limit=limit)
        return JSONResponse(data, headers={"Cache-Control": "private, max-age=120"})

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
        return await _run_read(
            request,
            db.list_reports,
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

        def _load() -> Optional[Dict[str, Any]]:
            rep = db.get_report(report_id)
            if not rep:
                return None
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

        res = await _run_read(request, _load)
        if res is None:
            raise HTTPException(status_code=404, detail=f"Report {report_id} not found.")
        return res

    @router.get("/api/bypasses")
    async def api_bypasses(request: Request) -> Dict[str, Any]:
        db: Database = request.app.state.db

        def _load() -> Dict[str, Any]:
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

        return await _run_read(request, _load)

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
        reports = await _run_read(request, db.reports_by_defence, tag, limit=limit)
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

        def _load() -> Dict[str, Any]:
            topics = db.technique_topics(source=source)
            sources = db.technique_sources()
            return {
                "source": source,
                "total_topics": len(topics),
                "total_passages": sum(int(t["n"]) for t in topics),
                "sources": sources,
                "topics": topics,
            }

        return await _run_read(request, _load)

    @router.get("/api/payloads/{topic:path}")
    async def api_payload_topic(
        topic: str,
        request: Request,
        source: Optional[str] = Query(default=None, max_length=128),
    ) -> Dict[str, Any]:
        if not topic or len(topic) > 512 or "\x00" in topic:
            raise HTTPException(status_code=400, detail="Invalid payload topic.")
        db: Database = request.app.state.db

        def _load() -> Optional[Dict[str, Any]]:
            eff_topic = topic
            rows = db.techniques_of(eff_topic, source=source)
            if not rows:
                all_topics = db.technique_topics(source=source)
                matched = next((t["topic"] for t in all_topics if t["topic"].lower() == eff_topic.lower()), None)
                if matched:
                    rows = db.techniques_of(matched, source=source)
                    eff_topic = matched
            if not rows:
                return None
            row_sources = sorted({r["source"] for r in rows if r.get("source")})
            return {
                "topic": eff_topic,
                "source": rows[0].get("source"),
                "sources": row_sources,
                "class_id": rows[0].get("class_id"),
                "count": len(rows),
                "passages": rows,
            }

        res = await _run_read(request, _load)
        if res is None:
            raise HTTPException(status_code=404, detail=f"Payload topic '{topic}' not found.")
        return res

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

        def _load() -> Dict[str, Any]:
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

        return await _run_read(request, _load)

    @router.get("/api/cve/{cve_id}")
    async def api_cve_detail(cve_id: str, request: Request) -> Dict[str, Any]:
        cid = (cve_id or "").strip().upper()
        if len(cid) > 32 or not _CVE_ID_RE.match(cid):
            raise HTTPException(status_code=400, detail="Invalid CVE identifier.")
        db: Database = request.app.state.db

        def _load() -> Optional[Dict[str, Any]]:
            c = cve_mod.get_cve(db, cid)
            if c:
                return {"found": True, "stub": False, **c}
            stub = cve_mod.get_cve_stub(db, cid)
            if stub:
                return {"found": True, "stub": True, **stub}
            return None

        res = await _run_read(request, _load)
        if res is None:
            raise HTTPException(status_code=404, detail=f"CVE {cid} not found.")
        return res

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
            await _run_read(
                request,
                cve_mod.cve_band,
                request.app.state.db,
                year,
                month,
                band,
                q=q,
                offset=offset,
                limit=limit,
            )
            if ok
            else {"total": 0, "rows": []}
        )
        return JSONResponse(out, headers={"Cache-Control": "private, max-age=120"})

    @router.get("/api/cve-core")
    async def api_cve_core(request: Request) -> JSONResponse:
        data = await _run_read(request, cve_mod.cve_core, request.app.state.db)
        return JSONResponse(data, headers={"Cache-Control": "private, max-age=600"})

    @router.get("/api/cve-find")
    async def api_cve_find(
        request: Request,
        q: str = Query(default="", max_length=_MAX_QUERY_LEN),
    ) -> List[Dict[str, Any]]:
        if len(q.strip()) <= 1:
            return []

        def _find() -> List[Dict[str, Any]]:
            try:
                return cve_mod.find_cves(request.app.state.db, q)
            except Exception:
                return []

        return await _run_read(request, _find)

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

        def _load() -> Dict[str, Any]:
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

        return await _run_read(request, _load)

    @router.get("/api/subdomains/download")
    async def api_subdomains_download(
        request: Request,
        program: str = Query(default="", max_length=256),
        suffix: str = Query(default="", max_length=253),
    ) -> Response:
        """Stream decompressed Chaos subdomains in bounded chunks (zero full-RAM gzip.decompress)."""
        store: SubdomainStore = request.app.state.subdomains
        s = await _run_read(request, store.surface_of, program)
        if not s:
            return JSONResponse(
                {"error": "No subdomains are stored for this program.", "detail": "No subdomains are stored for this program."},
                status_code=404,
            )

        clean_suffix = re.sub(r"[^a-z0-9._-]", "", suffix[:253].lower())
        filename = f"{clean_suffix or s.handle}-subdomains.txt"
        headers = {
            "Content-Type": "text/plain; charset=utf-8",
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        }
        gz_path = store.file_of(s.handle)

        if not clean_suffix:
            def _open_and_first_chunk() -> tuple[Any, bytes]:
                fh = gzip.open(gz_path, "rb")
                try:
                    first = fh.read(_STREAM_CHUNK_BYTES)
                except Exception:
                    fh.close()
                    raise
                return fh, first

            try:
                gz_fh, first_chunk = await _run_read(request, _open_and_first_chunk)
            except OSError:
                return JSONResponse(
                    {"error": "Subdomain archive could not be read.", "detail": "Subdomain archive could not be read."},
                    status_code=404,
                )

            async def _stream_full() -> AsyncIterator[bytes]:
                try:
                    if first_chunk:
                        yield first_chunk
                    while True:
                        chunk = await _run_read(request, gz_fh.read, _STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        yield chunk
                finally:
                    try:
                        await _run_read(request, gz_fh.close)
                    except Exception:
                        pass

            return StreamingResponse(_stream_full(), media_type="text/plain; charset=utf-8", headers=headers)

        # Filtered suffix streaming (O(1) memory, checks first matching host before streaming)
        dot_s = "." + clean_suffix

        def _open_filtered_first_batch() -> tuple[Any, bytes]:
            fh = gzip.open(gz_path, "rt", encoding="utf-8", errors="replace")
            buf: List[str] = []
            buf_bytes = 0
            try:
                for line in fh:
                    host = line.strip()
                    if not host:
                        continue
                    h_low = host.lower()
                    if h_low == clean_suffix or h_low.endswith(dot_s):
                        buf.append(host + "\n")
                        buf_bytes += len(host) + 1
                        if buf_bytes >= 32_768:
                            break
            except Exception:
                fh.close()
                raise
            if not buf:
                fh.close()
                return None, b""
            return fh, "".join(buf).encode("utf-8")

        def _read_next_filtered_batch(fh: Any) -> bytes:
            buf: List[str] = []
            buf_bytes = 0
            for line in fh:
                host = line.strip()
                if not host:
                    continue
                h_low = host.lower()
                if h_low == clean_suffix or h_low.endswith(dot_s):
                    buf.append(host + "\n")
                    buf_bytes += len(host) + 1
                    if buf_bytes >= 32_768:
                        break
            return "".join(buf).encode("utf-8") if buf else b""

        try:
            gz_tfh, first_batch = await _run_read(request, _open_filtered_first_batch)
        except OSError:
            return JSONResponse(
                {"error": "Subdomain archive could not be read.", "detail": "Subdomain archive could not be read."},
                status_code=404,
            )
        if gz_tfh is None or not first_batch:
            return JSONResponse(
                {"error": "No subdomains are stored under that domain.", "detail": "No subdomains are stored under that domain."},
                status_code=404,
            )

        async def _stream_filtered() -> AsyncIterator[bytes]:
            try:
                yield first_batch
                while True:
                    batch = await _run_read(request, _read_next_filtered_batch, gz_tfh)
                    if not batch:
                        break
                    yield batch
            finally:
                try:
                    await _run_read(request, gz_tfh.close)
                except Exception:
                    pass

        return StreamingResponse(_stream_filtered(), media_type="text/plain; charset=utf-8", headers=headers)

    @router.get("/api/search/quick")
    async def api_search_quick(
        request: Request,
        q: str = Query(default="", max_length=_MAX_QUERY_LEN),
        limit: int = Query(default=8, ge=1, le=25),
    ) -> Dict[str, Any]:
        return await _run_read(request, request.app.state.db.quick_search, q, limit=limit)

    @router.get("/logos/{filename}")
    async def serve_logo(filename: str, request: Request) -> Response:
        if not _SAFE_FILENAME_RE.match(filename) or ".." in filename:
            raise HTTPException(status_code=400, detail="Invalid filename.")
        settings = request.app.state.settings
        db: Database = request.app.state.db
        for base in [db.db_path.parent / "logos", settings.logos_dir]:
            if base is None:
                continue
            try:
                if not base.exists():
                    continue
                base_real = Path(os.path.realpath(str(base)))
                cand = base / filename
                if not cand.exists() and not cand.is_symlink():
                    continue
                cand_real = Path(os.path.realpath(str(cand)))
                try:
                    cand_real.relative_to(base_real)
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail="Invalid filename path.") from exc
                if cand_real.is_file():
                    headers: Dict[str, str] = {
                        "Cache-Control": "public, max-age=86400",
                        "X-Content-Type-Options": "nosniff",
                    }
                    if cand_real.suffix.lower() in (".svg", ".svgz"):
                        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
                    return FileResponse(str(cand_real), headers=headers)
            except HTTPException:
                raise
            except OSError:
                continue
        raise HTTPException(status_code=404, detail="Logo not found.")

    return router
