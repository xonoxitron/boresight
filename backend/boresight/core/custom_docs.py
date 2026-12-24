"""CRUD and FTS5 search for user-supplied private pentest notes (`custom_docs`)."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence

if TYPE_CHECKING:
    from .db import Database

_SLUG_CLEAN_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_WORD_RE = re.compile(r"\w+", re.UNICODE)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def normalize_slug(raw: str) -> str:
    cleaned = (raw or "").replace("\x00", "").strip().lower()
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        raise ValueError("slug must not contain path separators or '..'")
    s = _SLUG_CLEAN_RE.sub("-", cleaned).strip("-")
    if not s or not any(ch.isalnum() for ch in s):
        raise ValueError("slug must contain alphanumeric characters")
    return s[:128]


def _shape_doc(row: Any) -> Dict[str, Any]:
    d = dict(row)
    tags_raw = d.get("tags")
    if isinstance(tags_raw, str):
        try:
            d["tags"] = json.loads(tags_raw)
        except Exception:
            d["tags"] = []
    elif tags_raw is None:
        d["tags"] = []
    return d


def list_custom_docs(
    db: "Database",
    *,
    q: Optional[str] = None,
    program: Optional[str] = None,
    vuln_class: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    lim = min(max(int(limit) if limit is not None else 50, 1), 200)
    off = max(int(offset) if offset is not None else 0, 0)
    if q and q.strip():
        hits = search_custom_docs_fts(
            db, q.strip(), program=program, vuln_class=vuln_class, limit=min(200, off + lim)
        )
        return {"total": len(hits), "docs": hits[off : off + lim]}
    where: List[str] = []
    args: List[Any] = []
    if program and program.strip():
        where.append("lower(program) = lower(?)")
        args.append(program.strip())
    if vuln_class and vuln_class.strip():
        where.append("upper(vuln_class) = upper(?)")
        args.append(vuln_class.strip())
    w_sql = ("WHERE " + " AND ".join(where)) if where else ""
    total = int(db.fetchone(f"SELECT COUNT(*) AS n FROM custom_docs {w_sql}", tuple(args))["n"])
    rows = db.fetchall(
        f"SELECT id, slug, title, program, vuln_class, severity, tags, source_path, "
        f"content, content_sha256, created_at, updated_at FROM custom_docs {w_sql} "
        "ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?",
        tuple(args + [lim, off]),
    )
    return {"total": total, "docs": [_shape_doc(r) for r in rows]}


def get_custom_doc(db: "Database", slug: str) -> Optional[Dict[str, Any]]:
    row = db.fetchone(
        "SELECT id, slug, title, program, vuln_class, severity, tags, source_path, "
        "content, content_sha256, created_at, updated_at FROM custom_docs WHERE slug = ?",
        (slug,),
    )
    return _shape_doc(row) if row else None


def upsert_custom_doc(
    db: "Database",
    *,
    slug: str,
    title: str,
    content: str,
    program: Optional[str] = None,
    vuln_class: Optional[str] = None,
    severity: Optional[str] = None,
    tags: Optional[Sequence[str]] = None,
    source_path: Optional[str] = None,
) -> Dict[str, Any]:
    if db.readonly:
        raise PermissionError("Database is opened in read-only mode")
    clean_slug = normalize_slug(slug)
    clean_title = (title or "").strip()
    if not clean_title:
        raise ValueError("title is required")
    clean_content = (content or "").strip()
    if not clean_content:
        raise ValueError("content is required")
    tags_list = [str(t).strip() for t in (tags or []) if str(t).strip()]
    tags_json = json.dumps(tags_list)
    digest = hashlib.sha256(clean_content.encode("utf-8")).hexdigest()
    now = _now_iso()
    # IMPORTANT: Always use ON CONFLICT DO UPDATE (never INSERT OR REPLACE on FTS-triggered tables).
    with db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO custom_docs (
                slug, title, program, vuln_class, severity, tags,
                source_path, content, content_sha256, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(slug) DO UPDATE SET
                title = excluded.title,
                program = excluded.program,
                vuln_class = excluded.vuln_class,
                severity = excluded.severity,
                tags = excluded.tags,
                source_path = excluded.source_path,
                content = excluded.content,
                content_sha256 = excluded.content_sha256,
                updated_at = excluded.updated_at
            """,
            (
                clean_slug,
                clean_title,
                program.strip() if program and program.strip() else None,
                vuln_class.strip().upper() if vuln_class and vuln_class.strip() else None,
                severity.strip().lower() if severity and severity.strip() else None,
                tags_json,
                source_path,
                clean_content,
                digest,
                now,
                now,
            ),
        )
        db.bump_meta_stamp("custom_docs_at", conn=conn)
    doc = get_custom_doc(db, clean_slug)
    assert doc is not None
    return doc


def delete_custom_doc(db: "Database", slug: str) -> bool:
    if db.readonly:
        raise PermissionError("Database is opened in read-only mode")
    with db.write_tx() as conn:
        cur = conn.execute("DELETE FROM custom_docs WHERE slug = ?", (slug,))
        deleted = cur.rowcount > 0
        if deleted:
            db.bump_meta_stamp("custom_docs_at", conn=conn)
        return deleted


def search_custom_docs_fts(
    db: "Database",
    query: str,
    *,
    program: Optional[str] = None,
    vuln_class: Optional[str] = None,
    limit: int = 10,
) -> List[Dict[str, Any]]:
    lim = min(max(int(limit) if limit is not None else 10, 1), 100)
    words = [w[:64] for w in _WORD_RE.findall((query or "").replace("\x00", " ").lower()[:4096]) if len(w) > 1][:10]
    where: List[str] = []
    args: List[Any] = []
    if program and program.strip():
        where.append("lower(d.program) = lower(?)")
        args.append(program.strip())
    if vuln_class and vuln_class.strip():
        where.append("upper(d.vuln_class) = upper(?)")
        args.append(vuln_class.strip())
    if not words:
        w_sql = ("WHERE " + " AND ".join(where)) if where else ""
        rows = db.fetchall(
            f"SELECT d.id, d.slug, d.title, d.program, d.vuln_class, d.severity, d.tags, "
            f"d.source_path, d.content, d.content_sha256, d.created_at, d.updated_at, 0.0 AS bm25_score "
            f"FROM custom_docs d {w_sql} ORDER BY d.updated_at DESC LIMIT ?",
            tuple(args + [lim]),
        )
        return [_shape_doc(r) for r in rows]

    match_expr = " OR ".join(f'"{w.replace(chr(34), "")}"' for w in words)
    where_sql = ("AND " + " AND ".join(where)) if where else ""
    try:
        rows = db.fetchall(
            "SELECT d.id, d.slug, d.title, d.program, d.vuln_class, d.severity, d.tags, "
            "d.source_path, d.content, d.content_sha256, d.created_at, d.updated_at, "
            "-bm25(custom_docs_fts, 4.0, 2.0, 2.0, 2.0, 1.0) AS bm25_score "
            "FROM custom_docs_fts f JOIN custom_docs d ON d.id = f.rowid "
            f"WHERE custom_docs_fts MATCH ? {where_sql} "
            "ORDER BY bm25(custom_docs_fts, 4.0, 2.0, 2.0, 2.0, 1.0) LIMIT ?",
            tuple([match_expr] + args + [lim]),
        )
        return [_shape_doc(r) for r in rows]
    except Exception:
        return []
