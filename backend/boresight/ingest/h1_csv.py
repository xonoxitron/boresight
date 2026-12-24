"""Import master HackerOne disclosed report list from reddelexc/hackerone-reports CSV."""

from __future__ import annotations

import csv
import io
import re
import urllib.parse
from pathlib import Path
from typing import Any

import httpx

from ._db import (
    DEFAULT_DB_PATH,
    USER_AGENT,
    connect_db,
    resilient_http_get,
    save_http_cache_headers,
    set_meta,
    touch_data_at,
    track_fetch_run,
    utc_now_iso,
    validate_global_host,
)

H1_CSV_URL = "https://raw.githubusercontent.com/reddelexc/hackerone-reports/master/data.csv"
BATCH_SIZE = 250
MAX_CSV_REDIRECTS = 5


def _validate_csv_remote_url(url: str) -> str:
    """Enforce HTTPS-only, no credentials, and global-routable DNS IP on remote CSV URLs (anti-SSRF)."""
    clean = (url or "").strip()
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Refusing non-HTTPS CSV source URL: {clean!r}")
    if parsed.username or parsed.password:
        raise ValueError("CSV source URL must not embed credentials.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or not validate_global_host(host):
        raise ValueError(f"Refusing CSV source URL resolving to non-global or invalid host: {host!r}")
    return clean


def _slugify_program(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")


def _parse_report_id(link: str) -> int | None:
    tail = (link or "").strip().rstrip("/").split("/")[-1]
    return int(tail) if tail.isdigit() else None


def _load_csv_text(
    source: str | Path | None,
    *,
    conn: Any | None = None,
    use_cache: bool = True,
) -> tuple[str | None, str, httpx.Response | None, bool]:
    if source is not None:
        p = Path(source)
        if p.exists() and p.is_file():
            return p.read_text(encoding="utf-8"), str(p), None, False
        src_url = str(source)
    else:
        src_url = H1_CSV_URL

    cur_url = _validate_csv_remote_url(src_url)
    with httpx.Client(timeout=30.0, follow_redirects=False, headers={"User-Agent": USER_AGENT}) as client:
        for _hop in range(MAX_CSV_REDIRECTS + 1):
            cur_url = _validate_csv_remote_url(cur_url)
            resp, not_modified = resilient_http_get(
                client,
                cur_url,
                conn=conn,
                cache_key="h1_csv",
                use_cache=use_cache,
                timeout=30.0,
            )
            if not_modified or resp is None:
                return None, cur_url, None, True
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location")
                if not loc:
                    raise ValueError(f"Redirect without Location header from {cur_url!r}")
                cur_url = urllib.parse.urljoin(cur_url, loc.strip())
                continue
            return resp.text, cur_url, resp, False
    raise ValueError(f"Too many redirects while fetching CSV source: {src_url!r}")


def ingest_h1_csv(
    db_path: Path | str = DEFAULT_DB_PATH,
    source: str | Path | None = None,
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Upsert all disclosed reports from reddelexc/hackerone-reports data.csv.

    Uses INSERT ... ON CONFLICT(id) DO UPDATE (never INSERT OR REPLACE on FTS5-triggered tables),
    obeys ETag/Last-Modified 304 short-circuiting, and never clobbers nonzero existing bounties
    or richer existing detail fields.
    """
    conn = connect_db(db_path, init_schema=True)
    try:
        existing_total = int(conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0])
        use_cache = (not force) and existing_total > 0 and source is None
        text, resolved_src, resp, not_modified = _load_csv_text(source, conn=conn, use_cache=use_cache)
        if not_modified or text is None:
            return {
                "source": resolved_src,
                "not_modified": True,
                "parsed_rows": 0,
                "programs_seen": 0,
                "db_total_reports": existing_total,
            }

        reader = csv.DictReader(io.StringIO(text))
        rows: list[tuple[Any, ...]] = []
        program_names: set[str] = set()
        now = utc_now_iso()

        for rec in reader:
            rid = _parse_report_id(rec.get("link", ""))
            title = (rec.get("title") or "").strip()
            if not rid or not title:
                continue
            program_name = (rec.get("program") or "").strip() or None
            try:
                votes = int(float((rec.get("upvotes") or "0").strip() or 0))
            except ValueError:
                votes = 0
            try:
                raw_bounty = float((rec.get("bounty") or "0").strip() or 0)
            except ValueError:
                raw_bounty = 0.0
            bounty = raw_bounty if raw_bounty > 0 else None
            has_bounty = 1 if (bounty is not None and bounty > 0) else 0
            weakness = (rec.get("vuln_type") or "").strip() or None
            rows.append((rid, title, program_name, votes, bounty, has_bounty, weakness, now))
            if program_name:
                program_names.add(program_name)

        with track_fetch_run(conn, "h1_csv", config={"source": resolved_src}) as run:
            upsert_sql = """
                INSERT INTO reports (
                    id, title, program_name, votes, bounty, has_bounty, weakness, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    title        = excluded.title,
                    program_name = COALESCE(excluded.program_name, reports.program_name),
                    votes        = MAX(reports.votes, excluded.votes),
                    bounty       = CASE
                                     WHEN excluded.bounty IS NOT NULL AND excluded.bounty > 0
                                       THEN MAX(COALESCE(reports.bounty, 0), excluded.bounty)
                                     ELSE reports.bounty
                                   END,
                    has_bounty   = MAX(reports.has_bounty, excluded.has_bounty),
                    weakness     = COALESCE(reports.weakness, excluded.weakness),
                    updated_at   = excluded.updated_at
            """
            for start in range(0, len(rows), BATCH_SIZE):
                batch = rows[start : start + BATCH_SIZE]
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.executemany(upsert_sql, batch)
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
                run.items_attempted += len(batch)
                run.items_succeeded += len(batch)
                run.last_cursor = str(batch[-1][0])

            # Ensure all programs exist in `programs` table (preserve existing handle/logo_file)
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.executemany(
                    """
                    INSERT INTO programs (name, handle, updated_at) VALUES (?, ?, ?)
                    ON CONFLICT(name) DO UPDATE SET
                        handle     = COALESCE(programs.handle, excluded.handle),
                        updated_at = excluded.updated_at
                    """,
                    [(name, _slugify_program(name) or None, now) for name in sorted(program_names)],
                )
                set_meta(conn, "list_synced_at", now)
                set_meta(conn, "h1_csv_source", resolved_src)
                set_meta(conn, "h1_csv_rows", str(len(rows)))
                if resp is not None:
                    save_http_cache_headers(conn, "h1_csv", resp)
                touch_data_at(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        total = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        return {
            "source": resolved_src,
            "not_modified": False,
            "parsed_rows": len(rows),
            "programs_seen": len(program_names),
            "db_total_reports": total,
        }
    finally:
        conn.close()
