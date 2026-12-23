"""Import master HackerOne disclosed report list from reddelexc/hackerone-reports CSV."""

from __future__ import annotations

import csv
import io
import re
from pathlib import Path
from typing import Any

import httpx

from ._db import (
    DEFAULT_DB_PATH,
    connect_db,
    set_meta,
    touch_data_at,
    track_fetch_run,
    utc_now_iso,
)

H1_CSV_URL = "https://raw.githubusercontent.com/reddelexc/hackerone-reports/master/data.csv"
USER_AGENT = "boresight-ingest/0.1"
LOCAL_CACHE_CSV = Path("/tmp/h1-data.csv")
BATCH_SIZE = 250


def _slugify_program(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")


def _parse_report_id(link: str) -> int | None:
    tail = (link or "").strip().rstrip("/").split("/")[-1]
    return int(tail) if tail.isdigit() else None


def _load_csv_text(source: str | Path | None) -> tuple[str, str]:
    if source is not None:
        p = Path(source)
        if p.exists() and p.is_file():
            return p.read_text(encoding="utf-8"), str(p)
        src_url = str(source)
    else:
        if LOCAL_CACHE_CSV.exists() and LOCAL_CACHE_CSV.stat().st_size > 500_000:
            return LOCAL_CACHE_CSV.read_text(encoding="utf-8"), str(LOCAL_CACHE_CSV)
        src_url = H1_CSV_URL

    with httpx.Client(timeout=30.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
        resp = client.get(src_url)
        resp.raise_for_status()
        text = resp.text
    return text, src_url


def ingest_h1_csv(
    db_path: Path | str = DEFAULT_DB_PATH,
    source: str | Path | None = None,
) -> dict[str, Any]:
    """Upsert all disclosed reports from reddelexc/hackerone-reports data.csv.

    Uses INSERT ... ON CONFLICT(id) DO UPDATE (never INSERT OR REPLACE on FTS5-triggered tables)
    and never clobbers nonzero existing bounties or richer existing detail fields.
    """
    text, resolved_src = _load_csv_text(source)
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

    conn = connect_db(db_path, init_schema=True)
    try:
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
                touch_data_at(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        total = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        return {
            "source": resolved_src,
            "parsed_rows": len(rows),
            "programs_seen": len(program_names),
            "db_total_reports": total,
        }
    finally:
        conn.close()
