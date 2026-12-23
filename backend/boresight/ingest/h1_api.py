"""Optional authenticated HackerOne Hacktivity API delta sync (`H1_API_USERNAME`/`H1_API_TOKEN`)."""

from __future__ import annotations

import base64
import json
import os
import time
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

H1_API_URL = "https://api.hackerone.com/v1/hackers/hacktivity"
USER_AGENT = "boresight-ingest/0.1"


def ingest_h1_api(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    max_reports: int = 1000,
    start_page: int = 1,
    gap_ms: int = 500,
) -> dict[str, Any]:
    """Fetch disclosed reports from the official HackerOne API (optional delta beyond data.csv)."""
    user = os.environ.get("H1_API_USERNAME", "").strip()
    token = os.environ.get("H1_API_TOKEN", "").strip()
    if not user or not token:
        raise RuntimeError(
            "H1_API_USERNAME and H1_API_TOKEN environment variables are required for h1-api sync."
        )

    auth_b64 = base64.b64encode(f"{user}:{token}".encode("utf-8")).decode("ascii")
    headers = {
        "Authorization": f"Basic {auth_b64}",
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }

    conn = connect_db(db_path, init_schema=True)
    try:
        with track_fetch_run(
            conn,
            "h1_api",
            gap_ms=gap_ms,
            config={"max_reports": max_reports, "start_page": start_page},
        ) as run:
            page = start_page
            saved = 0
            upsert_sql = """
                INSERT INTO reports (
                    id, title, program, program_name, severity, weakness, cwe_id, cve_ids,
                    bounty, has_bounty, votes, reporter, substate, disclosed_at, submitted_at,
                    summary, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    title        = excluded.title,
                    program      = COALESCE(excluded.program, reports.program),
                    program_name = COALESCE(excluded.program_name, reports.program_name),
                    severity     = COALESCE(excluded.severity, reports.severity),
                    weakness     = COALESCE(excluded.weakness, reports.weakness),
                    cwe_id       = COALESCE(excluded.cwe_id, reports.cwe_id),
                    cve_ids      = COALESCE(excluded.cve_ids, reports.cve_ids),
                    bounty       = CASE
                                     WHEN excluded.bounty IS NOT NULL AND excluded.bounty > 0
                                       THEN MAX(COALESCE(reports.bounty, 0), excluded.bounty)
                                     ELSE reports.bounty
                                   END,
                    has_bounty   = MAX(reports.has_bounty, excluded.has_bounty),
                    votes        = MAX(reports.votes, excluded.votes),
                    reporter     = COALESCE(excluded.reporter, reports.reporter),
                    substate     = COALESCE(excluded.substate, reports.substate),
                    disclosed_at = COALESCE(excluded.disclosed_at, reports.disclosed_at),
                    submitted_at = COALESCE(excluded.submitted_at, reports.submitted_at),
                    summary      = COALESCE(excluded.summary, reports.summary),
                    updated_at   = excluded.updated_at
            """

            with httpx.Client(timeout=20.0, headers=headers) as client:
                while saved < max_reports:
                    resp = client.get(
                        H1_API_URL,
                        params={
                            "queryString": "disclosed:true",
                            "page[size]": "100",
                            "page[number]": str(page),
                        },
                    )
                    if resp.status_code == 429:
                        time.sleep(60.0)
                        continue
                    resp.raise_for_status()
                    items = resp.json().get("data") or []
                    if not items:
                        break

                    now = utc_now_iso()
                    batch: list[tuple[Any, ...]] = []
                    for it in items:
                        attrs = it.get("attributes") or {}
                        rels = it.get("relationships") or {}
                        raw_id = it.get("id") or (attrs.get("url") or "").rstrip("/").split("/")[-1]
                        if not str(raw_id).isdigit() or not attrs.get("title"):
                            continue
                        rid = int(raw_id)
                        prog = ((rels.get("program") or {}).get("data") or {}).get("attributes") or {}
                        rep = ((rels.get("reporter") or {}).get("data") or {}).get("attributes") or {}
                        gen = ((rels.get("report_generated_content") or {}).get("data") or {}).get("attributes") or {}
                        cwe_raw = attrs.get("cwe")
                        cwe_norm = cwe_raw if isinstance(cwe_raw, str) and cwe_raw.upper().startswith("CWE-") else None
                        bounty_raw = attrs.get("total_awarded_amount")
                        bounty = float(bounty_raw) if isinstance(bounty_raw, (int, float)) and bounty_raw > 0 else None
                        batch.append(
                            (
                                rid,
                                attrs["title"],
                                prog.get("handle"),
                                prog.get("name"),
                                attrs.get("severity_rating"),
                                cwe_raw,
                                cwe_norm,
                                json.dumps(attrs.get("cve_ids") or []),
                                bounty,
                                1 if bounty else 0,
                                int(attrs.get("votes") or 0),
                                rep.get("username"),
                                attrs.get("substate"),
                                attrs.get("disclosed_at"),
                                attrs.get("submitted_at"),
                                gen.get("hacktivity_summary"),
                                now,
                            )
                        )

                    if batch:
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            conn.executemany(upsert_sql, batch)
                            conn.execute("COMMIT")
                        except BaseException:
                            conn.execute("ROLLBACK")
                            raise
                        saved += len(batch)
                        run.items_attempted += len(batch)
                        run.items_succeeded += len(batch)
                        run.last_cursor = f"page:{page}"
                        run.flush()

                    page += 1
                    time.sleep(gap_ms / 1000.0)

            conn.execute("BEGIN IMMEDIATE")
            try:
                set_meta(conn, "list_synced_at", utc_now_iso())
                touch_data_at(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        return {"pages_fetched": page - start_page, "reports_upserted": saved}
    finally:
        conn.close()
