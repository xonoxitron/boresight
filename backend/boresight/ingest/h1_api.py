"""Optional authenticated HackerOne Hacktivity API delta sync (`H1_API_USERNAME`/`H1_API_TOKEN`)."""

from __future__ import annotations

import base64
import json
import os
import random
import re
import time
from pathlib import Path
from typing import Any

import httpx

from ._db import (
    DEFAULT_DB_PATH,
    USER_AGENT,
    connect_db,
    parse_retry_after,
    set_meta,
    touch_data_at,
    track_fetch_run,
    utc_now_iso,
)
from .indexer import cwe_for_weakness

H1_API_URL = "https://api.hackerone.com/v1/hackers/hacktivity"
_CWE_CODE_RE = re.compile(r"^CWE-\d+$", re.I)


def _resume_cursor_page(conn: Any) -> int | None:
    row = conn.execute(
        """
        SELECT last_cursor
        FROM fetch_runs
        WHERE source = 'h1_api'
          AND status IN ('paused_rate_limit', 'failed', 'cancelled')
          AND last_cursor IS NOT NULL
        ORDER BY id DESC
        LIMIT 1
        """
    ).fetchone()
    if not row or not row["last_cursor"]:
        return None
    cur = str(row["last_cursor"])
    if cur.startswith("page:") and cur[5:].isdigit():
        return int(cur[5:]) + 1
    return None


def _extract_weakness_and_cwe(attrs: dict[str, Any], rels: dict[str, Any]) -> tuple[str | None, str | None]:
    """Keep `reports.weakness` (human H1 weakness name) strictly separate from `reports.cwe_id` (`CWE-NNN`)."""
    raw_cwe = attrs.get("cwe")
    cwe_norm: str | None = None
    if isinstance(raw_cwe, str) and raw_cwe.strip():
        s = raw_cwe.strip()
        if _CWE_CODE_RE.match(s):
            cwe_norm = s.upper()
        else:
            m = re.search(r"\b(CWE-\d+)\b", s, re.I)
            if m:
                cwe_norm = m.group(1).upper()

    weakness_name: str | None = None
    wk_rel = ((rels.get("weakness") or {}).get("data") or {}).get("attributes") or {}
    cand = wk_rel.get("name") or attrs.get("weakness_name")
    if isinstance(cand, str) and cand.strip() and not _CWE_CODE_RE.match(cand.strip()):
        weakness_name = cand.strip()
    elif isinstance(attrs.get("weakness"), dict):
        w2 = attrs["weakness"].get("name")
        if isinstance(w2, str) and w2.strip() and not _CWE_CODE_RE.match(w2.strip()):
            weakness_name = w2.strip()
    elif isinstance(attrs.get("weakness"), str):
        w3 = attrs["weakness"].strip()
        if w3 and not _CWE_CODE_RE.match(w3):
            weakness_name = w3

    if not cwe_norm and weakness_name:
        cwe_norm = cwe_for_weakness(weakness_name)
    return weakness_name, cwe_norm


def ingest_h1_api(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    max_reports: int = 1000,
    start_page: int | None = None,
    gap_ms: int = 500,
    max_429_retries: int = 5,
    max_transient_retries: int = 4,
    resume: bool = True,
    stop_on_known: bool = True,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Fetch disclosed reports from the official HackerOne API with bounded retries, resume & delta stop."""
    user = os.environ.get("H1_API_USERNAME", "").strip()
    token = os.environ.get("H1_API_TOKEN", "").strip()
    if client is None and (not user or not token):
        raise RuntimeError(
            "H1_API_USERNAME and H1_API_TOKEN environment variables are required for h1-api sync."
        )

    auth_b64 = base64.b64encode(f"{user}:{token}".encode("utf-8")).decode("ascii") if (user and token) else ""
    headers = {
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    if auth_b64:
        headers["Authorization"] = f"Basic {auth_b64}"

    conn = connect_db(db_path, init_schema=True)
    try:
        eff_start_page = start_page
        if eff_start_page is None:
            eff_start_page = (_resume_cursor_page(conn) if resume else None) or 1

        known_versions: dict[int, tuple[str | None, str | None]] = {}
        if stop_on_known:
            for r in conn.execute("SELECT id, disclosed_at, updated_at FROM reports").fetchall():
                known_versions[int(r["id"])] = (r["disclosed_at"], r["updated_at"])

        with track_fetch_run(
            conn,
            "h1_api",
            gap_ms=gap_ms,
            config={
                "max_reports": max_reports,
                "start_page": eff_start_page,
                "max_429_retries": max_429_retries,
                "stop_on_known": stop_on_known,
            },
        ) as run:
            page = eff_start_page
            saved = 0
            programs_upserted = 0
            stop_reason: str | None = None
            stop_detail: str | None = None
            consec_429 = 0
            stopped_on_known = False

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

            upsert_prog_sql = """
                INSERT INTO programs (name, handle, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    handle     = COALESCE(excluded.handle, programs.handle),
                    updated_at = excluded.updated_at
            """

            own_client = client is None
            http_client = client or httpx.Client(timeout=20.0, headers=headers)
            try:
                while saved < max_reports:
                    resp: httpx.Response | None = None
                    transient_attempts = 0
                    while True:
                        try:
                            resp = http_client.get(
                                H1_API_URL,
                                params={
                                    "queryString": "disclosed:true",
                                    "page[size]": "100",
                                    "page[number]": str(page),
                                },
                            )
                        except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
                            transient_attempts += 1
                            if transient_attempts > max_transient_retries:
                                stop_reason = "failed"
                                stop_detail = f"network error on page {page}: {type(exc).__name__}: {exc}"
                                run.status = "failed"
                                run.error_summary = stop_detail[:500]
                                resp = None
                                break
                            wait_s = min(60.0, 2.0 * (2 ** (transient_attempts - 1)))
                            time.sleep(wait_s + random.uniform(0.0, wait_s * 0.25))
                            continue

                        if resp.status_code == 429:
                            consec_429 += 1
                            if consec_429 > max_429_retries:
                                stop_reason = "paused_rate_limit"
                                stop_detail = f"Exceeded {max_429_retries} consecutive HTTP 429 responses on page {page}"
                                run.status = "paused_rate_limit"
                                run.error_summary = stop_detail
                                resp = None
                                break
                            ra = parse_retry_after(resp.headers.get("retry-after"), max_seconds=120.0)
                            exp_wait = min(120.0, 5.0 * (2 ** (consec_429 - 1)))
                            wait_s = max(ra or 0.0, exp_wait)
                            time.sleep(wait_s + random.uniform(0.0, min(5.0, wait_s * 0.2)))
                            continue

                        if 500 <= resp.status_code < 600:
                            transient_attempts += 1
                            if transient_attempts > max_transient_retries:
                                stop_reason = "failed"
                                stop_detail = f"HTTP {resp.status_code} persisted on page {page}"
                                run.status = "failed"
                                run.error_summary = stop_detail
                                resp = None
                                break
                            wait_s = min(60.0, 2.0 * (2 ** (transient_attempts - 1)))
                            time.sleep(wait_s + random.uniform(0.0, wait_s * 0.25))
                            continue

                        resp.raise_for_status()
                        consec_429 = 0
                        break

                    if resp is None:
                        break

                    items = resp.json().get("data") or []
                    if not items:
                        break

                    now = utc_now_iso()
                    batch: list[tuple[Any, ...]] = []
                    prog_batch: dict[str, str | None] = {}
                    page_all_known = bool(stop_on_known and items)

                    for it in items:
                        attrs = it.get("attributes") or {}
                        rels = it.get("relationships") or {}
                        raw_id = it.get("id") or (attrs.get("url") or "").rstrip("/").split("/")[-1]
                        if not str(raw_id).isdigit() or not attrs.get("title"):
                            continue
                        rid = int(raw_id)
                        disclosed_at = attrs.get("disclosed_at")
                        api_updated = attrs.get("latest_disclosable_activity_at") or attrs.get("updated_at")
                        prev = known_versions.get(rid)
                        if prev is None:
                            page_all_known = False
                        else:
                            prev_disc, prev_upd = prev
                            if (disclosed_at and disclosed_at != prev_disc) or (
                                api_updated and prev_upd and str(api_updated) > str(prev_upd)
                            ):
                                page_all_known = False

                        prog = ((rels.get("program") or {}).get("data") or {}).get("attributes") or {}
                        rep = ((rels.get("reporter") or {}).get("data") or {}).get("attributes") or {}
                        gen = ((rels.get("report_generated_content") or {}).get("data") or {}).get("attributes") or {}
                        weakness_name, cwe_norm = _extract_weakness_and_cwe(attrs, rels)

                        bounty_raw = attrs.get("total_awarded_amount")
                        bounty = float(bounty_raw) if isinstance(bounty_raw, (int, float)) and bounty_raw > 0 else None
                        p_handle = prog.get("handle") or None
                        p_name = prog.get("name") or p_handle
                        if p_name:
                            prog_batch[str(p_name)] = p_handle

                        batch.append(
                            (
                                rid,
                                attrs["title"],
                                p_handle,
                                p_name,
                                attrs.get("severity_rating"),
                                weakness_name,
                                cwe_norm,
                                json.dumps(attrs.get("cve_ids") or []),
                                bounty,
                                1 if bounty else 0,
                                int(attrs.get("votes") or 0),
                                rep.get("username"),
                                attrs.get("substate"),
                                disclosed_at,
                                attrs.get("submitted_at"),
                                gen.get("hacktivity_summary"),
                                now,
                            )
                        )
                        known_versions[rid] = (disclosed_at, now)

                    if batch:
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            conn.executemany(upsert_sql, batch)
                            if prog_batch:
                                conn.executemany(
                                    upsert_prog_sql,
                                    [(pn, ph, now) for pn, ph in sorted(prog_batch.items())],
                                )
                                programs_upserted += len(prog_batch)
                            conn.execute("COMMIT")
                        except BaseException:
                            conn.execute("ROLLBACK")
                            raise
                        saved += len(batch)
                        run.items_attempted += len(batch)
                        run.items_succeeded += len(batch)
                        run.last_cursor = f"page:{page}"
                        run.flush()

                    if page_all_known:
                        stopped_on_known = True
                        break

                    page += 1
                    if gap_ms > 0:
                        time.sleep((gap_ms / 1000.0) + random.uniform(0.0, 0.1))
            finally:
                if own_client:
                    http_client.close()

            if saved > 0:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    set_meta(conn, "list_synced_at", utc_now_iso())
                    touch_data_at(conn)
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise

        return {
            "start_page": eff_start_page,
            "pages_fetched": max(0, page - eff_start_page + (1 if stopped_on_known else 0)),
            "reports_upserted": saved,
            "programs_upserted": programs_upserted,
            "stopped_on_known_overlap": stopped_on_known,
            "stop_reason": stop_reason,
            "stop_detail": stop_detail,
        }
    finally:
        conn.close()
