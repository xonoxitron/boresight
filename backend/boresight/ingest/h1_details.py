"""Polite, resumable async fetcher for public HackerOne report JSON write-ups.

Fetches `https://hackerone.com/reports/<id>.json`, parses all HexBrainAI + extended
fields (`cvss_score`, synthesized `cvss_vector`, `h1_weakness_id`, `cwe_id`,
`bounty_amount`, `has_bounty`, `original_report_id`, `raw_json_gz`, `raw_json_sha256`),
commits in small batches (25-50 reports), and optionally indexes passages/tags inline.

HARD SAFETY RULES:
- Verify `content-type` contains `json`.
- On HTTP 403 or non-JSON Cloudflare HTML challenge: STOP IMMEDIATELY (exit code 43,
  status `paused_challenge`) - NEVER attempt to bypass/solve any anti-bot challenge.
- On HTTP 429: obey `Retry-After` + exponential backoff + jitter (15s -> 30s -> 60s -> 120s).
- On HTTP 404/410: record terminal `detail_at` + `detail_status` so it is never re-fetched
  unless `--refresh-stale-days` is explicitly requested.
- On SIGTERM / SIGINT: flush buffered rows cleanly before exiting so zero fetched rows are lost.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
import random
import signal
import sqlite3
import threading
import time
from dataclasses import dataclass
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
from .indexer import cwe_for_weakness, index_reports_in_tx, synthesize_cvss_vector

CHALLENGE_EXIT_CODE = 43
RATE_LIMIT_EXIT_CODE = 42


@dataclass
class FetchResult:
    report_id: int
    program_name_hint: str | None
    kind: str  # "ok" | "not_found" | "rate_limit" | "challenge" | "transient"
    status_code: int | None = None
    raw_bytes: bytes | None = None
    payload: dict[str, Any] | None = None
    error: str | None = None
    retry_after: float | None = None


class AdaptiveTokenBucket:
    """Async global AIMD pacing limiter with jitter and shared pause gate for 429 backoff."""

    def __init__(self, rate_per_sec: float) -> None:
        self.min_rate = 0.7
        self.max_rate = max(self.min_rate, rate_per_sec)
        self.rate = self.max_rate
        self._clean_streak = 0
        self._lock = asyncio.Lock()
        self._next_slot = time.monotonic()
        self._paused_until = 0.0

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            if self._paused_until > now:
                await asyncio.sleep(self._paused_until - now)
                now = time.monotonic()
                self._next_slot = max(self._next_slot, now)
            interval = 1.0 / self.rate
            jitter = random.uniform(0.0, min(0.15, interval * 0.2))
            wait = (self._next_slot - now) + jitter
            if wait > 0:
                await asyncio.sleep(wait)
                now = time.monotonic()
            self._next_slot = max(now, self._next_slot) + interval

    async def note_success(self) -> None:
        async with self._lock:
            self._clean_streak += 1
            if self._clean_streak >= 60 and self.rate < self.max_rate:
                self._clean_streak = 0
                self.rate = min(self.max_rate, self.rate + 0.05)

    async def backoff(self, seconds: float) -> None:
        async with self._lock:
            now = time.monotonic()
            self._clean_streak = 0
            eff = seconds + random.uniform(0.0, min(5.0, seconds * 0.15))
            self._paused_until = max(self._paused_until, now + eff)
            self.rate = max(self.min_rate, self.rate * 0.75)


def _parse_float(val: Any) -> float | None:
    if val is None or val == "":
        return None
    try:
        f = float(val)
        return f if f >= 0 else None
    except (TypeError, ValueError):
        return None


def _extract_summary(j: dict[str, Any]) -> str | None:
    parts: list[str] = []
    for item in j.get("summaries") or []:
        if isinstance(item, dict):
            content = item.get("content")
            if isinstance(content, str) and content.strip():
                parts.append(content.strip())
    return "\n\n".join(parts) if parts else None


def _commit_batch(
    conn: sqlite3.Connection,
    batch: list[FetchResult],
    known_ids: set[int],
    *,
    inline_index: bool,
) -> tuple[int, int, int]:
    """Persist a small batch of fetched results in a single short transaction.

    Returns (n_ok, n_not_found, n_transient_err).
    """
    now = utc_now_iso()
    n_ok = 0
    n_nf = 0
    n_err = 0
    ok_ids: list[int] = []

    conn.execute("BEGIN IMMEDIATE")
    try:
        for res in batch:
            rid = res.report_id
            if res.kind == "not_found":
                conn.execute(
                    """
                    UPDATE reports
                    SET detail_at       = ?,
                        detail_status   = ?,
                        detail_error    = NULL,
                        detail_attempts = detail_attempts + 1,
                        updated_at      = ?
                    WHERE id = ?
                    """,
                    (now, res.status_code, now, rid),
                )
                n_nf += 1
                continue

            if res.kind != "ok" or not res.payload or res.raw_bytes is None:
                conn.execute(
                    """
                    UPDATE reports
                    SET detail_status   = COALESCE(?, detail_status),
                        detail_error    = ?,
                        detail_attempts = detail_attempts + 1,
                        updated_at      = ?
                    WHERE id = ?
                    """,
                    (res.status_code, res.error or res.kind, now, rid),
                )
                n_err += 1
                continue

            j = res.payload
            raw_bytes = res.raw_bytes
            raw_gz = gzip.compress(raw_bytes, compresslevel=6)
            raw_sha = hashlib.sha256(raw_bytes).hexdigest()

            team = j.get("team") if isinstance(j.get("team"), dict) else {}
            profile = team.get("profile") if isinstance(team.get("profile"), dict) else {}
            pics = team.get("profile_picture_urls") if isinstance(team.get("profile_picture_urls"), dict) else {}
            handle = team.get("handle") or None
            pname = res.program_name_hint or profile.get("name") or handle
            logo_url = pics.get("medium") or pics.get("small") or None

            if pname:
                conn.execute(
                    """
                    INSERT INTO programs (name, handle, logo_url, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(name) DO UPDATE SET
                        handle     = COALESCE(excluded.handle, programs.handle),
                        logo_url   = COALESCE(excluded.logo_url, programs.logo_url),
                        updated_at = excluded.updated_at
                    """,
                    (pname, handle, logo_url, now),
                )

            body_raw = j.get("vulnerability_information")
            body = body_raw if isinstance(body_raw, str) and body_raw.strip() else None
            summary = _extract_summary(j)

            sc = j.get("structured_scope") if isinstance(j.get("structured_scope"), dict) else {}
            asset_type = sc.get("asset_type") or None
            asset = sc.get("asset_identifier") or None

            sev_obj = j.get("severity") if isinstance(j.get("severity"), dict) else None
            sev_rating = j.get("severity_rating") or (sev_obj.get("rating") if sev_obj else None)
            if isinstance(sev_rating, str):
                sev_rating = sev_rating.strip().lower() or None
            else:
                sev_rating = None

            cvss_score = _parse_float(sev_obj.get("score") if sev_obj else None)
            cvss_vector = synthesize_cvss_vector(sev_obj)

            wk_obj = j.get("weakness") if isinstance(j.get("weakness"), dict) else {}
            weakness = wk_obj.get("name") or None
            if isinstance(weakness, str):
                weakness = weakness.strip() or None
            else:
                weakness = None
            h1_weakness_id = wk_obj.get("id")
            if not isinstance(h1_weakness_id, int):
                h1_weakness_id = None
            mapped_cwe = cwe_for_weakness(weakness)

            cve_list = j.get("cve_ids")
            cve_ids_json = json.dumps(cve_list if isinstance(cve_list, list) else [])

            bounty_amount = _parse_float(j.get("bounty_amount"))
            has_bounty = 1 if (j.get("has_bounty?") or (bounty_amount is not None and bounty_amount > 0)) else 0

            vote_count = j.get("vote_count")
            votes_val = int(vote_count) if isinstance(vote_count, int) and vote_count >= 0 else 0

            rep_obj = j.get("reporter") if isinstance(j.get("reporter"), dict) else {}
            reporter = rep_obj.get("username") or None

            orig_id = j.get("original_report_id")
            if not isinstance(orig_id, int):
                orig_id = None

            visibility = j.get("visibility") if isinstance(j.get("visibility"), str) else None
            attachments_cnt = len(j.get("attachments") or []) if isinstance(j.get("attachments"), list) else 0
            activities_cnt = len(j.get("activities") or []) if isinstance(j.get("activities"), list) else 0

            conn.execute(
                """
                UPDATE reports
                SET program            = COALESCE(?, program),
                    program_name       = COALESCE(program_name, ?),
                    severity           = COALESCE(?, severity),
                    weakness           = COALESCE(?, weakness),
                    cve_ids            = COALESCE(?, cve_ids),
                    bounty             = CASE
                                           WHEN ? IS NOT NULL AND ? > 0
                                             THEN MAX(COALESCE(bounty, 0), ?)
                                           ELSE bounty
                                         END,
                    votes              = MAX(votes, ?),
                    reporter           = COALESCE(?, reporter),
                    substate           = COALESCE(?, substate),
                    asset_type         = ?,
                    asset              = ?,
                    disclosed_at       = COALESCE(?, disclosed_at),
                    submitted_at       = COALESCE(?, submitted_at),
                    summary            = COALESCE(?, summary),
                    body               = ?,
                    detail_at          = ?,
                    detail_status      = 200,
                    cvss_score         = COALESCE(?, cvss_score),
                    cvss_vector        = COALESCE(?, cvss_vector),
                    cwe_id             = COALESCE(cwe_id, ?),
                    h1_weakness_id     = COALESCE(?, h1_weakness_id),
                    bounty_amount      = COALESCE(?, bounty_amount),
                    has_bounty         = MAX(has_bounty, ?),
                    original_report_id = COALESCE(?, original_report_id),
                    visibility         = COALESCE(?, visibility),
                    activities_count   = ?,
                    attachments_count  = ?,
                    raw_json_gz        = ?,
                    raw_json_sha256    = ?,
                    detail_error       = NULL,
                    detail_attempts    = detail_attempts + 1,
                    updated_at         = ?
                WHERE id = ?
                """,
                (
                    handle,
                    pname,
                    sev_rating,
                    weakness,
                    cve_ids_json,
                    bounty_amount,
                    bounty_amount,
                    bounty_amount,
                    votes_val,
                    reporter,
                    j.get("substate") if isinstance(j.get("substate"), str) else None,
                    asset_type,
                    asset,
                    j.get("disclosed_at") if isinstance(j.get("disclosed_at"), str) else None,
                    j.get("submitted_at") if isinstance(j.get("submitted_at"), str) else None,
                    summary,
                    body,
                    now,
                    cvss_score,
                    cvss_vector,
                    mapped_cwe,
                    h1_weakness_id,
                    bounty_amount,
                    has_bounty,
                    orig_id,
                    visibility,
                    activities_cnt,
                    attachments_cnt,
                    raw_gz,
                    raw_sha,
                    now,
                    rid,
                ),
            )
            n_ok += 1
            ok_ids.append(rid)

        if inline_index and ok_ids:
            ph = ",".join("?" for _ in ok_ids)
            rows = conn.execute(
                f"SELECT id, title, weakness, weakness_guess, cwe_id, summary, body FROM reports WHERE id IN ({ph})",  # nosec B608
                ok_ids,
            ).fetchall()
            index_reports_in_tx(conn, rows, known_ids)

        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise

    return n_ok, n_nf, n_err


async def _fetch_one(
    client: httpx.AsyncClient,
    bucket: AdaptiveTokenBucket,
    report_id: int,
    program_name_hint: str | None,
) -> FetchResult:
    await bucket.acquire()
    url = f"https://hackerone.com/reports/{report_id}.json"
    try:
        resp = await client.get(url)
    except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
        return FetchResult(report_id, program_name_hint, "transient", None, error=f"net:{type(exc).__name__}")
    except Exception as exc:
        return FetchResult(report_id, program_name_hint, "transient", None, error=f"err:{type(exc).__name__}")

    status = resp.status_code
    ctype = (resp.headers.get("content-type") or "").lower()

    if status == 403:
        return FetchResult(report_id, program_name_hint, "challenge", status, error="http_403_cloudflare")
    if status == 429:
        ra = parse_retry_after(resp.headers.get("retry-after"), max_seconds=300.0)
        return FetchResult(report_id, program_name_hint, "rate_limit", status, error="http_429", retry_after=ra)
    if status in (404, 410):
        return FetchResult(report_id, program_name_hint, "not_found", status)
    if status >= 500:
        return FetchResult(report_id, program_name_hint, "transient", status, error=f"http_{status}")
    if status != 200:
        return FetchResult(report_id, program_name_hint, "transient", status, error=f"http_{status}")
    if "json" not in ctype:
        return FetchResult(report_id, program_name_hint, "challenge", status, error=f"non_json:{ctype[:60]}")

    raw = resp.content
    try:
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            return FetchResult(report_id, program_name_hint, "transient", status, error="json_not_object")
    except Exception as exc:
        return FetchResult(report_id, program_name_hint, "transient", status, error=f"bad_json:{type(exc).__name__}")

    return FetchResult(report_id, program_name_hint, "ok", 200, raw_bytes=raw, payload=data)


async def _run_fetch_loop(
    conn: sqlite3.Connection,
    queue_items: list[tuple[int, str | None]],
    known_ids: set[int],
    *,
    concurrency: int,
    rate_per_sec: float,
    batch_size: int,
    inline_index: bool,
    progress_every: int,
    run_tracker: Any,
) -> dict[str, Any]:
    bucket = AdaptiveTokenBucket(rate_per_sec)
    stop_reason: str | None = None
    stop_detail: str | None = None
    consec_429 = 0
    last_429_mono = 0.0
    backoff_schedule = [15.0, 30.0, 60.0, 120.0]

    pending_queue: asyncio.Queue[tuple[int, str | None] | None] = asyncio.Queue()
    for item in queue_items:
        pending_queue.put_nowait(item)

    batch_buf: list[FetchResult] = []
    batch_lock = asyncio.Lock()
    state_lock = asyncio.Lock()
    stop_event = asyncio.Event()

    started_at = time.monotonic()
    total_target = len(queue_items)
    last_progress_at = 0

    totals = {"ok": 0, "not_found": 0, "transient": 0, "rate_limits": 0}

    def flush_batch_sync() -> None:
        nonlocal last_progress_at
        if not batch_buf:
            return
        to_write = list(batch_buf)
        batch_buf.clear()
        ok, nf, err = _commit_batch(conn, to_write, known_ids, inline_index=inline_index)
        totals["ok"] += ok
        totals["not_found"] += nf
        totals["transient"] += err
        run_tracker.items_attempted += len(to_write)
        run_tracker.items_succeeded += ok
        run_tracker.items_not_found += nf
        run_tracker.items_failed += err
        run_tracker.last_cursor = str(to_write[-1].report_id)
        run_tracker.flush()

        done_so_far = run_tracker.items_attempted
        if progress_every > 0 and done_so_far - last_progress_at >= progress_every:
            last_progress_at = done_so_far
            elapsed = max(0.01, time.monotonic() - started_at)
            rps = done_so_far / elapsed
            rem = max(0, total_target - done_so_far)
            eta_min = (rem / rps) / 60.0 if rps > 0 else 0.0
            print(
                f"[h1-details] {done_so_far}/{total_target} "
                f"(ok={totals['ok']} 404/410={totals['not_found']} err={totals['transient']} "
                f"429={totals['rate_limits']}) rate={rps:.2f}/s eta={eta_min:.1f}m",
                flush=True,
            )

    # Install graceful SIGTERM/SIGINT handler on main thread to flush buffered rows cleanly.
    prev_handlers: dict[int, Any] = {}
    loop = asyncio.get_running_loop()
    if threading.current_thread() is threading.main_thread():
        def _on_signal(signum: int, _frame: Any) -> None:
            nonlocal stop_reason, stop_detail
            stop_reason = "cancelled"
            stop_detail = f"Received signal {signum}; flushing buffered batch"
            loop.call_soon_threadsafe(stop_event.set)

        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _on_signal)
            except (ValueError, OSError):
                pass

    limits = httpx.Limits(max_connections=max(4, concurrency * 2), max_keepalive_connections=max(4, concurrency * 2))
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}

    try:
        async with httpx.AsyncClient(
            http2=False,
            timeout=httpx.Timeout(18.0, connect=10.0),
            follow_redirects=True,
            limits=limits,
            headers=headers,
        ) as client:

            async def worker() -> None:
                nonlocal stop_reason, stop_detail, consec_429, last_429_mono
                while not stop_event.is_set():
                    try:
                        item = pending_queue.get_nowait()
                    except asyncio.QueueEmpty:
                        return
                    if item is None:
                        return
                    rid, pname = item
                    res = await _fetch_one(client, bucket, rid, pname)

                    if res.kind == "challenge":
                        async with state_lock:
                            stop_reason = "paused_challenge"
                            stop_detail = f"report {rid}: {res.error}"
                            stop_event.set()
                        print(f"[h1-details] HARD STOP ({stop_reason}): {stop_detail}", flush=True)
                        return

                    if res.kind == "rate_limit":
                        do_backoff = False
                        wait_s = 15.0
                        async with state_lock:
                            totals["rate_limits"] += 1
                            now_m = time.monotonic()
                            if now_m - last_429_mono > 5.0:
                                last_429_mono = now_m
                                consec_429 += 1
                                do_backoff = True
                                step = min(consec_429 - 1, len(backoff_schedule) - 1)
                                wait_s = max(backoff_schedule[step], res.retry_after or 0.0)
                                if consec_429 > 8:
                                    stop_reason = "paused_rate_limit"
                                    stop_detail = f"Repeated HTTP 429 ({consec_429}x) at report {rid}"
                                    stop_event.set()
                                    print(f"[h1-details] STOP ({stop_reason}): {stop_detail}", flush=True)
                                    return
                        if do_backoff:
                            print(
                                f"[h1-details] HTTP 429 on #{rid} (streak={consec_429}); backing off {wait_s:.0f}s "
                                f"and slowing to {max(bucket.min_rate, bucket.rate * 0.75):.2f} req/s",
                                flush=True,
                            )
                            await bucket.backoff(wait_s)
                        pending_queue.put_nowait((rid, pname))
                        continue

                    if res.kind in ("ok", "not_found"):
                        async with state_lock:
                            consec_429 = 0
                        await bucket.note_success()

                    async with batch_lock:
                        batch_buf.append(res)
                        if len(batch_buf) >= batch_size:
                            flush_batch_sync()

            workers = [asyncio.create_task(worker()) for _ in range(max(1, concurrency))]
            await asyncio.gather(*workers)
    finally:
        # Always flush remaining buffered rows (including on SIGTERM/SIGINT!)
        flush_batch_sync()
        for sig, prev in prev_handlers.items():
            try:
                signal.signal(sig, prev)
            except (ValueError, OSError):
                pass

    elapsed = time.monotonic() - started_at
    return {
        "attempted": run_tracker.items_attempted,
        "succeeded": totals["ok"],
        "not_found": totals["not_found"],
        "transient_errors": totals["transient"],
        "rate_limits_seen": totals["rate_limits"],
        "elapsed_sec": round(elapsed, 2),
        "avg_rps": round(run_tracker.items_attempted / max(0.01, elapsed), 2),
        "stop_reason": stop_reason,
        "stop_detail": stop_detail,
    }


def ingest_h1_details(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    max_reports: int | None = None,
    concurrency: int = 2,
    rate_per_sec: float = 2.2,
    gap_ms: int | None = None,
    batch_size: int = 35,
    inline_index: bool = True,
    max_transient_rounds: int = 3,
    progress_every: int = 250,
    refresh_stale_days: int | None = None,
) -> dict[str, Any]:
    """Fetch full H1 report JSONs for pending rows (`detail_at IS NULL`) and optional stale rows.

    Priority order: `(detail_at IS NULL) DESC, (weakness IS NULL) DESC, votes DESC, id DESC`.
    If `refresh_stale_days` (> 0) is set, also revisits stale 404/410 or bounty-less rows whose
    `detail_at` is older than `refresh_stale_days` days.
    """
    eff_rate = (1000.0 / gap_ms) if (gap_ms and gap_ms > 0 and concurrency == 1) else rate_per_sec
    eff_gap_ms = int(round(1000.0 / max(0.1, eff_rate)))

    stale_cutoff_iso: str | None = None
    if refresh_stale_days is not None and refresh_stale_days > 0:
        stale_cutoff_iso = (
            datetime.now(timezone.utc) - timedelta(days=int(refresh_stale_days))
        ).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    conn = connect_db(db_path, init_schema=True)
    try:
        known_ids = {int(r[0]) for r in conn.execute("SELECT id FROM reports").fetchall()}
        cfg = {
            "max_reports": max_reports,
            "concurrency": concurrency,
            "rate_per_sec": round(eff_rate, 3),
            "batch_size": batch_size,
            "inline_index": inline_index,
            "refresh_stale_days": refresh_stale_days,
        }
        with track_fetch_run(conn, "h1_details", gap_ms=eff_gap_ms, config=cfg) as run:
            rounds_done = 0
            combined_stats = {
                "attempted": 0,
                "succeeded": 0,
                "not_found": 0,
                "transient_errors": 0,
                "rate_limits_seen": 0,
                "elapsed_sec": 0.0,
                "stop_reason": None,
                "stop_detail": None,
                "rounds": 0,
            }

            remaining_cap = max_reports
            while rounds_done < max(1, max_transient_rounds):
                limit_sql = "LIMIT ?" if remaining_cap is not None else ""
                params: list[Any] = []
                if stale_cutoff_iso and rounds_done == 0:
                    where_sql = (
                        "(detail_at IS NULL OR "
                        "(detail_at < ? AND (detail_status IN (404, 410) OR bounty IS NULL)))"
                    )
                    params.append(stale_cutoff_iso)
                else:
                    attempt_filter = "" if rounds_done == 0 else "AND detail_attempts < 5"
                    where_sql = f"detail_at IS NULL {attempt_filter}"

                if remaining_cap is not None:
                    params.append(remaining_cap)

                rows = conn.execute(
                    f"""
                    SELECT id, program_name
                    FROM reports
                    WHERE {where_sql}
                    ORDER BY (detail_at IS NULL) DESC, (weakness IS NULL) DESC, votes DESC, id DESC
                    {limit_sql}
                    """,  # nosec B608
                    tuple(params),
                ).fetchall()
                if not rows:
                    break

                queue_items = [(int(r["id"]), r["program_name"]) for r in rows]
                if rounds_done > 0:
                    print(
                        f"[h1-details] Retry round {rounds_done + 1}: {len(queue_items)} transient-failed reports",
                        flush=True,
                    )
                    time.sleep(3.0)

                res = asyncio.run(
                    _run_fetch_loop(
                        conn,
                        queue_items,
                        known_ids,
                        concurrency=concurrency,
                        rate_per_sec=eff_rate if rounds_done == 0 else max(1.0, eff_rate * 0.6),
                        batch_size=batch_size,
                        inline_index=inline_index,
                        progress_every=progress_every,
                        run_tracker=run,
                    )
                )
                rounds_done += 1
                combined_stats["rounds"] = rounds_done
                combined_stats["attempted"] = run.items_attempted
                combined_stats["succeeded"] += res["succeeded"]
                combined_stats["not_found"] += res["not_found"]
                combined_stats["transient_errors"] += res["transient_errors"]
                combined_stats["rate_limits_seen"] += res["rate_limits_seen"]
                combined_stats["elapsed_sec"] = round(combined_stats["elapsed_sec"] + res["elapsed_sec"], 2)

                if res["stop_reason"]:
                    combined_stats["stop_reason"] = res["stop_reason"]
                    combined_stats["stop_detail"] = res["stop_detail"]
                    run.status = res["stop_reason"]
                    run.error_summary = res["stop_detail"]
                    break

                if remaining_cap is not None:
                    if res["transient_errors"] == 0:
                        break
                    remaining_cap = res["transient_errors"]
                elif res["transient_errors"] == 0:
                    break

            if combined_stats["attempted"] > 0:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    set_meta(conn, "details_synced_at", utc_now_iso())
                    touch_data_at(conn)
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise

        pending_left = conn.execute("SELECT COUNT(*) FROM reports WHERE detail_at IS NULL").fetchone()[0]
        combined_stats["pending_remaining"] = pending_left
        return combined_stats
    finally:
        conn.close()
