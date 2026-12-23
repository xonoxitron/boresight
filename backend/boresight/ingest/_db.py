"""Self-contained SQLite WAL helpers, schema bootstrap, and fetch_runs ledger."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB_PATH = REPO_ROOT / "data" / "boresight.db"
DEFAULT_SCHEMA_PATH = REPO_ROOT / "db" / "schema.sql"
DEFAULT_LOGOS_DIR = REPO_ROOT / "data" / "logos"
DEFAULT_SUBDOMAINS_DIR = REPO_ROOT / "data" / "subdomains"

FTS_TABLES = (
    "reports_fts",
    "sections_fts",
    "techniques_fts",
    "cves_fts",
    "cve_info_fts",
    "custom_docs_fts",
)


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with millisecond precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def connect_db(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    init_schema: bool = False,
    schema_path: Path | str = DEFAULT_SCHEMA_PATH,
) -> sqlite3.Connection:
    """Open SQLite with Boresight's mandatory WAL + FK + 30s busy_timeout pragmas."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 30000;")
    if init_schema:
        apply_schema(conn, schema_path)
    return conn


def apply_schema(
    conn: sqlite3.Connection,
    schema_path: Path | str = DEFAULT_SCHEMA_PATH,
) -> None:
    """Apply canonical db/schema.sql idempotently."""
    sql = Path(schema_path).read_text(encoding="utf-8")
    conn.executescript(sql)
    # Re-assert connection pragmas after executescript
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 30000;")


def set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    """Upsert a key in the meta table."""
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO meta(k, v, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at
        """,
        (key, str(value), now),
    )


def get_meta(conn: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = conn.execute("SELECT v FROM meta WHERE k = ?", (key,)).fetchone()
    return str(row["v"]) if row and row["v"] is not None else default


def touch_data_at(conn: sqlite3.Connection) -> str:
    """Bump meta.data_at to invalidate cached graphs and indexes."""
    now = utc_now_iso()
    set_meta(conn, "data_at", now)
    return now


class FetchRunTracker:
    """Mutable handle for recording progress into fetch_runs."""

    def __init__(self, conn: sqlite3.Connection, run_id: int) -> None:
        self.conn = conn
        self.run_id = run_id
        self.items_attempted = 0
        self.items_succeeded = 0
        self.items_not_found = 0
        self.items_failed = 0
        self.last_cursor: str | None = None
        self.status = "running"
        self.error_summary: str | None = None

    def flush(self) -> None:
        self.conn.execute(
            """
            UPDATE fetch_runs
            SET status = ?,
                items_attempted = ?,
                items_succeeded = ?,
                items_not_found = ?,
                items_failed = ?,
                last_cursor = ?,
                error_summary = ?
            WHERE id = ?
            """,
            (
                self.status,
                self.items_attempted,
                self.items_succeeded,
                self.items_not_found,
                self.items_failed,
                self.last_cursor,
                self.error_summary,
                self.run_id,
            ),
        )

    def finish(self, status: str | None = None, error_summary: str | None = None) -> None:
        if status is not None:
            self.status = status
        if error_summary is not None:
            self.error_summary = error_summary
        self.conn.execute(
            """
            UPDATE fetch_runs
            SET finished_at = ?,
                status = ?,
                items_attempted = ?,
                items_succeeded = ?,
                items_not_found = ?,
                items_failed = ?,
                last_cursor = ?,
                error_summary = ?
            WHERE id = ?
            """,
            (
                utc_now_iso(),
                self.status,
                self.items_attempted,
                self.items_succeeded,
                self.items_not_found,
                self.items_failed,
                self.last_cursor,
                self.error_summary,
                self.run_id,
            ),
        )


@contextmanager
def track_fetch_run(
    conn: sqlite3.Connection,
    source: str,
    *,
    gap_ms: int | None = None,
    config: dict[str, Any] | None = None,
) -> Iterator[FetchRunTracker]:
    """Create a fetch_runs row and guarantee completion status on exit."""
    cur = conn.execute(
        """
        INSERT INTO fetch_runs(source, started_at, status, gap_ms, config_json)
        VALUES (?, ?, 'running', ?, ?)
        """,
        (source, utc_now_iso(), gap_ms, json.dumps(config, sort_keys=True) if config else None),
    )
    run_id = int(cur.lastrowid)
    tracker = FetchRunTracker(conn, run_id)
    try:
        yield tracker
    except BaseException as exc:
        if tracker.status == "running":
            tracker.finish("failed", f"{type(exc).__name__}: {exc}"[:500])
        else:
            tracker.finish()
        raise
    else:
        if tracker.status == "running":
            tracker.finish("completed")
        else:
            tracker.finish()


def verify_db_integrity(conn: sqlite3.Connection) -> dict[str, Any]:
    """Run PRAGMA integrity_check, foreign_key_check, and FTS5 integrity-checks."""
    ic = [row[0] for row in conn.execute("PRAGMA integrity_check;").fetchall()]
    fk_issues = conn.execute("PRAGMA foreign_key_check;").fetchall()
    fts_results: dict[str, str] = {}
    for tbl in FTS_TABLES:
        try:
            conn.execute(f"INSERT INTO {tbl}({tbl}) VALUES ('integrity-check');")
            fts_results[tbl] = "ok"
        except sqlite3.Error as exc:
            fts_results[tbl] = f"error: {exc}"
    ok = (
        ic == ["ok"]
        and len(fk_issues) == 0
        and all(v == "ok" for v in fts_results.values())
    )
    return {
        "ok": ok,
        "integrity_check": ic,
        "foreign_key_issues": len(fk_issues),
        "fts5": fts_results,
    }


def collect_db_stats(
    conn: sqlite3.Connection,
    db_path: Path | str = DEFAULT_DB_PATH,
    logos_dir: Path | str = DEFAULT_LOGOS_DIR,
    subdomains_dir: Path | str = DEFAULT_SUBDOMAINS_DIR,
) -> dict[str, Any]:
    """Collect comprehensive corpus, feed, and disk statistics."""
    q1 = lambda sql: conn.execute(sql).fetchone()[0]
    r_row = conn.execute(
        """
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(detail_status = 200), 0) AS detail_200,
            COALESCE(SUM(detail_at IS NULL), 0) AS pending_detail,
            COALESCE(SUM(detail_status IN (404, 410)), 0) AS not_found_404_410,
            COALESCE(SUM(body IS NOT NULL AND length(body) > 0), 0) AS with_body,
            COALESCE(SUM(summary IS NOT NULL AND length(summary) > 0), 0) AS with_summary,
            COALESCE(SUM((body IS NOT NULL AND length(body) > 0) OR (summary IS NOT NULL AND length(summary) > 0)), 0) AS with_body_or_summary,
            COALESCE(SUM(cvss_score IS NOT NULL), 0) AS with_cvss,
            COALESCE(SUM(raw_json_gz IS NOT NULL), 0) AS with_raw_json_gz,
            COALESCE(SUM(weakness IS NOT NULL AND weakness != ''), 0) AS with_weakness,
            COALESCE(SUM(weakness IS NULL AND weakness_guess IS NOT NULL AND weakness_guess != ''), 0) AS with_weakness_guess,
            COALESCE(SUM(COALESCE(bounty, 0)), 0.0) AS total_bounty_usd,
            COUNT(DISTINCT COALESCE(program_name, program)) AS distinct_programs
        FROM reports
        """
    ).fetchone()

    sec_row = conn.execute(
        """
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(origin = 'body'), 0) AS from_body,
            COALESCE(SUM(origin = 'summary'), 0) AS from_summary,
            COUNT(DISTINCT report_id) AS reports_indexed
        FROM sections
        """
    ).fetchone()

    cve_row = conn.execute(
        """
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(template IS NOT NULL), 0) AS with_check,
            COALESCE(SUM(kev = 1), 0) AS kev,
            COALESCE(SUM(kev = 1 AND template IS NOT NULL), 0) AS kev_with_check,
            COALESCE(SUM(epss IS NOT NULL), 0) AS with_epss
        FROM cves
        """
    ).fetchone()

    surf_row = conn.execute(
        "SELECT COUNT(*) AS programs, COALESCE(SUM(total), 0) AS subdomains FROM program_assets"
    ).fetchone()

    db_file = Path(db_path)
    db_bytes = db_file.stat().st_size if db_file.exists() else 0
    wal_file = Path(str(db_file) + "-wal")
    wal_bytes = wal_file.stat().st_size if wal_file.exists() else 0
    logos_path = Path(logos_dir)
    logo_files = list(logos_path.glob("*")) if logos_path.exists() else []
    sub_path = Path(subdomains_dir)
    sub_files = list(sub_path.glob("*.txt.gz")) if sub_path.exists() else []

    runs = [
        dict(row)
        for row in conn.execute(
            """
            SELECT id, source, started_at, finished_at, status,
                   items_attempted, items_succeeded, items_not_found, items_failed,
                   last_cursor, gap_ms, error_summary
            FROM fetch_runs
            ORDER BY id DESC
            LIMIT 12
            """
        ).fetchall()
    ]

    return {
        "reports": dict(r_row),
        "sections": dict(sec_row),
        "report_tags": q1("SELECT COUNT(*) FROM report_tags"),
        "bypass_reports": q1("SELECT COUNT(DISTINCT report_id) FROM report_tags"),
        "report_refs": q1("SELECT COUNT(*) FROM report_refs"),
        "programs_table": q1("SELECT COUNT(*) FROM programs"),
        "programs_with_logo": q1("SELECT COUNT(*) FROM programs WHERE logo_file IS NOT NULL"),
        "techniques": q1("SELECT COUNT(*) FROM techniques"),
        "technique_topics": q1("SELECT COUNT(DISTINCT topic) FROM techniques"),
        "cves": dict(cve_row),
        "cve_info": q1("SELECT COUNT(*) FROM cve_info"),
        "cve_map": q1("SELECT COUNT(*) FROM cve_map"),
        "program_assets": dict(surf_row),
        "disk": {
            "db_bytes": db_bytes,
            "wal_bytes": wal_bytes,
            "db_mib": round((db_bytes + wal_bytes) / 1048576, 2),
            "logos_count": len([p for p in logo_files if p.is_file()]),
            "logos_mib": round(sum(p.stat().st_size for p in logo_files if p.is_file()) / 1048576, 2),
            "subdomains_files": len(sub_files),
            "subdomains_mib": round(sum(p.stat().st_size for p in sub_files if p.is_file()) / 1048576, 2),
        },
        "meta": {row["k"]: row["v"] for row in conn.execute("SELECT k, v FROM meta ORDER BY k").fetchall()},
        "recent_runs": runs,
    }
