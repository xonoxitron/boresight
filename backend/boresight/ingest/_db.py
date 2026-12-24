"""Self-contained SQLite WAL helpers, schema bootstrap, resilient HTTP/Git delta helpers, and fetch_runs ledger."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import gzip
import io
import ipaddress
import json
import os
from pathlib import Path
import random
import socket
import sqlite3
import subprocess
import time
import zipfile
from typing import Any, Iterable, Iterator, Sequence

import httpx

try:
    from .. import __version__ as _BORESIGHT_VERSION
except Exception:
    _BORESIGHT_VERSION = "0.5.0"

USER_AGENT = f"boresight-ingest/{_BORESIGHT_VERSION}"

REPO_ROOT = Path(__file__).resolve().parents[3]


def default_data_dir() -> Path:
    env = (os.environ.get("BORESIGHT_DATA_DIR") or "").strip()
    if env:
        return Path(env).expanduser().resolve()
    return (REPO_ROOT / "data").resolve()


def default_db_path() -> Path:
    env = (os.environ.get("BORESIGHT_DB") or os.environ.get("HEXBRAIN_DB") or "").strip()
    if env:
        return Path(env).expanduser().resolve()
    return (default_data_dir() / "boresight.db").resolve()


def default_models_dir() -> Path:
    env = (os.environ.get("BORESIGHT_MODELS_DIR") or "").strip()
    if env:
        return Path(env).expanduser().resolve()
    return (default_data_dir() / "models").resolve()


def default_logos_dir(db_path: Path | str | None = None) -> Path:
    if (os.environ.get("BORESIGHT_DATA_DIR") or "").strip():
        return (default_data_dir() / "logos").resolve()
    if db_path is not None:
        cand = Path(db_path).expanduser().resolve().parent / "logos"
        if cand.exists() or Path(db_path).expanduser().resolve().parent != (REPO_ROOT / "data").resolve():
            return cand
    return (default_data_dir() / "logos").resolve()


def default_subdomains_dir(db_path: Path | str | None = None) -> Path:
    if (os.environ.get("BORESIGHT_DATA_DIR") or "").strip():
        return (default_data_dir() / "subdomains").resolve()
    if db_path is not None:
        cand = Path(db_path).expanduser().resolve().parent / "subdomains"
        if cand.exists() or Path(db_path).expanduser().resolve().parent != (REPO_ROOT / "data").resolve():
            return cand
    return (default_data_dir() / "subdomains").resolve()


def default_schema_path() -> Path:
    try:
        from ..config import get_settings

        cand = get_settings().schema_path
        if cand.is_file():
            return cand
    except Exception:
        pass
    return (REPO_ROOT / "db" / "schema.sql").resolve()


DEFAULT_DB_PATH = default_db_path()
DEFAULT_SCHEMA_PATH = default_schema_path()
DEFAULT_LOGOS_DIR = default_logos_dir()
DEFAULT_SUBDOMAINS_DIR = default_subdomains_dir()

SAFE_GIT_FLAGS: tuple[str, ...] = (
    "-c",
    "core.symlinks=false",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "protocol.file.allow=never",
)

_DECOMPRESS_CHUNK = 64 * 1024


def run_safe_git(
    args: Sequence[str],
    *,
    timeout: float = 300.0,
    check: bool = True,
    capture_output: bool = False,
    text: bool = False,
) -> subprocess.CompletedProcess[Any]:
    """Run git with hardened config disabling symlinks, fsmonitor hooks, and local file:// protocol."""
    cmd = ["git", *SAFE_GIT_FLAGS, *args]
    return subprocess.run(
        cmd,
        check=check,
        timeout=timeout,
        capture_output=capture_output,
        text=text,
    )


def validate_global_host(host: str) -> bool:
    """Resolve DNS for `host` and verify EVERY resolved IP is globally routable (anti-DNS-rebinding SSRF)."""
    clean = (host or "").strip().lower().rstrip(".")
    if not clean or clean == "localhost" or clean.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        ipaddress.ip_address(clean)
        # Reject raw IP literals unconditionally
        return False
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(clean, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    if not infos:
        return False
    seen_any = False
    for _fam, _stype, _proto, _canon, sockaddr in infos:
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            return False
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        seen_any = True
        if (
            not ip.is_global
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return False
    return seen_any


def read_gzip_bounded(raw_gz: bytes, *, max_bytes: int = 128 * 1024 * 1024) -> bytes:
    """Decompress gzip stream incrementally while enforcing an exact hard output byte cap."""
    out = bytearray()
    with gzip.GzipFile(fileobj=io.BytesIO(raw_gz), mode="rb") as gzf:
        while True:
            rem = max_bytes - len(out)
            chunk = gzf.read(min(_DECOMPRESS_CHUNK, rem + 1))
            if not chunk:
                break
            if len(out) + len(chunk) > max_bytes:
                raise ValueError(f"Gzip payload exceeded max decompressed cap ({max_bytes} bytes)")
            out.extend(chunk)
    return bytes(out)


def read_zip_member_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    max_entry_bytes: int = 16 * 1024 * 1024,
    remaining_total: int | None = None,
) -> bytes:
    """Stream-read a single ZIP member with symlink/special-mode rejection and strict byte caps."""
    unix_mode = (info.external_attr >> 16) & 0o170000
    if unix_mode != 0 and unix_mode != 0o100000:
        raise ValueError(f"Non-regular file mode ({oct(unix_mode)}) forbidden in ZIP member: {info.filename!r}")
    cap = max_entry_bytes if remaining_total is None else min(max_entry_bytes, int(remaining_total))
    if cap < 0 or int(info.file_size) > cap:
        raise ValueError(f"ZIP member {info.filename!r} exceeds decompressed safety cap ({cap} bytes)")
    out = bytearray()
    with zf.open(info, "r") as member_f:
        while True:
            rem = cap - len(out)
            chunk = member_f.read(min(_DECOMPRESS_CHUNK, rem + 1))
            if not chunk:
                break
            if len(out) + len(chunk) > cap:
                raise ValueError(f"ZIP member {info.filename!r} exceeded actual decompressed cap ({cap} bytes)")
            out.extend(chunk)
    return bytes(out)

FTS_TABLES = (
    "reports_fts",
    "sections_fts",
    "techniques_fts",
    "cves_fts",
    "cve_info_fts",
    "custom_docs_fts",
)

_INGEST_EXTRA_DDL = """
CREATE TABLE IF NOT EXISTS entity_links (
  src_type   TEXT NOT NULL,
  src_id     TEXT NOT NULL,
  rel        TEXT NOT NULL,
  dst_type   TEXT NOT NULL,
  dst_id     TEXT NOT NULL,
  weight     REAL NOT NULL DEFAULT 1.0,
  source     TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  PRIMARY KEY (src_type, src_id, rel, dst_type, dst_id)
);
CREATE INDEX IF NOT EXISTS entity_links_src ON entity_links(src_type, src_id);
CREATE INDEX IF NOT EXISTS entity_links_dst ON entity_links(dst_type, dst_id);
CREATE INDEX IF NOT EXISTS entity_links_rel ON entity_links(rel, src_type, dst_type);

CREATE TABLE IF NOT EXISTS osv_advisories (
  id              TEXT PRIMARY KEY,
  ecosystem       TEXT NOT NULL,
  package         TEXT NOT NULL,
  aliases_json    TEXT,
  summary         TEXT,
  details         TEXT,
  severity        TEXT,
  cvss            REAL,
  affected_ranges TEXT NOT NULL,
  fixed_versions  TEXT,
  published       TEXT,
  modified        TEXT,
  refs_json       TEXT,
  updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS osv_adv_eco_pkg ON osv_advisories(lower(ecosystem), lower(package));
CREATE INDEX IF NOT EXISTS osv_adv_pkg     ON osv_advisories(lower(package));
"""


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with millisecond precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def make_technique_source_key(source: str, topic: str, path: str, occurrence: int = 0) -> str:
    """Build a deterministic natural key for `techniques` rows preserving stable IDs across syncs."""
    base = f"{source}\x1f{topic}\x1f{path}"
    return base if occurrence == 0 else f"{base}\x1f#{occurrence}"


def ensure_ingest_schema(conn: sqlite3.Connection) -> None:
    """Idempotently ensure incremental-ingest columns, unique indexes, `entity_links`, and `osv_advisories`."""
    # Ensure tables exist before altering columns or creating indexes.
    tables = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    }
    if "techniques" in tables:
        tech_cols = {
            str(r[1]) for r in conn.execute("PRAGMA table_info(techniques)").fetchall()
        }
        if "source_key" not in tech_cols:
            conn.execute("ALTER TABLE techniques ADD COLUMN source_key TEXT;")

        # Backfill NULL source_keys deterministically in ID order so legacy rows retain stable IDs
        # and keep existing `technique_embeddings` rows intact on the next sync.
        null_rows = conn.execute(
            "SELECT id, source, topic, path FROM techniques WHERE source_key IS NULL ORDER BY id"
        ).fetchall()
        if null_rows:
            existing_keys = {
                str(r[0])
                for r in conn.execute(
                    "SELECT source_key FROM techniques WHERE source_key IS NOT NULL"
                ).fetchall()
            }
            occ_counts: dict[tuple[str, str, str], int] = {}
            updates: list[tuple[str, int]] = []
            for r in null_rows:
                triple = (str(r["source"]), str(r["topic"]), str(r["path"]))
                occ = occ_counts.get(triple, 0)
                while True:
                    cand = make_technique_source_key(triple[0], triple[1], triple[2], occ)
                    occ += 1
                    if cand not in existing_keys:
                        existing_keys.add(cand)
                        occ_counts[triple] = occ
                        updates.append((cand, int(r["id"])))
                        break
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.executemany("UPDATE techniques SET source_key = ? WHERE id = ?", updates)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS techniques_source_key "
            "ON techniques(source_key) WHERE source_key IS NOT NULL;"
        )

    if "sections" in tables:
        # Remove any rare pre-existing duplicate (report_id, seq) keeping lowest id before unique index.
        dups = conn.execute(
            """
            SELECT report_id, seq
            FROM sections
            GROUP BY report_id, seq
            HAVING COUNT(*) > 1
            """
        ).fetchall()
        if dups:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for d in dups:
                    ids = [
                        int(x[0])
                        for x in conn.execute(
                            "SELECT id FROM sections WHERE report_id = ? AND seq = ? ORDER BY id",
                            (d["report_id"], d["seq"]),
                        ).fetchall()
                    ]
                    for extra_id in ids[1:]:
                        conn.execute("DELETE FROM sections WHERE id = ?", (extra_id,))
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS sections_report_seq_uniq ON sections(report_id, seq);"
        )

    conn.executescript(_INGEST_EXTRA_DDL)
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 30000;")


def connect_db(
    db_path: Path | str | None = None,
    *,
    init_schema: bool = False,
    schema_path: Path | str | None = None,
) -> sqlite3.Connection:
    """Open SQLite with Boresight's mandatory WAL + FK + 30s busy_timeout pragmas."""
    path = Path(db_path).expanduser().resolve() if db_path is not None else default_db_path()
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
    schema_path: Path | str | None = None,
) -> None:
    """Apply canonical db/schema.sql idempotently plus incremental ingest migrations."""
    resolved_schema = Path(schema_path) if schema_path is not None else default_schema_path()
    sql = resolved_schema.read_text(encoding="utf-8")
    conn.executescript(sql)
    ensure_ingest_schema(conn)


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


# ---------------------------------------------------------------------------
# Shared Resilient HTTP (Retry-After + Backoff + Jitter + ETag/Last-Modified)
# & Git ls-remote Delta Short-Circuiting
# ---------------------------------------------------------------------------
def parse_retry_after(header_val: str | None, *, max_seconds: float = 300.0) -> float | None:
    """Parse HTTP Retry-After header (delta-seconds or HTTP-date) into bounded seconds."""
    if not header_val:
        return None
    val = header_val.strip()
    if not val:
        return None
    try:
        secs = float(val)
        return max(0.0, min(max_seconds, secs))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, min(max_seconds, delta))
    except Exception:
        return None


def save_http_cache_headers(
    conn: sqlite3.Connection,
    cache_key: str,
    resp: httpx.Response,
) -> None:
    """Persist ETag and Last-Modified headers in `meta` after a successful ingest."""
    etag = resp.headers.get("etag")
    last_mod = resp.headers.get("last-modified")
    if etag:
        set_meta(conn, f"http_etag:{cache_key}", etag.strip())
    if last_mod:
        set_meta(conn, f"http_last_mod:{cache_key}", last_mod.strip())


def resilient_http_get(
    client: httpx.Client,
    url: str,
    *,
    conn: sqlite3.Connection | None = None,
    cache_key: str | None = None,
    use_cache: bool = True,
    max_retries: int = 4,
    base_backoff: float = 1.5,
    max_backoff: float = 60.0,
    timeout: float | None = None,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
) -> tuple[httpx.Response | None, bool]:
    """Perform an HTTP GET with Retry-After, exponential backoff + jitter, and ETag/Last-Modified.

    Returns `(response, not_modified)`. When `not_modified` is True, `response` is None.
    """
    req_headers = dict(headers or {})
    if conn is not None and cache_key and use_cache:
        etag = get_meta(conn, f"http_etag:{cache_key}")
        last_mod = get_meta(conn, f"http_last_mod:{cache_key}")
        if etag and "If-None-Match" not in req_headers:
            req_headers["If-None-Match"] = etag
        if last_mod and "If-Modified-Since" not in req_headers:
            req_headers["If-Modified-Since"] = last_mod

    last_exc: Exception | None = None
    for attempt in range(max_retries + 1):
        try:
            kwargs: dict[str, Any] = {}
            if req_headers:
                kwargs["headers"] = req_headers
            if params is not None:
                kwargs["params"] = params
            if timeout is not None:
                kwargs["timeout"] = timeout
            resp = client.get(url, **kwargs)
        except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
            last_exc = exc
            if attempt >= max_retries:
                raise
            wait = min(max_backoff, base_backoff * (2 ** attempt))
            time.sleep(wait + random.uniform(0.0, wait * 0.35))
            continue

        if resp.status_code == 304:
            return None, True

        if resp.status_code == 429 or 500 <= resp.status_code < 600:
            if attempt >= max_retries:
                resp.raise_for_status()
            ra = parse_retry_after(resp.headers.get("retry-after"), max_seconds=max_backoff)
            exp_wait = min(max_backoff, base_backoff * (2 ** attempt))
            wait = max(ra or 0.0, exp_wait)
            time.sleep(wait + random.uniform(0.0, min(5.0, wait * 0.25)))
            continue

        resp.raise_for_status()
        return resp, False

    if last_exc is not None:
        raise last_exc
    raise RuntimeError(f"HTTP GET failed after retries: {url}")


def git_ls_remote_head(repo_url: str, *, timeout: float = 20.0) -> str | None:
    """Resolve upstream git HEAD commit SHA without cloning via hardened `git ls-remote`."""
    git_url = repo_url if repo_url.endswith(".git") else f"{repo_url}.git"
    try:
        proc = run_safe_git(
            ["ls-remote", git_url, "HEAD"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return None
        first_line = proc.stdout.strip().splitlines()[0]
        sha = first_line.split()[0].strip()
        if len(sha) >= 7 and all(c in "0123456789abcdefABCDEF" for c in sha):
            return sha.lower()
    except Exception:
        return None
    return None


def is_git_repo_unchanged(
    conn: sqlite3.Connection,
    cache_key: str,
    repo_url: str,
    *,
    require_rows_sql: str | None = None,
    require_rows_params: Sequence[Any] = (),
    force: bool = False,
) -> tuple[bool, str | None]:
    """Check if a git repo's HEAD SHA matches `meta.git_head:<cache_key>` and DB has rows."""
    remote_sha = git_ls_remote_head(repo_url)
    if force or not remote_sha:
        return False, remote_sha
    stored_sha = get_meta(conn, f"git_head:{cache_key}")
    if not stored_sha or stored_sha.lower() != remote_sha.lower():
        return False, remote_sha
    if require_rows_sql:
        cnt = int(conn.execute(require_rows_sql, tuple(require_rows_params)).fetchone()[0])
        if cnt <= 0:
            return False, remote_sha
    return True, remote_sha


def save_git_head(conn: sqlite3.Connection, cache_key: str, sha: str | None) -> None:
    if sha:
        set_meta(conn, f"git_head:{cache_key}", sha.lower())


# ---------------------------------------------------------------------------
# Incremental Techniques & Entity Links Upsert (Preserves Stable Row IDs & Vectors)
# ---------------------------------------------------------------------------
def sync_techniques_source(
    conn: sqlite3.Connection,
    source: str,
    rows: Sequence[tuple[str, str, str | None, str, str, str]],
    run: Any | None = None,
    *,
    batch_size: int = 200,
) -> dict[str, int]:
    """Incrementally sync one `source` in `techniques` using deterministic `source_key`.

    Preserves existing `techniques.id` for unchanged and updated rows so `ON DELETE CASCADE`
    NEVER wipes unchanged `technique_embeddings`! Only obsolete keys are deleted.
    """
    ensure_ingest_schema(conn)

    # Assign deterministic unique source_key per incoming row (handling repeated (source, topic, path)).
    occ_counts: dict[tuple[str, str, str], int] = {}
    keyed_rows: list[tuple[str, str, str, str | None, str, str, str]] = []
    desired_by_key: dict[str, tuple[str, str | None, str, str, str]] = {}
    for src, topic, class_id, path, text, url in rows:
        triple = (src, topic, path)
        occ = occ_counts.get(triple, 0)
        occ_counts[triple] = occ + 1
        skey = make_technique_source_key(src, topic, path, occ)
        keyed_rows.append((src, skey, topic, class_id, path, text, url))
        desired_by_key[skey] = (topic, class_id, path, text, url)

    existing_rows = conn.execute(
        """
        SELECT id, source_key, topic, class_id, path, text, url
        FROM techniques
        WHERE source = ?
        ORDER BY id
        """,
        (source,),
    ).fetchall()

    existing_by_key: dict[str, tuple[int, str, str | None, str, str, str]] = {}
    orphan_ids: list[int] = []
    for r in existing_rows:
        sk = r["source_key"]
        if sk is None:
            orphan_ids.append(int(r["id"]))
        else:
            existing_by_key[str(sk)] = (
                int(r["id"]),
                str(r["topic"]),
                r["class_id"],
                str(r["path"]),
                str(r["text"]),
                str(r["url"]),
            )

    to_upsert: list[tuple[str, str, str, str | None, str, str, str]] = []
    n_inserted = 0
    n_updated = 0
    n_unchanged = 0

    for item in keyed_rows:
        src, skey, topic, class_id, path, text, url = item
        ex = existing_by_key.get(skey)
        if ex is None:
            to_upsert.append(item)
            n_inserted += 1
        elif ex[1:] == (topic, class_id, path, text, url):
            n_unchanged += 1
        else:
            to_upsert.append(item)
            n_updated += 1

    obsolete_ids = orphan_ids + [
        ex[0] for skey, ex in existing_by_key.items() if skey not in desired_by_key
    ]

    upsert_sql = """
        INSERT INTO techniques (source, source_key, topic, class_id, path, text, url)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(source_key) WHERE source_key IS NOT NULL DO UPDATE SET
            source   = excluded.source,
            topic    = excluded.topic,
            class_id = excluded.class_id,
            path     = excluded.path,
            text     = excluded.text,
            url      = excluded.url
    """

    for start in range(0, len(to_upsert), batch_size):
        batch = to_upsert[start : start + batch_size]
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.executemany(upsert_sql, batch)
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        if run is not None:
            run.items_attempted += len(batch)
            run.items_succeeded += len(batch)
            run.last_cursor = f"{source}:{start + len(batch)}"
            run.flush()

    if obsolete_ids:
        for start in range(0, len(obsolete_ids), batch_size):
            del_chunk = obsolete_ids[start : start + batch_size]
            ph = ",".join("?" for _ in del_chunk)
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(f"DELETE FROM techniques WHERE id IN ({ph})", del_chunk)  # nosec B608
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

    if run is not None and n_unchanged > 0:
        run.items_attempted += n_unchanged
        run.items_succeeded += n_unchanged
        run.flush()

    return {
        "total": len(keyed_rows),
        "inserted": n_inserted,
        "updated": n_updated,
        "unchanged": n_unchanged,
        "deleted": len(obsolete_ids),
    }


def sync_entity_links_for_source(
    conn: sqlite3.Connection,
    source: str,
    links: Iterable[tuple[str, str, str, str, str, float]],
    *,
    batch_size: int = 500,
) -> int:
    """Idempotently materialize `entity_links` edges owned by `source`.

    Each item is `(src_type, src_id, rel, dst_type, dst_id, weight)`.
    """
    ensure_ingest_schema(conn)
    dedup: dict[tuple[str, str, str, str, str], float] = {}
    for src_type, src_id, rel, dst_type, dst_id, weight in links:
        if not src_type or not src_id or not rel or not dst_type or not dst_id:
            continue
        k = (str(src_type), str(src_id), str(rel), str(dst_type), str(dst_id))
        prev = dedup.get(k)
        if prev is None or float(weight) > prev:
            dedup[k] = float(weight)

    now = utc_now_iso()
    rows = [(k[0], k[1], k[2], k[3], k[4], w, source, now) for k, w in sorted(dedup.items())]

    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("DELETE FROM entity_links WHERE source = ?", (source,))
        upsert_sql = """
            INSERT INTO entity_links (src_type, src_id, rel, dst_type, dst_id, weight, source, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(src_type, src_id, rel, dst_type, dst_id) DO UPDATE SET
                weight     = MAX(entity_links.weight, excluded.weight),
                source     = excluded.source,
                created_at = excluded.created_at
        """
        for start in range(0, len(rows), batch_size):
            conn.executemany(upsert_sql, rows[start : start + batch_size])
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise

    return len(rows)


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
            conn.execute(f"INSERT INTO {tbl}({tbl}) VALUES ('integrity-check');")  # nosec B608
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
    db_path: Path | str | None = None,
    logos_dir: Path | str | None = None,
    subdomains_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Collect comprehensive corpus, feed, and disk statistics."""
    resolved_db = Path(db_path).expanduser().resolve() if db_path is not None else default_db_path()
    resolved_logos = Path(logos_dir).expanduser().resolve() if logos_dir is not None else default_logos_dir(resolved_db)
    resolved_subs = Path(subdomains_dir).expanduser().resolve() if subdomains_dir is not None else default_subdomains_dir(resolved_db)
    q1 = lambda sql: conn.execute(sql).fetchone()[0]
    tables = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    }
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

    db_file = resolved_db
    db_bytes = db_file.stat().st_size if db_file.exists() else 0
    wal_file = Path(str(db_file) + "-wal")
    wal_bytes = wal_file.stat().st_size if wal_file.exists() else 0
    logos_path = resolved_logos
    logo_files = list(logos_path.glob("*")) if logos_path.exists() else []
    sub_path = resolved_subs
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
        "entity_links": q1("SELECT COUNT(*) FROM entity_links") if "entity_links" in tables else 0,
        "osv_advisories": q1("SELECT COUNT(*) FROM osv_advisories") if "osv_advisories" in tables else 0,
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
