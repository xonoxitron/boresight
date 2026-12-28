"""SQLite WAL / Read-Only database layer, graph cache, attack chains, and HexBrain-parity queries.

STRICT OFFLINE INVARIANT: This module performs ZERO outbound network requests.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import random
import re
import sqlite3
import threading
import time
import weakref
from collections import OrderedDict
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from ..config import BoresightSettings, get_settings
from . import cves as cve_mod
from .defences import DEFENCES
from .taxonomy import (
    CLASS_ORDER,
    OTHER,
    SEVERITIES,
    STATUSES,
    class_of,
    find_mentioned_classes,
    guess_weakness,
    sev_index,
    status_label,
    taxonomy_signature,
)

logger = logging.getLogger(__name__)

UNCLASSIFIED = "Unclassified"
PROGRAM_SQL = "COALESCE(program_name, program)"
WEAK_SQL = "COALESCE(weakness, NULLIF(weakness_guess, ''))"
FTS_JOIN = (
    "JOIN (SELECT rowid AS fid, bm25(reports_fts, 10.0, 4.0, 4.0, 2.0, 1.0) AS rank "
    "FROM reports_fts WHERE reports_fts MATCH ?) m ON m.fid = reports.id"
)

FILLER = frozenset(
    "a an and are as at be by for from how in into is it of on or that the their this to was with via using can other".split()
)
_EXACT_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.I)
_EXACT_CWE_RE = re.compile(r"\b(CWE-\d{1,5})\b", re.I)
_EXACT_ATTACK_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.I)
_EXACT_CAPEC_RE = re.compile(r"\b(CAPEC-\d{1,4})\b", re.I)
_EXACT_WSTG_RE = re.compile(r"\b(WSTG-[A-Z]{4}-\d{2})\b", re.I)
_EXACT_EDB_RE = re.compile(r"\b(EDB-\d{3,7})\b", re.I)
_EXACT_REPORT_ID_RE = re.compile(r"^\s*(?:report\s*)?#?(\d{3,8})\s*$", re.I)

# Canonical OWASP WSTG v4.2 -> WSTG v5 topic & file-stem mapping for instant exact lookup
WSTG_ID_MAP: Dict[str, Tuple[str, str]] = {
    "WSTG-INFO-01": ("WSTG / Information Gathering", "01-Conduct Search Engine"),
    "WSTG-INFO-02": ("WSTG / Information Gathering", "02-Fingerprint Web Server"),
    "WSTG-INFO-03": ("WSTG / Information Gathering", "03-Review Webserver Metafiles"),
    "WSTG-INFO-04": ("WSTG / Information Gathering", "04-Enumerate Applications"),
    "WSTG-INFO-05": ("WSTG / Information Gathering", "05-Review Web Page Content"),
    "WSTG-CONF-01": ("WSTG / Configuration and Deployment Management", "01-Network Infrastructure"),
    "WSTG-CONF-02": ("WSTG / Configuration and Deployment Management", "02-Application Platform"),
    "WSTG-CONF-05": ("WSTG / Configuration and Deployment Management", "05-HTTP Methods"),
    "WSTG-IDNT-01": ("WSTG / Identity Management", "01-Role Definitions"),
    "WSTG-ATHN-01": ("WSTG / Authentication", "01-Default Credentials"),
    "WSTG-ATHN-02": ("WSTG / Authentication", "02-Default Credentials"),
    "WSTG-ATHN-03": ("WSTG / Authentication", "03-Bypassing Authentication"),
    "WSTG-ATHN-04": ("WSTG / Authentication", "03-Bypassing Authentication"),
    "WSTG-ATHZ-01": ("WSTG / Authorization", "01-Directory Traversal"),
    "WSTG-ATHZ-02": ("WSTG / Authorization", "02-Bypassing Authorization"),
    "WSTG-ATHZ-03": ("WSTG / Authorization", "03-Privilege Escalation"),
    "WSTG-ATHZ-04": ("WSTG / Authorization", "04-Insecure Direct Object"),
    "WSTG-SESS-01": ("WSTG / Session Management", "01-Session Management"),
    "WSTG-SESS-05": ("WSTG / Session Management", "05-Cross Site Request Forgery"),
    "WSTG-INPV-01": ("WSTG / Client-side", "01-Cross Site Scripting"),
    "WSTG-INPV-02": ("WSTG / Client-side", "01-Cross Site Scripting"),
    "WSTG-INPV-04": ("WSTG / Injection", "18-HTTP Parameter Pollution"),
    "WSTG-INPV-05": ("WSTG / Injection", "01-SQL Injection"),
    "WSTG-INPV-06": ("WSTG / Injection", "03-LDAP Injection"),
    "WSTG-INPV-07": ("WSTG / Injection", "10-XML Injection"),
    "WSTG-INPV-08": ("WSTG / Injection", "08-SSI Injection"),
    "WSTG-INPV-09": ("WSTG / Injection", "04-XPath Injection"),
    "WSTG-INPV-10": ("WSTG / Injection", "22-IMAP SMTP Injection"),
    "WSTG-INPV-11": ("WSTG / Injection", "05-Code Injection"),
    "WSTG-INPV-12": ("WSTG / Injection", "06-Command Injection"),
    "WSTG-INPV-13": ("WSTG / Injection", "09-Format String Injection"),
    "WSTG-INPV-18": ("WSTG / Injection", "07-Server-side Template Injection"),
    "WSTG-INPV-19": ("WSTG / Injection", "23-Server-Side Request Forgery"),
    "WSTG-ERRH-01": ("WSTG / Error Handling", "01-Improper Error Handling"),
    "WSTG-CRYP-01": ("WSTG / Weak Cryptography", "01-Weak Transport Layer"),
    "WSTG-BUSL-01": ("WSTG / Business Logic", "01-"),
    "WSTG-CLNT-01": ("WSTG / Client-side", "01-Cross Site Scripting"),
    "WSTG-CLNT-07": ("WSTG / Client-side", "07-Cross Origin Resource Sharing"),
    "WSTG-APIT-01": ("WSTG / API Testing", "01-"),
}

WSTG_CATEGORY_TOPIC: Dict[str, str] = {
    "INFO": "WSTG / Information Gathering",
    "CONF": "WSTG / Configuration and Deployment Management",
    "IDNT": "WSTG / Identity Management",
    "ATHN": "WSTG / Authentication",
    "ATHZ": "WSTG / Authorization",
    "SESS": "WSTG / Session Management",
    "INPV": "WSTG / Injection",
    "ERRH": "WSTG / Error Handling",
    "CRYP": "WSTG / Weak Cryptography",
    "BUSL": "WSTG / Business Logic",
    "CLNT": "WSTG / Client-side",
    "APIT": "WSTG / API Testing",
}

_V3_INDEXES: Tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS reports_bounty ON reports(bounty DESC, votes DESC)",
    "CREATE INDEX IF NOT EXISTS reports_weakness_eff ON reports(COALESCE(weakness, NULLIF(weakness_guess, '')))",
    "CREATE INDEX IF NOT EXISTS techniques_source_lower ON techniques(lower(source))",
    "CREATE INDEX IF NOT EXISTS cves_product_lower ON cves(lower(product))",
    "CREATE INDEX IF NOT EXISTS cves_vendor_lower ON cves(lower(vendor))",
    "CREATE INDEX IF NOT EXISTS cves_kev_epss ON cves(kev DESC, epss DESC)",
    "CREATE INDEX IF NOT EXISTS tool_receipts_caller ON tool_receipts(caller, id DESC)",
    "CREATE INDEX IF NOT EXISTS tool_receipts_key_id ON tool_receipts(key_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS sections_report_seq_uniq ON sections(report_id, seq)",
    "CREATE UNIQUE INDEX IF NOT EXISTS techniques_source_key ON techniques(source_key) WHERE source_key IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS entity_links_src ON entity_links(src_type, src_id)",
    "CREATE INDEX IF NOT EXISTS entity_links_dst ON entity_links(dst_type, dst_id)",
    "CREATE INDEX IF NOT EXISTS entity_links_rel ON entity_links(rel, src_type, dst_type)",
    "CREATE INDEX IF NOT EXISTS osv_adv_eco_pkg ON osv_advisories(lower(ecosystem), lower(package))",
    "CREATE INDEX IF NOT EXISTS osv_adv_pkg ON osv_advisories(lower(package))",
    "CREATE INDEX IF NOT EXISTS engagements_status ON engagements(status, updated_at DESC)",
    "CREATE INDEX IF NOT EXISTS engagement_artifacts_slug ON engagement_artifacts(engagement_slug, id DESC)",
)

_STATE_SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 15000;

CREATE TABLE IF NOT EXISTS agent_sessions (
  id               TEXT PRIMARY KEY,
  title            TEXT,
  mode             TEXT NOT NULL DEFAULT 'agent',
  program          TEXT,
  model_id         TEXT,
  lora_id          TEXT,
  system_hash      TEXT,
  status           TEXT NOT NULL DEFAULT 'active',
  total_tokens_in  INTEGER NOT NULL DEFAULT 0,
  total_tokens_out INTEGER NOT NULL DEFAULT 0,
  created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS agent_sessions_updated ON agent_sessions(updated_at DESC);

CREATE TABLE IF NOT EXISTS agent_messages (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id     TEXT NOT NULL REFERENCES agent_sessions(id) ON DELETE CASCADE,
  turn_index     INTEGER NOT NULL,
  role           TEXT NOT NULL,
  content        TEXT NOT NULL,
  tool_name      TEXT,
  tool_call_id   TEXT,
  citations_json TEXT,
  tokens         INTEGER NOT NULL DEFAULT 0,
  latency_ms     INTEGER,
  tok_per_sec    REAL,
  created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS agent_messages_session ON agent_messages(session_id, turn_index);

CREATE TABLE IF NOT EXISTS tool_receipts (
  id                    INTEGER PRIMARY KEY AUTOINCREMENT,
  receipt_id            TEXT UNIQUE NOT NULL,
  session_id            TEXT REFERENCES agent_sessions(id) ON DELETE SET NULL,
  message_id            INTEGER REFERENCES agent_messages(id) ON DELETE SET NULL,
  caller                TEXT NOT NULL,
  tool_name             TEXT NOT NULL,
  args_json             TEXT NOT NULL,
  args_sha256           TEXT NOT NULL,
  result_sha256         TEXT NOT NULL,
  result_summary        TEXT,
  result_summary_sha256 TEXT,
  prev_receipt_hmac     TEXT,
  receipt_hmac          TEXT NOT NULL,
  hmac_alg              TEXT NOT NULL DEFAULT 'hmac-sha256-v3',
  key_id                TEXT,
  global_prev_hmac      TEXT,
  seq_no                INTEGER,
  duration_ms           INTEGER NOT NULL DEFAULT 0,
  is_error              INTEGER NOT NULL DEFAULT 0,
  created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS tool_receipts_session ON tool_receipts(session_id, id);
CREATE INDEX IF NOT EXISTS tool_receipts_tool    ON tool_receipts(tool_name, created_at DESC);
CREATE INDEX IF NOT EXISTS tool_receipts_caller  ON tool_receipts(caller, id DESC);
CREATE INDEX IF NOT EXISTS tool_receipts_key_id  ON tool_receipts(key_id);

CREATE TABLE IF NOT EXISTS agent_memory (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  scope             TEXT NOT NULL DEFAULT 'global',
  scope_key         TEXT,
  kind              TEXT NOT NULL DEFAULT 'observation',
  content           TEXT NOT NULL,
  source_report_ids TEXT,
  session_id        TEXT REFERENCES agent_sessions(id) ON DELETE SET NULL,
  created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS agent_memory_scope ON agent_memory(scope, scope_key, created_at DESC);

CREATE TABLE IF NOT EXISTS engagements (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  slug        TEXT UNIQUE NOT NULL,
  name        TEXT NOT NULL,
  target      TEXT,
  program     TEXT,
  scope_json  TEXT,
  status      TEXT NOT NULL DEFAULT 'active',
  notes       TEXT,
  created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS engagements_status ON engagements(status, updated_at DESC);

CREATE TABLE IF NOT EXISTS engagement_artifacts (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_slug TEXT NOT NULL REFERENCES engagements(slug) ON DELETE CASCADE,
  kind            TEXT NOT NULL,
  title           TEXT NOT NULL,
  ref_id          TEXT,
  payload_json    TEXT,
  content_md      TEXT,
  content_sha256  TEXT,
  created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS engagement_artifacts_slug ON engagement_artifacts(engagement_slug, id DESC);
"""

_CORPUS_ADDITIVE_TABLES_SQL = """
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

CREATE TABLE IF NOT EXISTS engagements (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  slug        TEXT UNIQUE NOT NULL,
  name        TEXT NOT NULL,
  target      TEXT,
  program     TEXT,
  scope_json  TEXT,
  status      TEXT NOT NULL DEFAULT 'active',
  notes       TEXT,
  created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS engagement_artifacts (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_slug TEXT NOT NULL REFERENCES engagements(slug) ON DELETE CASCADE,
  kind            TEXT NOT NULL,
  title           TEXT NOT NULL,
  ref_id          TEXT,
  payload_json    TEXT,
  content_md      TEXT,
  content_sha256  TEXT,
  created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
"""

_SQL_STATE_TABLE_RE = re.compile(
    r"\b(?:tool_receipts|agent_sessions|agent_messages|agent_memory|engagements|engagement_artifacts)\b",
    re.I,
)
_SQL_CORPUS_TABLE_RE = re.compile(
    r"\b(?:reports|sections|techniques|cves|cve_info|cve_map|programs|program_assets|"
    r"custom_docs|report_tags|report_refs|entity_links|osv_advisories|embedding_meta|"
    r"report_embeddings|section_embeddings|technique_embeddings|cve_embeddings|"
    r"custom_doc_embeddings|meta|fetch_runs|trainset_builds|portable_packs)\b",
    re.I,
)
_ENG_SLUG_CLEAN_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _is_busy_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _is_state_only_sql(sql: str) -> bool:
    return bool(_SQL_STATE_TABLE_RE.search(sql)) and not bool(_SQL_CORPUS_TABLE_RE.search(sql))


class _ThreadConnHolder:
    """Owns one per-thread SQLite connection and closes it automatically on thread exit."""

    __slots__ = ("conn", "_closed", "__weakref__")

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self._closed = False

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                self.conn.close()
            except sqlite3.Error as exc:
                logger.debug("SQLite connection close ignored error: %s", exc)

    def __del__(self) -> None:
        self.close()


def parse_exact_security_id(q: str) -> Optional[Tuple[str, str]]:
    """Return `(kind, normalized_id)` when query targets a canonical security identifier."""
    text = (q or "").strip()
    if not text or len(text) > 96:
        return None
    m = _EXACT_REPORT_ID_RE.match(text)
    if m:
        return ("report", m.group(1))
    # Only trigger exact-ID mode when the query is the ID itself or very short (<= 4 words)
    tokens = text.split()
    if len(tokens) > 4:
        return None
    for kind, rx in (
        ("cve", _EXACT_CVE_RE),
        ("cwe", _EXACT_CWE_RE),
        ("attack", _EXACT_ATTACK_RE),
        ("capec", _EXACT_CAPEC_RE),
        ("wstg", _EXACT_WSTG_RE),
        ("edb", _EXACT_EDB_RE),
    ):
        m = rx.search(text)
        if m:
            return (kind, m.group(1).upper())
    return None


_WORD_SPLIT_RE = re.compile(r"[^\w]+", re.UNICODE)


def escape_like(text: str) -> str:
    """Escape SQL LIKE wildcards for use with `ESCAPE '\\'`."""
    clean = (text or "").replace("\x00", "")[:256]
    return "%" + clean.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def fts_query(q: str, in_writeups: bool, any_word: bool = False) -> Optional[str]:
    """Turn free text into a safe quoted FTS5 MATCH expression."""
    cleaned = (q or "").replace("\x00", " ")[:4096]
    words = [w[:64] for w in _WORD_SPLIT_RE.split(cleaned) if len(w) > 1]
    meaningful = [w for w in words if w.lower() not in FILLER]
    if meaningful:
        words = meaningful
    words = words[:10]
    if not words:
        return None
    parts = []
    for i, w in enumerate(words):
        clean = w.replace('"', "").strip("_")
        if not clean:
            continue
        suffix = "*" if (not any_word and i == len(words) - 1) else ""
        parts.append(f'"{clean}"{suffix}')
    if not parts:
        return None
    expr = (" OR " if any_word else " ").join(parts)
    return expr if in_writeups else f"{{title program_name weakness}} : ({expr})"


class Database:
    """Thread-safe SQLite database handle supporting WAL, strict read-only, and split state DB modes."""

    def __init__(
        self,
        db_path: Optional[str | Path] = None,
        *,
        readonly: bool = False,
        state_db_path: Optional[str | Path] = None,
        settings: Optional[BoresightSettings] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.db_path = Path(db_path).expanduser().resolve() if db_path is not None else self.settings.db_path
        self.readonly = bool(readonly)

        raw_state = state_db_path
        if raw_state is None:
            raw_state = getattr(self.settings, "state_db_path", None)
        if raw_state is None:
            env_state = (os.environ.get("BORESIGHT_STATE_DB") or "").strip()
            if env_state:
                raw_state = env_state
        if raw_state is not None:
            resolved_state = Path(raw_state).expanduser().resolve()
            self.has_state_db = resolved_state != self.db_path
            self.state_db_path = resolved_state
            self.state_readonly = False if self.has_state_db else self.readonly
        else:
            self.has_state_db = False
            self.state_db_path = self.db_path
            self.state_readonly = self.readonly

        self._local = threading.local()
        self._state_local = threading.local()
        self._conn_refs: List[weakref.ref[_ThreadConnHolder]] = []
        self._state_conn_refs: List[weakref.ref[_ThreadConnHolder]] = []
        self._conns_lock = threading.Lock()
        self._write_lock = threading.RLock()
        self._state_write_lock = threading.RLock()
        self._init_lock = threading.Lock()
        self._initialized = False
        self._stamp_lock = threading.Lock()
        self._stamp_seq = 0

        # In-memory caches invalidated strictly by corpus/custom_doc/embedding meta stamps
        self._graph_lock = threading.Lock()
        self._graph_build_lock = threading.Lock()
        self._prog_matrix_build_lock = threading.Lock()
        self._cve_matrix_build_lock = threading.Lock()
        self._graph_cache: Optional[Tuple[float, str, Dict[str, Any]]] = None
        self._dots_cache: "OrderedDict[str, Dict[str, List[int]]]" = OrderedDict()
        self._program_matrix_cache: Optional[Tuple[str, List[Dict[str, Any]]]] = None
        self._cve_matrix_cache: Optional[Tuple[str, Dict[str, Any]]] = None

        self._ensure_ready()

    @property
    def _conns(self) -> List[sqlite3.Connection]:
        """Return currently live corpus connections (auto-prunes exited threads)."""
        with self._conns_lock:
            alive_refs: List[weakref.ref[_ThreadConnHolder]] = []
            conns: List[sqlite3.Connection] = []
            for ref in self._conn_refs:
                holder = ref()
                if holder is not None and not holder._closed:
                    alive_refs.append(ref)
                    conns.append(holder.conn)
            self._conn_refs = alive_refs
            return conns

    def _open_conn(self) -> _ThreadConnHolder:
        if self.readonly:
            if not self.db_path.exists():
                raise FileNotFoundError(f"Boresight database not found: {self.db_path}")
            # Windows- and POSIX-safe RFC 8089 file:// URI with ?mode=ro
            uri = self.db_path.as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=15.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 15000;")
            conn.execute("PRAGMA foreign_keys = ON;")
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 15000;")
            conn.execute("PRAGMA foreign_keys = ON;")
            try:
                conn.execute("PRAGMA journal_mode = WAL;")
                conn.execute("PRAGMA synchronous = NORMAL;")
            except sqlite3.OperationalError:
                pass
        holder = _ThreadConnHolder(conn)
        with self._conns_lock:
            self._conn_refs = [r for r in self._conn_refs if r() is not None]
            self._conn_refs.append(weakref.ref(holder))
        return holder

    def _open_state_conn(self) -> _ThreadConnHolder:
        self.state_db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self.state_db_path), timeout=15.0, check_same_thread=False, isolation_level=None
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000;")
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
        except sqlite3.OperationalError:
            pass
        holder = _ThreadConnHolder(conn)
        with self._conns_lock:
            self._state_conn_refs = [r for r in self._state_conn_refs if r() is not None]
            self._state_conn_refs.append(weakref.ref(holder))
        return holder

    @staticmethod
    def _ensure_column(conn: sqlite3.Connection, table: str, column: str, col_def: str) -> None:
        cols = {str(r["name"]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if cols and column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")

    def _ensure_ready(self) -> None:
        if self._initialized:
            return
        with self._init_lock:
            if self._initialized:
                return
            conn = self.conn()
            if not self.readonly:
                row = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='reports'"
                ).fetchone()
                if row is None and self.settings.schema_path.exists():
                    schema_sql = self.settings.schema_path.read_text(encoding="utf-8")
                    with self._write_lock:
                        conn.executescript(schema_sql)
                elif row is not None:
                    # Idempotently apply additive v0.4 tables, columns, and canonical indexes
                    try:
                        with self._write_lock:
                            conn.executescript(_CORPUS_ADDITIVE_TABLES_SQL)
                            self._ensure_column(conn, "techniques", "source_key", "TEXT")
                            self._ensure_column(conn, "tool_receipts", "key_id", "TEXT")
                            self._ensure_column(conn, "tool_receipts", "global_prev_hmac", "TEXT")
                            self._ensure_column(conn, "tool_receipts", "result_summary_sha256", "TEXT")
                            self._ensure_column(conn, "tool_receipts", "seq_no", "INTEGER")
                            for idx_sql in _V3_INDEXES:
                                try:
                                    conn.execute(idx_sql)
                                except sqlite3.OperationalError:
                                    pass
                    except sqlite3.OperationalError:
                        pass
            if self.has_state_db:
                sconn = self.state_conn()
                try:
                    with self._state_write_lock:
                        sconn.executescript(_STATE_SCHEMA_SQL)
                        self._ensure_column(sconn, "tool_receipts", "key_id", "TEXT")
                        self._ensure_column(sconn, "tool_receipts", "global_prev_hmac", "TEXT")
                        self._ensure_column(sconn, "tool_receipts", "result_summary_sha256", "TEXT")
                        self._ensure_column(sconn, "tool_receipts", "seq_no", "INTEGER")
                except sqlite3.OperationalError:
                    pass
            self._initialized = True

    def conn(self) -> sqlite3.Connection:
        holder = getattr(self._local, "holder", None)
        if holder is None or holder._closed:
            holder = self._open_conn()
            self._local.holder = holder
        return holder.conn

    def state_conn(self) -> sqlite3.Connection:
        """Return connection for operational state tables (separate DB when `state_db_path` set)."""
        if not self.has_state_db:
            return self.conn()
        holder = getattr(self._state_local, "holder", None)
        if holder is None or holder._closed:
            holder = self._open_state_conn()
            self._state_local.holder = holder
        return holder.conn

    def close(self) -> None:
        with self._conns_lock:
            for ref in self._conn_refs:
                holder = ref()
                if holder is not None:
                    holder.close()
            self._conn_refs.clear()
            for ref in self._state_conn_refs:
                holder = ref()
                if holder is not None:
                    holder.close()
            self._state_conn_refs.clear()
        if hasattr(self._local, "holder"):
            delattr(self._local, "holder")
        if hasattr(self._state_local, "holder"):
            delattr(self._state_local, "holder")

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def fetchone(self, sql: str, params: Sequence[Any] = ()) -> Optional[sqlite3.Row]:
        target = self.state_conn() if (self.has_state_db and _is_state_only_sql(sql)) else self.conn()
        return target.execute(sql, tuple(params)).fetchone()

    def fetchall(self, sql: str, params: Sequence[Any] = ()) -> List[sqlite3.Row]:
        target = self.state_conn() if (self.has_state_db and _is_state_only_sql(sql)) else self.conn()
        return target.execute(sql, tuple(params)).fetchall()

    def state_fetchone(self, sql: str, params: Sequence[Any] = ()) -> Optional[sqlite3.Row]:
        return self.state_conn().execute(sql, tuple(params)).fetchone()

    def state_fetchall(self, sql: str, params: Sequence[Any] = ()) -> List[sqlite3.Row]:
        return self.state_conn().execute(sql, tuple(params)).fetchall()

    @staticmethod
    def _begin_with_busy_retry(c: sqlite3.Connection, max_attempts: int = 6) -> None:
        for attempt in range(max_attempts):
            try:
                c.execute("BEGIN IMMEDIATE")
                return
            except sqlite3.OperationalError as exc:
                if not _is_busy_error(exc) or attempt >= max_attempts - 1:
                    raise
                delay = min(0.25, 0.015 * (2**attempt)) + random.uniform(0.0, 0.015)
                time.sleep(delay)

    @staticmethod
    def _commit_with_busy_retry(c: sqlite3.Connection, max_attempts: int = 4) -> None:
        for attempt in range(max_attempts):
            try:
                c.execute("COMMIT")
                return
            except sqlite3.OperationalError as exc:
                if not _is_busy_error(exc) or attempt >= max_attempts - 1:
                    raise
                delay = min(0.20, 0.015 * (2**attempt)) + random.uniform(0.0, 0.015)
                time.sleep(delay)

    @contextmanager
    def write_tx(self) -> Iterator[sqlite3.Connection]:
        if self.readonly:
            raise PermissionError("Database is opened in read-only mode")
        with self._write_lock:
            c = self.conn()
            self._begin_with_busy_retry(c)
            try:
                yield c
                self._commit_with_busy_retry(c)
            except BaseException:
                try:
                    c.execute("ROLLBACK")
                except sqlite3.Error as rb_exc:
                    logger.debug("SQLite write_tx ROLLBACK ignored error: %s", rb_exc)
                raise

    @contextmanager
    def state_write_tx(self) -> Iterator[sqlite3.Connection]:
        """Writable transaction for operational tables (writable even when corpus DB is `:ro` if split)."""
        if not self.has_state_db:
            with self.write_tx() as conn:
                yield conn
            return
        if self.state_readonly:
            raise PermissionError("State database is opened in read-only mode")
        with self._state_write_lock:
            c = self.state_conn()
            self._begin_with_busy_retry(c)
            try:
                yield c
                self._commit_with_busy_retry(c)
            except BaseException:
                try:
                    c.execute("ROLLBACK")
                except sqlite3.Error as rb_exc:
                    logger.debug("SQLite write_tx ROLLBACK ignored error: %s", rb_exc)
                raise

    def bump_meta_stamp(self, key: str, conn: Optional[sqlite3.Connection] = None) -> str:
        """Advance a monotonic `meta` cache stamp (`data_at`, `custom_docs_at`, `embeddings_at`)."""
        if self.readonly:
            raise PermissionError("Database is opened in read-only mode")
        with self._stamp_lock:
            self._stamp_seq += 1
            seq = self._stamp_seq
        now = _now_iso()
        val = f"{now}#{seq}"
        if conn is not None:
            conn.execute(
                "INSERT INTO meta(k, v, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at",
                (key, val, now),
            )
            return val
        with self.write_tx() as c:
            c.execute(
                "INSERT INTO meta(k, v, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at",
                (key, val, now),
            )
        return val

    def corpus_version(self) -> str:
        """Ultra-fast (<0.05 ms) corpus+embeddings stamp immune to operational/receipt/custom_doc writes."""
        c = self.conn()
        rows = c.execute(
            "SELECT k, v FROM meta WHERE k IN ('data_at', 'embeddings_at')"
        ).fetchall()
        vals = {str(r[0]): (str(r[1]) if r[1] is not None else "") for r in rows}
        return f"{vals.get('data_at', '')}|{vals.get('embeddings_at', '')}"

    def data_version(self) -> str:
        """Ultra-fast (<0.05 ms) monotonic stamp keyed strictly on corpus, custom_docs, and embeddings.

        Never thrashes RAM caches when operational tables (`tool_receipts`, `agent_sessions`,
        `agent_messages`, `agent_memory`, `engagements`) are written.
        """
        c = self.conn()
        rows = c.execute(
            "SELECT k, v FROM meta WHERE k IN ('data_at', 'custom_docs_at', 'embeddings_at')"
        ).fetchall()
        vals = {str(r[0]): (str(r[1]) if r[1] is not None else "") for r in rows}
        return f"{vals.get('data_at', '')}|{vals.get('custom_docs_at', '')}|{vals.get('embeddings_at', '')}"

    def _classify_untyped(self) -> None:
        if self.readonly:
            return
        cur_sig = taxonomy_signature()
        sig_row = self.fetchone("SELECT v FROM meta WHERE k = 'taxonomy_sig'")
        stored_sig = str(sig_row["v"]) if (sig_row and sig_row["v"] is not None) else ""
        sig_changed = stored_sig != cur_sig

        if sig_changed:
            rows = self.fetchall(
                "SELECT id, title, body FROM reports "
                "WHERE weakness IS NULL AND (weakness_guess IS NULL OR weakness_guess = '')"
            )
        else:
            rows = self.fetchall(
                "SELECT id, title, body FROM reports WHERE weakness IS NULL AND weakness_guess IS NULL"
            )
        if not rows and not sig_changed:
            return
        try:
            now = _now_iso()
            with self.write_tx() as conn:
                if rows:
                    conn.executemany(
                        "UPDATE reports SET weakness_guess = ? WHERE id = ?",
                        [(guess_weakness(r["title"], body=r["body"]), r["id"]) for r in rows],
                    )
                if sig_changed:
                    conn.execute(
                        "INSERT INTO meta(k, v, updated_at) VALUES ('taxonomy_sig', ?, ?) "
                        "ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at",
                        (cur_sig, now),
                    )
        except sqlite3.OperationalError:
            # DB may be busy with concurrent ingest; retry on next read
            pass

    def invalidate_cache(self) -> None:
        with self._graph_lock:
            self._graph_cache = None
            self._dots_cache.clear()
            self._program_matrix_cache = None
            self._cve_matrix_cache = None

    def get_graph(self) -> Dict[str, Any]:
        version = self.corpus_version()
        now = time.time()
        with self._graph_lock:
            if self._graph_cache is not None:
                cached_at, cached_ver, cached_graph = self._graph_cache
                if cached_ver == version and (now - cached_at) < 6 * 3600:
                    return cached_graph

        with self._graph_build_lock:
            version = self.corpus_version()
            now = time.time()
            with self._graph_lock:
                if self._graph_cache is not None:
                    cached_at, cached_ver, cached_graph = self._graph_cache
                    if cached_ver == version and (now - cached_at) < 6 * 3600:
                        return cached_graph
            return self._build_graph_unlocked(version, now)

    def _build_graph_unlocked(self, version: str, now: float) -> Dict[str, Any]:
        self._classify_untyped()
        cur = self.conn().cursor()
        cur.row_factory = None
        # Static internal column SQL macros (WEAK_SQL / PROGRAM_SQL), zero user input
        rows = cur.execute(
            f"SELECT id, title, severity, {WEAK_SQL}, bounty, votes, {PROGRAM_SQL}, "  # nosec B608
            "COALESCE(summary, '') || ' ' || COALESCE(substr(body, 1, 3000), ''), "
            "(body IS NOT NULL) "
            "FROM reports"
        ).fetchall()

        classes: Dict[str, Dict[str, Any]] = {}
        weak_map: Dict[str, Dict[str, Any]] = {}
        dots: Dict[str, List[Tuple[int, int, int]]] = {}
        programs: Dict[str, Dict[str, Any]] = {}
        pairs: Dict[Tuple[str, str], int] = {}
        total_bounty = 0.0
        with_body = 0
        cls_cache: Dict[Optional[str], Any] = {}
        sev_lookup = {s: i for i, s in enumerate(SEVERITIES)}
        other_id = OTHER.id

        for rid_raw, title_raw, sev_raw, weakness, bounty_raw, votes_raw, prog, text_raw, has_body in rows:
            if has_body:
                with_body += 1
            cdef = cls_cache.get(weakness)
            if cdef is None:
                cdef = class_of(weakness)
                cls_cache[weakness] = cdef
            cid = cdef.id
            wname = weakness or UNCLASSIFIED
            c = classes.get(cid)
            if c is None:
                c = {"id": cid, "name": cdef.name, "count": 0, "bounty": 0.0, "weaknesses": []}
                classes[cid] = c
            w = weak_map.get(wname)
            if w is None:
                w = {"name": wname, "count": 0, "bounty": 0.0, "sev": ""}
                weak_map[wname] = w
                dots[wname] = []
                c["weaknesses"].append(w)

            bounty = float(bounty_raw) if bounty_raw else 0.0
            votes = int(votes_raw) if votes_raw else 0
            rid = int(rid_raw)
            sidx = sev_lookup.get(sev_raw.lower().strip(), 0) if sev_raw else 0
            c["count"] += 1
            w["count"] += 1
            c["bounty"] += bounty
            w["bounty"] += bounty
            total_bounty += bounty
            dots[wname].append((votes, rid, sidx))

            if prog:
                p = programs.get(prog)
                if p is None:
                    p = {"count": 0, "bounty": 0.0, "classes": {}, "sev_items": {}}
                    programs[prog] = p
                p["count"] += 1
                p["bounty"] += bounty
                p["classes"][cid] = p["classes"].get(cid, 0) + 1
                sev_list = p["sev_items"].get(cid)
                if sev_list is None:
                    p["sev_items"][cid] = [(votes, rid, sidx)]
                else:
                    sev_list.append((votes, rid, sidx))

            if cid != other_id:
                hay_low = f"{title_raw} {text_raw}".lower()
                for mid in find_mentioned_classes(hay_low, cid):
                    key = (cid, mid) if cid < mid else (mid, cid)
                    pairs[key] = pairs.get(key, 0) + 1

        order_idx = {cid: i for i, cid in enumerate(CLASS_ORDER)}
        class_list = sorted(classes.values(), key=lambda x: order_idx.get(x["id"], 999))
        for c in class_list:
            c["weaknesses"].sort(key=lambda x: x["count"], reverse=True)
            for w in c["weaknesses"]:
                dlist = dots[w["name"]]
                dlist.sort(key=lambda x: (x[0], x[1]), reverse=True)
                w["sev"] = "".join(str(x[2]) for x in dlist)

        links = [
            [a, b, n]
            for (a, b), n in sorted(pairs.items(), key=lambda kv: kv[1], reverse=True)
            if n >= 3
        ][:42]

        logos = {
            r["name"]: r["logo_file"]
            for r in self.fetchall("SELECT name, logo_file FROM programs WHERE logo_file IS NOT NULL")
        }
        top_programs: List[Dict[str, Any]] = []
        for name, p in sorted(programs.items(), key=lambda kv: (-kv[1]["count"], kv[0])):
            by_cls_pairs: List[List[Any]] = []
            for cid, items in sorted(p["sev_items"].items(), key=lambda kv: len(kv[1]), reverse=True):
                items.sort(key=lambda x: (x[0], x[1]), reverse=True)
                by_cls_pairs.append([cid, "".join(str(x[2]) for x in items)])
            top_programs.append(
                {
                    "name": name,
                    "count": p["count"],
                    "bounty": p["bounty"],
                    "logo": logos.get(name),
                    "classes": [[k, v] for k, v in sorted(p["classes"].items(), key=lambda kv: kv[1], reverse=True)[:6]],
                    "byClass": by_cls_pairs,
                }
            )

        year_map: Dict[int, Dict[str, Any]] = {}
        for r in self.fetchall(
            "SELECT year, month, band, COUNT(*) AS n FROM cve_map GROUP BY year, month, band ORDER BY year"
        ):
            yr = int(r["year"])
            if yr not in year_map:
                year_map[yr] = {"year": yr, "months": [[0, 0, 0, 0, 0] for _ in range(13)]}
            mo = int(r["month"])
            bd = int(r["band"])
            if 0 <= mo < 13 and 0 <= bd < 5:
                year_map[yr]["months"][mo][bd] = int(r["n"])
        cve_years = list(year_map.values())

        surfaces: List[Dict[str, Any]] = []
        for r in self.fetchall(
            "SELECT COALESCE(p.name, "
            "(SELECT r2.program_name FROM reports r2 WHERE lower(r2.program) = lower(a.handle) "
            "AND r2.program_name IS NOT NULL LIMIT 1)) AS program, a.total, a.branches "
            "FROM program_assets a "
            "LEFT JOIN programs p ON lower(p.handle) = lower(a.handle) "
            "ORDER BY a.total DESC"
        ):
            if not r["program"]:
                continue
            try:
                branches = json.loads(r["branches"])[:12]
                surfaces.append({"program": r["program"], "total": int(r["total"]), "branches": branches})
            except Exception:
                continue

        cve_ring = [
            {"id": r["id"], "name": r["name"]}
            for r in self.fetchall(
                "SELECT id, name FROM cves WHERE kev = 1 AND template IS NOT NULL "
                "ORDER BY kev_added DESC, epss DESC LIMIT 26"
            )
        ]

        graph: Dict[str, Any] = {
            "stamp": int(now * 1000),
            "cveYears": cve_years,
            "cveRing": cve_ring,
            "surfaces": surfaces,
            "total": len(rows),
            "withBody": with_body,
            "programs": len(programs),
            "weaknessCount": len(weak_map),
            "totalBounty": total_bounty,
            "classes": class_list,
            "links": links,
            "topPrograms": top_programs,
        }
        with self._graph_lock:
            self._graph_cache = (now, version, graph)
            self._dots_cache.clear()
        return graph

    def get_leaves(self, names: Sequence[str]) -> List[List[Any]]:
        real = [n for n in names if n and n != UNCLASSIFIED][:200]
        parts: List[str] = []
        if real:
            parts.append(f"{WEAK_SQL} IN ({','.join('?' for _ in real)})")
        if UNCLASSIFIED in names:
            parts.append(f"{WEAK_SQL} IS NULL")
        if not parts:
            return []
        rows = self.fetchall(
            f"SELECT id, title, severity, bounty, votes, {PROGRAM_SQL} AS program "
            f"FROM reports WHERE {' OR '.join(parts)} ORDER BY votes DESC, id DESC",
            tuple(real),
        )
        return [
            [
                int(r["id"]),
                r["title"][:94] + "…" if len(r["title"]) > 96 else r["title"],
                sev_index(r["severity"]),
                float(r["bounty"] or 0),
                int(r["votes"] or 0),
                r["program"] or "",
            ]
            for r in rows
        ]

    def get_program_leaves(self, program: str, cls: str) -> List[List[Any]]:
        rows = self.fetchall(
            f"SELECT id, title, severity, bounty, votes, {WEAK_SQL} AS weakness "
            f"FROM reports WHERE {PROGRAM_SQL} = ? ORDER BY votes DESC, id DESC",
            (program,),
        )
        out: List[List[Any]] = []
        for r in rows:
            if class_of(r["weakness"]).id != cls:
                continue
            title = r["title"]
            out.append([
                int(r["id"]),
                title[:94] + "…" if len(title) > 96 else title,
                sev_index(r["severity"]),
                float(r["bounty"] or 0),
                int(r["votes"] or 0),
                program,
            ])
        return out

    def get_program_dots(self, program: str) -> Dict[str, List[int]]:
        g = self.get_graph()
        if not any(p["name"] == program for p in g["topPrograms"]):
            return {}
        with self._graph_lock:
            cached = self._dots_cache.get(program)
            if cached is not None:
                self._dots_cache.move_to_end(program)
                return cached
        rows = self.fetchall(f"SELECT {WEAK_SQL} AS w, {PROGRAM_SQL} AS p FROM reports ORDER BY votes DESC, id DESC")
        seen: Dict[str, int] = {}
        out: Dict[str, List[int]] = {}
        for r in rows:
            w = r["w"] or UNCLASSIFIED
            idx = seen.get(w, 0)
            seen[w] = idx + 1
            if r["p"] == program:
                out.setdefault(w, []).append(idx)
        with self._graph_lock:
            if len(self._dots_cache) >= 200:
                self._dots_cache.popitem(last=False)
            self._dots_cache[program] = out
        return out

    def get_attack_chains(self, limit: int = 60) -> Dict[str, Any]:
        """Cross-class co-occurrence links + fix-regression bypass chains + duplicate clusters."""
        lim = min(max(int(limit or 60), 1), 200)
        g = self.get_graph()
        class_names = {c["id"]: c["name"] for c in g["classes"]}
        class_links = [
            {
                "source": a,
                "source_name": class_names.get(a, a),
                "target": b,
                "target_name": class_names.get(b, b),
                "count": int(n),
            }
            for a, b, n in g["links"]
        ]

        # Fix-regression / bypass chains via report_refs
        ref_rows = self.fetchall(
            f"""
            SELECT x.report_id AS from_id, r1.title AS from_title, {PROGRAM_SQL.replace('program_name', 'r1.program_name').replace(', program', ', r1.program')} AS from_program,
                   r1.severity AS from_severity, COALESCE(r1.weakness, NULLIF(r1.weakness_guess, '')) AS from_weakness,
                   r1.votes AS from_votes, r1.bounty AS from_bounty,
                   x.ref_id AS to_id, r2.title AS to_title, {PROGRAM_SQL.replace('program_name', 'r2.program_name').replace(', program', ', r2.program')} AS to_program,
                   r2.severity AS to_severity, COALESCE(r2.weakness, NULLIF(r2.weakness_guess, '')) AS to_weakness,
                   r2.votes AS to_votes, r2.bounty AS to_bounty
            FROM report_refs x
            JOIN reports r1 ON r1.id = x.report_id
            JOIN reports r2 ON r2.id = x.ref_id
            WHERE x.report_id != x.ref_id
            ORDER BY (r1.votes + r2.votes) DESC, x.report_id DESC
            LIMIT ?
            """,
            (lim,),
        )
        bypass_chains = [
            {
                "from_id": int(r["from_id"]),
                "from_title": r["from_title"],
                "from_program": r["from_program"],
                "from_class": class_of(r["from_weakness"]).id,
                "from_severity": r["from_severity"],
                "from_votes": int(r["from_votes"] or 0),
                "from_bounty": r["from_bounty"],
                "to_id": int(r["to_id"]),
                "to_title": r["to_title"],
                "to_program": r["to_program"],
                "to_class": class_of(r["to_weakness"]).id,
                "to_severity": r["to_severity"],
                "to_votes": int(r["to_votes"] or 0),
                "to_bounty": r["to_bounty"],
                "relation": "bypasses_or_references",
            }
            for r in ref_rows
        ]

        # Duplicate clusters via original_report_id
        dup_rows = self.fetchall(
            """
            SELECT d.id AS dup_id, d.title AS dup_title, COALESCE(d.program_name, d.program) AS program,
                   d.original_report_id AS parent_id, p.title AS parent_title,
                   COALESCE(p.weakness, NULLIF(p.weakness_guess, '')) AS parent_weakness,
                   p.severity AS parent_severity, p.bounty AS parent_bounty
            FROM reports d
            LEFT JOIN reports p ON p.id = d.original_report_id
            WHERE d.original_report_id IS NOT NULL
            ORDER BY COALESCE(p.votes, d.votes) DESC, d.id DESC
            LIMIT ?
            """,
            (lim,),
        )
        clusters: Dict[int, Dict[str, Any]] = {}
        for r in dup_rows:
            pid = int(r["parent_id"])
            c = clusters.get(pid)
            if c is None:
                c = {
                    "original_id": pid,
                    "original_title": r["parent_title"],
                    "program": r["program"],
                    "vuln_class": class_of(r["parent_weakness"]).id if r["parent_weakness"] else None,
                    "severity": r["parent_severity"],
                    "bounty_usd": r["parent_bounty"],
                    "duplicates": [],
                }
                clusters[pid] = c
            c["duplicates"].append({"id": int(r["dup_id"]), "title": r["dup_title"]})

        total_refs = int(self.fetchone("SELECT COUNT(*) AS n FROM report_refs")["n"])
        total_dups = int(
            self.fetchone("SELECT COUNT(*) AS n FROM reports WHERE original_report_id IS NOT NULL")["n"]
        )
        return {
            "class_links": class_links,
            "bypass_chains": bypass_chains,
            "duplicate_clusters": list(clusters.values()),
            "summary": {
                "class_link_count": len(class_links),
                "bypass_ref_edges": total_refs,
                "duplicate_edges": total_dups,
            },
        }

    def defence_counts(self) -> Dict[str, int]:
        rows = self.fetchall("SELECT tag, COUNT(*) AS n FROM report_tags GROUP BY tag")
        return {r["tag"]: int(r["n"]) for r in rows}

    def reports_by_defence(self, tag: str, limit: int = 100) -> List[Dict[str, Any]]:
        lim = min(max(int(limit or 100), 1), 250)
        rows = self.fetchall(
            f"SELECT id, title, {PROGRAM_SQL} AS program, severity, {WEAK_SQL} AS weakness, bounty, votes "
            "FROM reports WHERE id IN (SELECT report_id FROM report_tags WHERE tag = ?) "
            "ORDER BY votes DESC, id DESC LIMIT ?",
            (tag, lim),
        )
        return [dict(r) for r in rows]

    def technique_sources(self) -> List[Dict[str, Any]]:
        rows = self.fetchall(
            "SELECT source, COUNT(*) AS entries, COUNT(DISTINCT topic) AS topics "
            "FROM techniques GROUP BY source ORDER BY entries DESC, source ASC"
        )
        return [
            {"source": r["source"], "entries": int(r["entries"]), "topics": int(r["topics"])}
            for r in rows
        ]

    def technique_topics(self, source: Optional[str] = None) -> List[Dict[str, Any]]:
        if source and source.strip():
            rows = self.fetchall(
                "SELECT topic, class_id, MIN(source) AS source, COUNT(*) AS n "
                "FROM techniques WHERE lower(source) = lower(?) GROUP BY topic ORDER BY topic",
                (source.strip(),),
            )
        else:
            rows = self.fetchall(
                "SELECT topic, class_id, MIN(source) AS source, COUNT(*) AS n "
                "FROM techniques GROUP BY topic ORDER BY topic"
            )
        return [dict(r) for r in rows]

    def techniques_of(self, topic: str, source: Optional[str] = None) -> List[Dict[str, Any]]:
        if source and source.strip():
            rows = self.fetchall(
                "SELECT id, source, topic, class_id, path, text, url FROM techniques "
                "WHERE topic = ? AND lower(source) = lower(?) ORDER BY id",
                (topic, source.strip()),
            )
        else:
            rows = self.fetchall(
                "SELECT id, source, topic, class_id, path, text, url FROM techniques WHERE topic = ? ORDER BY id",
                (topic,),
            )
        return [dict(r) for r in rows]

    def search_techniques(
        self,
        words: Sequence[str],
        *,
        topic: Optional[str] = None,
        class_id: Optional[str] = None,
        source: Optional[str] = None,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        where: List[str] = []
        args: List[Any] = []
        if source and source.strip():
            where.append("lower(t.source) = lower(?)")
            args.append(source.strip())
        if topic:
            where.append("t.topic = ?")
            args.append(topic)
        elif class_id:
            where.append("t.class_id = ?")
            args.append(class_id)
        if not words:
            w_sql = ("WHERE " + " AND ".join(where)) if where else ""
            rows = self.fetchall(
                f"SELECT id, source, topic, class_id, path, text, url FROM techniques t {w_sql} ORDER BY id LIMIT ?",
                tuple(args + [limit]),
            )
            return [dict(r) for r in rows]
        match_expr = " OR ".join(f'"{w.replace(chr(34), "")}"' for w in words if w.replace('"', ""))
        if not match_expr:
            return []
        w_extra = ("AND " + " AND ".join(where)) if where else ""
        try:
            rows = self.fetchall(
                "SELECT t.id, t.source, t.topic, t.class_id, t.path, t.text, t.url "
                "FROM techniques_fts JOIN techniques t ON t.id = techniques_fts.rowid "
                f"WHERE techniques_fts MATCH ? {w_extra} "
                "ORDER BY bm25(techniques_fts, 3.0, 6.0, 1.0) LIMIT ?",
                tuple([match_expr] + args + [limit]),
            )
            return [dict(r) for r in rows]
        except sqlite3.OperationalError:
            return []

    def list_reports(
        self,
        *,
        q: Optional[str] = None,
        weakness: Optional[str] = None,
        cls: Optional[str] = None,
        program: Optional[str] = None,
        status: Optional[str] = None,
        min_severity: Optional[str] = None,
        min_bounty: Optional[float] = None,
        in_writeups: bool = False,
        sort: Optional[str] = None,
        offset: int = 0,
        limit: int = 30,
    ) -> Dict[str, Any]:
        where: List[str] = []
        args: List[Any] = []

        def _weakness_in(names: Sequence[Optional[str]]) -> None:
            real = [n for n in names if n and n != UNCLASSIFIED]
            parts: List[str] = []
            if real:
                parts.append(f"{WEAK_SQL} IN ({','.join('?' for _ in real)})")
                args.extend(real)
            if any(not n or n == UNCLASSIFIED for n in names):
                parts.append(f"{WEAK_SQL} IS NULL")
            where.append(f"({' OR '.join(parts)})" if parts else "0")

        match = fts_query(q, in_writeups) if q else None
        join = FTS_JOIN if match else ""
        if match:
            args.append(match)
        if weakness:
            _weakness_in(weakness.split("|"))
        if program:
            where.append(f"({PROGRAM_SQL} = ? OR lower(program) = lower(?))")
            args.extend([program, program])
        if status:
            sub = next((x[2] for x in STATUSES if x[0] == status.lower() or x[2] == status.lower()), None)
            if sub:
                where.append("substate = ?")
                args.append(sub)
        if min_severity:
            s_low = min_severity.lower().strip()
            if s_low in SEVERITIES:
                idx = SEVERITIES.index(s_low)
                allowed = SEVERITIES[idx:]
                where.append(f"severity IN ({','.join('?' for _ in allowed)})")
                args.extend(allowed)
        if min_bounty is not None and min_bounty > 0:
            where.append("bounty >= ?")
            args.append(float(min_bounty))
        if cls:
            all_w = [r["w"] for r in self.fetchall(f"SELECT DISTINCT {WEAK_SQL} AS w FROM reports")]
            _weakness_in([n for n in all_w if class_of(n).id == cls.upper()])

        order = (
            "bounty DESC NULLS LAST, votes DESC"
            if sort == "bounty"
            else "id DESC"
            if sort == "new"
            else "rank, votes DESC"
            if (match and not sort) or (match and sort == "relevance")
            else "votes DESC, id DESC"
        )
        w_sql = ("WHERE " + " AND ".join(where)) if where else ""
        lim = min(max(int(limit) if limit is not None else 30, 1), 100)
        off = min(max(int(offset) if offset is not None else 0, 0), 10_000_000)
        try:
            total = int(self.fetchone(f"SELECT COUNT(*) AS n FROM reports {join} {w_sql}", tuple(args))["n"])
            rows = self.fetchall(
                f"SELECT id, title, {PROGRAM_SQL} AS program, severity, {WEAK_SQL} AS weakness, "
                f"bounty, votes, reporter, disclosed_at, substate, cvss_score, cwe_id, (body IS NOT NULL) AS has_writeup "
                f"FROM reports {join} {w_sql} ORDER BY {order} LIMIT ? OFFSET ?",
                tuple(args + [lim, off]),
            )
        except sqlite3.OperationalError:
            return {"total": 0, "rows": []}
        return {"total": total, "rows": [dict(r) for r in rows]}

    def get_program_matrix(self, limit: int = 120) -> Dict[str, Any]:
        """Return top programs with bounty/severity/write-up/subdomain stats for the Program Treemap."""
        lim = min(max(int(limit) if limit is not None else 120, 1), 500)
        version = self.corpus_version()
        with self._graph_lock:
            cached = self._program_matrix_cache
        if cached is not None and cached[0] == version:
            all_progs = cached[1]
        else:
            with self._prog_matrix_build_lock:
                version = self.corpus_version()
                with self._graph_lock:
                    cached = self._program_matrix_cache
                if cached is not None and cached[0] == version:
                    all_progs = cached[1]
                else:
                    all_progs = self._build_program_matrix_unlocked(version)

        return {
            "total_programs": len(all_progs),
            "limit": lim,
            "severities": list(SEVERITIES),
            "programs": all_progs[:lim],
        }

    def _build_program_matrix_unlocked(self, version: str) -> List[Dict[str, Any]]:
        self._classify_untyped()
        logos = {
            r["name"]: (r["handle"], r["logo_file"])
            for r in self.fetchall("SELECT name, handle, logo_file FROM programs")
        }
        sub_counts = {
            str(r["handle"]).lower(): int(r["total"] or 0)
            for r in self.fetchall("SELECT handle, total FROM program_assets")
        }
        rows = self.fetchall(
            f"SELECT {PROGRAM_SQL} AS pname, program AS handle, severity, {WEAK_SQL} AS weakness, "
            "bounty, substate, (body IS NOT NULL AND length(body) > 0) AS has_body "
            "FROM reports"
        )
        agg: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            pname = r["pname"]
            if not pname:
                continue
            entry = agg.get(pname)
            if entry is None:
                p_handle, p_logo = logos.get(pname, (None, None))
                h = (r["handle"] or p_handle or "").strip().lower() or None
                entry = {
                    "name": pname,
                    "handle": h,
                    "reports": 0,
                    "full_writeups": 0,
                    "total_bounty": 0.0,
                    "bounties": [],
                    "max_bounty": 0.0,
                    "valid_n": 0,
                    "known_substate_n": 0,
                    "classes": {},
                    "sev_counts": [0, 0, 0, 0, 0],
                    "logo_file": p_logo,
                }
                agg[pname] = entry
            elif not entry["handle"] and r["handle"]:
                entry["handle"] = str(r["handle"]).strip().lower()

            entry["reports"] += 1
            if r["has_body"]:
                entry["full_writeups"] += 1
            b = float(r["bounty"] or 0.0)
            if b > 0:
                entry["total_bounty"] += b
                entry["bounties"].append(b)
                if b > entry["max_bounty"]:
                    entry["max_bounty"] = b
            sub = r["substate"]
            if sub:
                entry["known_substate_n"] += 1
                if sub == "resolved":
                    entry["valid_n"] += 1
            cid = class_of(r["weakness"]).id
            entry["classes"][cid] = entry["classes"].get(cid, 0) + 1
            sidx = sev_index(r["severity"])
            entry["sev_counts"][sidx] += 1

        all_progs: List[Dict[str, Any]] = []
        for pname, e in agg.items():
            b_sorted = sorted(e["bounties"])
            if b_sorted:
                mid = len(b_sorted) // 2
                med = (
                    b_sorted[mid]
                    if len(b_sorted) % 2 == 1
                    else (b_sorted[mid - 1] + b_sorted[mid]) / 2.0
                )
            else:
                med = 0.0
            valid_rate = (
                round(100.0 * e["valid_n"] / e["known_substate_n"], 1)
                if e["known_substate_n"] > 0
                else 0.0
            )
            cls_sorted = sorted(e["classes"].items(), key=lambda kv: (-kv[1], kv[0]))
            top_cls_id = cls_sorted[0][0] if cls_sorted else OTHER.id
            handle_low = (e["handle"] or "").lower()
            all_progs.append(
                {
                    "name": pname,
                    "handle": e["handle"],
                    "reports": e["reports"],
                    "full_writeups": e["full_writeups"],
                    "total_bounty": round(e["total_bounty"], 2),
                    "median_bounty": round(med, 2),
                    "max_bounty": round(e["max_bounty"], 2),
                    "valid_rate": valid_rate,
                    "top_class": top_cls_id,
                    "classes": [[k, v] for k, v in cls_sorted[:6]],
                    "sev_counts": e["sev_counts"],
                    "subdomains": sub_counts.get(handle_low, 0),
                    "logo_file": e["logo_file"],
                }
            )
        all_progs.sort(key=lambda x: (-x["reports"], -x["total_bounty"], x["name"]))
        with self._graph_lock:
            self._program_matrix_cache = (version, all_progs)
        return all_progs

    def get_program_detail(self, handle_or_name: str, *, top_reports_limit: int = 12) -> Optional[Dict[str, Any]]:
        """Lightweight single-program lookup matching either `handle` or display `name`."""
        key = (handle_or_name or "").replace("\x00", "").strip()
        if not key:
            return None
        lim = min(max(int(top_reports_limit or 12), 1), 100)

        prog_row = self.fetchone(
            "SELECT name, handle, logo_file FROM programs "
            "WHERE lower(handle) = lower(?) OR lower(name) = lower(?) LIMIT 1",
            (key, key),
        )
        canonical_name = str(prog_row["name"]) if prog_row else None
        canonical_handle = (
            str(prog_row["handle"]).strip().lower()
            if (prog_row and prog_row["handle"])
            else None
        )
        logo_file = prog_row["logo_file"] if prog_row else None

        # Fast indexed lookup via `reports_handle` (lower(program)) + `reports_program` (exact canonical name)
        indexed_conds: List[str] = ["lower(program) = lower(?)"]
        indexed_vals: List[Any] = [canonical_handle or key]
        if canonical_name:
            indexed_conds.append(f"{PROGRAM_SQL} = ?")
            indexed_vals.append(canonical_name)
        elif key:
            indexed_conds.append(f"{PROGRAM_SQL} = ?")
            indexed_vals.append(key)

        rows = self.fetchall(
            f"SELECT id, title, {PROGRAM_SQL} AS pname, program AS handle, severity, "
            f"{WEAK_SQL} AS weakness, bounty, votes, substate, disclosed_at, "
            "(body IS NOT NULL AND length(body) > 0) AS has_body "
            f"FROM reports WHERE {' OR '.join(indexed_conds)} ORDER BY votes DESC, id DESC",
            tuple(indexed_vals),
        )
        if not rows:
            # Rare fallback: case-insensitive display name not present in `programs` table
            rows = self.fetchall(
                f"SELECT id, title, {PROGRAM_SQL} AS pname, program AS handle, severity, "
                f"{WEAK_SQL} AS weakness, bounty, votes, substate, disclosed_at, "
                "(body IS NOT NULL AND length(body) > 0) AS has_body "
                f"FROM reports WHERE lower({PROGRAM_SQL}) = lower(?) ORDER BY votes DESC, id DESC",
                (key,),
            )
        if not rows and prog_row is None:
            return None

        pname = canonical_name or (str(rows[0]["pname"]) if rows else key)
        handle = canonical_handle
        total_bounty = 0.0
        bounties: List[float] = []
        max_bounty = 0.0
        full_writeups = 0
        valid_n = 0
        known_substate_n = 0
        classes: Dict[str, int] = {}
        sev_counts = [0, 0, 0, 0, 0]

        for r in rows:
            if not handle and r["handle"]:
                handle = str(r["handle"]).strip().lower()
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
            cid = class_of(r["weakness"]).id
            classes[cid] = classes.get(cid, 0) + 1
            sev_counts[sev_index(r["severity"])] += 1

        if logo_file is None and pname:
            lrow = self.fetchone(
                "SELECT handle, logo_file FROM programs WHERE lower(name) = lower(?) LIMIT 1",
                (pname,),
            )
            if lrow:
                logo_file = lrow["logo_file"]
                if not handle and lrow["handle"]:
                    handle = str(lrow["handle"]).strip().lower()

        b_sorted = sorted(bounties)
        if b_sorted:
            mid = len(b_sorted) // 2
            med = b_sorted[mid] if len(b_sorted) % 2 == 1 else (b_sorted[mid - 1] + b_sorted[mid]) / 2.0
        else:
            med = 0.0
        valid_rate = round(100.0 * valid_n / known_substate_n, 1) if known_substate_n > 0 else 0.0
        cls_sorted = sorted(classes.items(), key=lambda kv: (-kv[1], kv[0]))
        top_cls_id = cls_sorted[0][0] if cls_sorted else OTHER.id

        sub_count = 0
        surface: Optional[Dict[str, Any]] = None
        if handle:
            arow = self.fetchone(
                "SELECT handle, total, roots, branches, source, source_updated FROM program_assets WHERE lower(handle) = lower(?)",
                (handle,),
            )
            if arow:
                sub_count = int(arow["total"] or 0)
                try:
                    surface = {
                        "handle": arow["handle"],
                        "total": sub_count,
                        "roots": json.loads(arow["roots"] or "[]")[:20],
                        "branches": json.loads(arow["branches"] or "[]")[:20],
                        "source": arow["source"],
                        "source_updated": arow["source_updated"],
                    }
                except Exception:
                    surface = {"handle": arow["handle"], "total": sub_count}

        top_reports = [
            {
                "id": int(r["id"]),
                "title": r["title"],
                "severity": r["severity"] if r["severity"] != "none" else None,
                "weakness": r["weakness"],
                "class_id": class_of(r["weakness"]).id,
                "bounty_usd": float(r["bounty"]) if r["bounty"] else None,
                "votes": int(r["votes"] or 0),
                "status": status_label(r["substate"]),
                "disclosed_at": r["disclosed_at"],
                "has_writeup": bool(r["has_body"]),
            }
            for r in rows[:lim]
        ]

        return {
            "name": pname,
            "handle": handle,
            "logo_file": logo_file,
            "reports": len(rows),
            "full_writeups": full_writeups,
            "total_bounty": round(total_bounty, 2),
            "median_bounty": round(med, 2),
            "max_bounty": round(max_bounty, 2),
            "valid_rate": valid_rate,
            "top_class": top_cls_id,
            "classes": [[k, v] for k, v in cls_sorted[:10]],
            "sev_counts": sev_counts,
            "severities": list(SEVERITIES),
            "subdomains": sub_count,
            "surface": surface,
            "top_reports": top_reports,
        }

    def get_cve_matrix(self, limit: int = 6000) -> Dict[str, Any]:
        """Return compact CVE points `[id, year, epss, cvss, kev, has_check, sev_idx, product, name_short]`."""
        lim = min(max(int(limit) if limit is not None else 6000, 1), 20_000)
        version = self.corpus_version()
        with self._graph_lock:
            cached = self._cve_matrix_cache
        if cached is not None and cached[0] == version:
            base = cached[1]
        else:
            with self._cve_matrix_build_lock:
                version = self.corpus_version()
                with self._graph_lock:
                    cached = self._cve_matrix_cache
                if cached is not None and cached[0] == version:
                    base = cached[1]
                else:
                    base = self._build_cve_matrix_unlocked(version)

        sliced = base["points"][:lim]
        return {
            "total": base["total"],
            "returned": len(sliced),
            "kev_count": base["kev_count"],
            "with_check_count": base["with_check_count"],
            "year_min": base["year_min"],
            "year_max": base["year_max"],
            "fields": base["fields"],
            "severities": base["severities"],
            "points": sliced,
        }

    def _build_cve_matrix_unlocked(self, version: str) -> Dict[str, Any]:
        rows = self.fetchall(
            "SELECT c.id, c.name, c.severity, c.vendor, c.product, c.cvss, c.epss, c.kev, "
            "(c.template IS NOT NULL) AS has_check, m.year AS map_year "
            "FROM cves c LEFT JOIN cve_map m ON m.id = c.id "
            "ORDER BY c.kev DESC, (c.template IS NOT NULL) DESC, c.epss DESC NULLS LAST, c.cvss DESC NULLS LAST, c.id DESC"
        )
        pts: List[List[Any]] = []
        kev_n = 0
        chk_n = 0
        yr_min = 9999
        yr_max = 0
        for r in rows:
            cid = str(r["id"])
            yr = int(r["map_year"]) if r["map_year"] else 0
            if yr == 0 and len(cid) >= 8 and cid[:4].upper() == "CVE-":
                try:
                    yr = int(cid[4:8])
                except ValueError:
                    yr = 0
            if yr > 0:
                if yr < yr_min:
                    yr_min = yr
                if yr > yr_max:
                    yr_max = yr
            epss_val = round(float(r["epss"]), 5) if r["epss"] is not None else 0.0
            cvss_val = round(float(r["cvss"]), 1) if r["cvss"] is not None else None
            kev_flag = 1 if r["kev"] else 0
            chk_flag = 1 if r["has_check"] else 0
            if kev_flag:
                kev_n += 1
            if chk_flag:
                chk_n += 1
            sidx = sev_index(r["severity"])
            prod = " / ".join(p for p in (r["vendor"], r["product"]) if p)[:40]
            name = (r["name"] or cid).strip()
            name_short = (name[:70] + "...") if len(name) > 72 else name
            pts.append([cid, yr, epss_val, cvss_val, kev_flag, chk_flag, sidx, prod, name_short])

        base = {
            "total": len(pts),
            "kev_count": kev_n,
            "with_check_count": chk_n,
            "year_min": yr_min if yr_min < 9999 else 2000,
            "year_max": yr_max if yr_max > 0 else 2026,
            "fields": ["id", "year", "epss", "cvss", "kev", "has_check", "sev_idx", "product", "name_short"],
            "severities": list(SEVERITIES),
            "points": pts,
        }
        with self._graph_lock:
            self._cve_matrix_cache = (version, base)
        return base

    def get_report(self, report_id: int) -> Optional[Dict[str, Any]]:
        """Return one report strictly offline from SQLite (zero remote requests)."""
        row = self.fetchone(
            """
            SELECT r.id, r.title, r.program, r.program_name, r.severity, r.weakness, r.weakness_guess,
                   r.cve_ids, r.bounty, r.votes, r.reporter, r.substate, r.asset_type, r.asset,
                   r.disclosed_at, r.submitted_at, r.summary, r.body, r.detail_at, r.detail_status,
                   r.cvss_score, r.cvss_vector, r.cwe_id, r.h1_weakness_id, r.bounty_amount,
                   r.has_bounty, r.original_report_id, r.visibility, r.activities_count,
                   r.attachments_count, r.raw_json_sha256, r.updated_at,
                   (SELECT logo_file FROM programs p WHERE p.name = COALESCE(r.program_name, r.program) LIMIT 1) AS logo
            FROM reports r WHERE r.id = ?
            """,
            (int(report_id),),
        )
        if not row:
            return None
        d = dict(row)
        d["tags"] = [
            r["tag"] for r in self.fetchall("SELECT tag FROM report_tags WHERE report_id = ?", (int(report_id),))
        ]
        d["bypasses_earlier"] = [
            dict(r)
            for r in self.fetchall(
                "SELECT r.id, r.title, COALESCE(r.program_name, r.program) AS program, r.severity "
                "FROM report_refs x JOIN reports r ON r.id = x.ref_id WHERE x.report_id = ?",
                (int(report_id),),
            )
        ]
        d["later_bypassed_by"] = [
            dict(r)
            for r in self.fetchall(
                "SELECT r.id, r.title, COALESCE(r.program_name, r.program) AS program, r.severity "
                "FROM report_refs x JOIN reports r ON r.id = x.report_id WHERE x.ref_id = ?",
                (int(report_id),),
            )
        ]
        d["duplicates"] = [
            dict(r)
            for r in self.fetchall(
                "SELECT id, title, severity, votes FROM reports WHERE original_report_id = ? ORDER BY votes DESC LIMIT 20",
                (int(report_id),),
            )
        ]
        if d.get("original_report_id"):
            orig = self.fetchone(
                "SELECT id, title, severity, bounty, votes FROM reports WHERE id = ?",
                (int(d["original_report_id"]),),
            )
            d["original_report"] = dict(orig) if orig else None
        else:
            d["original_report"] = None
        return d

    def related_reports(self, report: Dict[str, Any], limit: int = 6) -> List[Dict[str, Any]]:
        eff_weak = report.get("weakness") or report.get("weakness_guess") or None
        rows = self.fetchall(
            f"SELECT id, title, {PROGRAM_SQL} AS program, severity, bounty, votes "
            f"FROM reports WHERE {WEAK_SQL} IS ? AND id != ? ORDER BY votes DESC LIMIT ?",
            (eff_weak, int(report["id"]), limit),
        )
        return [dict(r) for r in rows]

    def exact_technique_rows(self, kind: str, ident: str, limit: int = 5) -> List[Dict[str, Any]]:
        """Fast exact lookup on `techniques` for MITRE ATT&CK, CWE, CAPEC, OWASP-WSTG, Exploit-DB IDs."""
        lim = max(1, min(int(limit), 20))
        if kind == "cwe":
            rows = self.fetchall(
                "SELECT id, source, topic, class_id, path, substr(text, 1, 480) AS snippet, url "
                "FROM techniques WHERE source = 'MITRE-CWE' AND path LIKE ? ESCAPE '\\' ORDER BY id LIMIT ?",
                (f"{ident}:%", lim),
            )
            return [dict(r) for r in rows]
        if kind == "attack":
            rows = self.fetchall(
                "SELECT id, source, topic, class_id, path, substr(text, 1, 480) AS snippet, url "
                "FROM techniques WHERE source = 'MITRE-ATTACK' AND path LIKE ? ESCAPE '\\' ORDER BY id LIMIT ?",
                (f"{ident}:%", lim),
            )
            return [dict(r) for r in rows]
        if kind == "capec":
            rows = self.fetchall(
                "SELECT id, source, topic, class_id, path, substr(text, 1, 480) AS snippet, url "
                "FROM techniques WHERE source = 'MITRE-CAPEC' AND path LIKE ? ESCAPE '\\' ORDER BY id LIMIT ?",
                (f"{ident}:%", lim),
            )
            return [dict(r) for r in rows]
        if kind in ("edb", "exploitdb"):
            rows = self.fetchall(
                "SELECT id, source, topic, class_id, path, substr(text, 1, 480) AS snippet, url "
                "FROM techniques WHERE source = 'Exploit-DB' AND path LIKE ? ESCAPE '\\' ORDER BY id LIMIT ?",
                (f"{ident}:%", lim),
            )
            return [dict(r) for r in rows]
        if kind == "sigma":
            clean_id = (ident or "").strip()
            if clean_id.isdigit():
                rows = self.fetchall(
                    "SELECT id, source, topic, class_id, path, substr(text, 1, 480) AS snippet, url "
                    "FROM techniques WHERE id = ? AND source = 'SigmaHQ' LIMIT ?",
                    (int(clean_id), lim),
                )
                return [dict(r) for r in rows]
            pat = escape_like(clean_id)
            rows = self.fetchall(
                "SELECT id, source, topic, class_id, path, substr(text, 1, 480) AS snippet, url "
                "FROM techniques WHERE source = 'SigmaHQ' "
                "AND (path LIKE ? ESCAPE '\\' OR text LIKE ? ESCAPE '\\') ORDER BY id LIMIT ?",
                (pat, pat, lim),
            )
            return [dict(r) for r in rows]
        if kind == "wstg":
            pat = escape_like(ident)
            rows = self.fetchall(
                "SELECT id, source, topic, class_id, path, substr(text, 1, 480) AS snippet, url "
                "FROM techniques WHERE source = 'OWASP-WSTG' "
                "AND (path LIKE ? ESCAPE '\\' OR text LIKE ? ESCAPE '\\') ORDER BY id LIMIT ?",
                (pat, pat, lim),
            )
            if rows:
                return [dict(r) for r in rows]
            mapped = WSTG_ID_MAP.get(ident)
            if mapped:
                m_topic, m_prefix = mapped
                rows = self.fetchall(
                    "SELECT id, source, topic, class_id, path, substr(text, 1, 480) AS snippet, url "
                    "FROM techniques WHERE source = 'OWASP-WSTG' AND topic = ? AND path LIKE ? ESCAPE '\\' "
                    "ORDER BY id LIMIT ?",
                    (m_topic, escape_like(m_prefix), lim),
                )
                if rows:
                    return [{**dict(r), "_exact_alias_id": ident} for r in rows]
            parts = ident.split("-")
            if len(parts) == 3 and parts[1] in WSTG_CATEGORY_TOPIC:
                m_topic = WSTG_CATEGORY_TOPIC[parts[1]]
                rows = self.fetchall(
                    "SELECT id, source, topic, class_id, path, substr(text, 1, 480) AS snippet, url "
                    "FROM techniques WHERE source = 'OWASP-WSTG' AND topic = ? AND path LIKE ? ESCAPE '\\' "
                    "ORDER BY id LIMIT ?",
                    (m_topic, escape_like(f"{parts[2]}-"), lim),
                )
                if rows:
                    return [{**dict(r), "_exact_alias_id": ident} for r in rows]
        return []

    def quick_search(self, q: str, limit: int = 8) -> Dict[str, Any]:
        """Instant unified search across classes, programs, reports, CVEs, techniques, bypasses, payloads, custom docs."""
        text = (q or "").strip()[:100]
        if not text:
            return {
                "query": "",
                "classes": [],
                "programs": [],
                "reports": [],
                "cves": [],
                "techniques": [],
                "defences": [],
                "payload_topics": [],
                "custom_docs": [],
            }
        low = text.lower()
        exact = parse_exact_security_id(text)

        # Fast-path exact security identifiers BEFORE loading full graph when unambiguous
        exact_reports: List[Dict[str, Any]] = []
        exact_cves: List[Dict[str, Any]] = []
        exact_techniques: List[Dict[str, Any]] = []
        if exact is not None:
            ekind, eid = exact
            if ekind == "report":
                row = self.fetchone(
                    f"SELECT id, title, {PROGRAM_SQL} AS program, severity, {WEAK_SQL} AS weakness, "
                    "bounty, votes, reporter, disclosed_at, substate, cvss_score, cwe_id, (body IS NOT NULL) AS has_writeup "
                    "FROM reports WHERE id = ?",
                    (int(eid),),
                )
                if row:
                    exact_reports.append(dict(row))
            elif ekind == "cve":
                c = cve_mod.get_cve(self, eid)
                if c:
                    exact_cves.append(
                        {
                            "id": c["id"],
                            "title": c.get("name") or c["id"],
                            "cvss": c.get("cvss"),
                            "product": c.get("product"),
                            "kev": int(bool(c.get("kev"))),
                        }
                    )
                for r in self.fetchall(
                    f"SELECT id, title, {PROGRAM_SQL} AS program, severity, {WEAK_SQL} AS weakness, "
                    "bounty, votes, reporter, disclosed_at, substate, cvss_score, cwe_id, (body IS NOT NULL) AS has_writeup "
                    "FROM reports WHERE cve_ids LIKE ? ESCAPE '\\' ORDER BY votes DESC LIMIT ?",
                    (escape_like(eid), limit),
                ):
                    exact_reports.append(dict(r))
            elif ekind == "cwe":
                exact_techniques = self.exact_technique_rows("cwe", eid, limit=limit)
                for r in self.fetchall(
                    f"SELECT id, title, {PROGRAM_SQL} AS program, severity, {WEAK_SQL} AS weakness, "
                    "bounty, votes, reporter, disclosed_at, substate, cvss_score, cwe_id, (body IS NOT NULL) AS has_writeup "
                    "FROM reports WHERE upper(cwe_id) = ? ORDER BY votes DESC LIMIT ?",
                    (eid, limit),
                ):
                    exact_reports.append(dict(r))
            elif ekind in ("attack", "capec", "wstg", "edb"):
                exact_techniques = self.exact_technique_rows(ekind, eid, limit=limit)

        g = self.get_graph()
        classes = [
            {"id": c["id"], "name": c["name"], "count": c["count"]}
            for c in g["classes"]
            if low in c["id"].lower() or low in c["name"].lower()
        ][:limit]
        programs = [
            {"name": p["name"], "count": p["count"], "bounty": p["bounty"], "logo": p["logo"]}
            for p in g["topPrograms"]
            if low in p["name"].lower()
        ][:limit]

        rep_hits = list(exact_reports)
        seen_rep = {int(r["id"]) for r in rep_hits}
        if len(rep_hits) < limit:
            for r in self.list_reports(q=text, limit=limit)["rows"]:
                if int(r["id"]) not in seen_rep:
                    seen_rep.add(int(r["id"]))
                    rep_hits.append(r)
                if len(rep_hits) >= limit:
                    break

        cve_hits = list(exact_cves)
        seen_cve = {str(c["id"]) for c in cve_hits}
        if len(cve_hits) < limit:
            for c in cve_mod.find_cves(self, text, limit=limit):
                if str(c["id"]) not in seen_cve:
                    seen_cve.add(str(c["id"]))
                    cve_hits.append(c)
                if len(cve_hits) >= limit:
                    break

        tech_hits: List[Dict[str, Any]] = []
        for t in exact_techniques[:limit]:
            alias_id = t.get("_exact_alias_id")
            path_str = f"[{alias_id}] {t['path']}" if alias_id and alias_id not in t["path"] else t["path"]
            tech_hits.append(
                {
                    "id": int(t["id"]),
                    "source": t["source"],
                    "topic": t["topic"],
                    "path": path_str,
                    "title": f"{t['topic']} > {path_str}",
                    "class_id": t.get("class_id"),
                    "url": t.get("url"),
                }
            )

        def_counts = self.defence_counts()
        defences = [
            {"id": d.id, "name": d.name, "about": d.about, "count": def_counts.get(d.id, 0)}
            for d in DEFENCES
            if low in d.id.lower() or low in d.name.lower() or low in d.about.lower()
        ][:limit]
        payload_topics = [
            t for t in self.technique_topics() if low in t["topic"].lower()
        ][:limit]
        from .custom_docs import search_custom_docs_fts

        docs = [
            {"slug": d["slug"], "title": d["title"], "program": d["program"], "vuln_class": d["vuln_class"]}
            for d in search_custom_docs_fts(self, text, limit=limit)
        ]
        return {
            "query": text,
            "classes": classes,
            "programs": programs,
            "reports": rep_hits,
            "cves": cve_hits,
            "techniques": tech_hits,
            "defences": defences,
            "payload_topics": payload_topics,
            "custom_docs": docs,
        }

    def ingest_status(self) -> Dict[str, Any]:
        """Return comprehensive corpus, embedding, trainset, portable pack, and sync ledger status."""
        rep = dict(
            self.fetchone(
                """
                SELECT COUNT(*) AS total,
                       COALESCE(SUM(body IS NOT NULL AND length(body) > 0), 0) AS with_body,
                       COALESCE(SUM(summary IS NOT NULL AND length(summary) > 0), 0) AS with_summary,
                       COALESCE(SUM(detail_at IS NULL), 0) AS pending_detail,
                       COALESCE(SUM(detail_status IN (404, 410)), 0) AS not_found_404_410,
                       COALESCE(SUM(cvss_score IS NOT NULL), 0) AS with_cvss,
                       COALESCE(SUM(raw_json_gz IS NOT NULL), 0) AS with_raw_json_gz,
                       COALESCE(SUM(original_report_id IS NOT NULL), 0) AS with_duplicate_parent
                FROM reports
                """
            )
        )
        sec = dict(
            self.fetchone(
                """
                SELECT COUNT(*) AS total,
                       COALESCE(SUM(origin = 'body'), 0) AS from_body,
                       COALESCE(SUM(origin = 'summary'), 0) AS from_summary
                FROM sections
                """
            )
        )
        tech_n = int(self.fetchone("SELECT COUNT(*) AS n FROM techniques")["n"])
        tech_topics = int(self.fetchone("SELECT COUNT(DISTINCT topic) AS n FROM techniques")["n"])
        tech_by_source = self.technique_sources()
        cve_s = cve_mod.cve_stats(self)
        custom_n = int(self.fetchone("SELECT COUNT(*) AS n FROM custom_docs")["n"])
        tags_n = int(self.fetchone("SELECT COUNT(*) AS n FROM report_tags")["n"])
        refs_n = int(self.fetchone("SELECT COUNT(*) AS n FROM report_refs")["n"])
        prog_assets = int(self.fetchone("SELECT COUNT(*) AS n FROM program_assets")["n"])
        prog_logos = int(self.fetchone("SELECT COUNT(*) AS n FROM programs WHERE logo_file IS NOT NULL")["n"])

        emb_meta = [dict(r) for r in self.fetchall("SELECT * FROM embedding_meta ORDER BY is_default DESC, created_at DESC")]
        emb_counts = {
            "reports": int(self.fetchone("SELECT COUNT(DISTINCT report_id) AS n FROM report_embeddings")["n"]),
            "sections": int(self.fetchone("SELECT COUNT(DISTINCT section_id) AS n FROM section_embeddings")["n"]),
            "techniques": int(self.fetchone("SELECT COUNT(DISTINCT technique_id) AS n FROM technique_embeddings")["n"]),
            "cves": int(self.fetchone("SELECT COUNT(DISTINCT cve_id) AS n FROM cve_embeddings")["n"]),
            "custom_docs": int(self.fetchone("SELECT COUNT(DISTINCT doc_id) AS n FROM custom_doc_embeddings")["n"]),
        }
        emb_coverage = {
            "reports_pct": round(100.0 * emb_counts["reports"] / rep["total"], 1) if rep["total"] else 0.0,
            "sections_pct": round(100.0 * emb_counts["sections"] / sec["total"], 1) if sec["total"] else 0.0,
            "techniques_pct": round(100.0 * emb_counts["techniques"] / tech_n, 1) if tech_n else 0.0,
            "cves_pct": round(100.0 * emb_counts["cves"] / cve_s["total"], 1) if cve_s["total"] else 0.0,
            "custom_docs_pct": round(100.0 * emb_counts["custom_docs"] / custom_n, 1) if custom_n else 0.0,
        }

        trainsets = [
            dict(r)
            for r in self.fetchall("SELECT * FROM trainset_builds ORDER BY id DESC LIMIT 5")
        ]
        for t in trainsets:
            try:
                t["counts"] = json.loads(t.get("counts_json") or "{}")
            except Exception:
                t["counts"] = {}

        packs = [
            dict(r)
            for r in self.fetchall("SELECT * FROM portable_packs ORDER BY id DESC LIMIT 5")
        ]
        for p in packs:
            try:
                p["stats"] = json.loads(p.get("stats_json") or "{}")
            except Exception:
                p["stats"] = {}

        runs = [
            dict(r)
            for r in self.fetchall("SELECT * FROM fetch_runs ORDER BY id DESC LIMIT 20")
        ]
        meta_rows = {r["k"]: r["v"] for r in self.fetchall("SELECT k, v FROM meta")}
        db_bytes = self.db_path.stat().st_size if self.db_path.exists() else 0

        return {
            "db_path": str(self.db_path),
            "state_db_path": str(self.state_db_path) if self.has_state_db else None,
            "db_bytes": db_bytes,
            "data_at": meta_rows.get("data_at"),
            "meta": meta_rows,
            "reports": rep,
            "sections": sec,
            "techniques": {"total": tech_n, "topics": tech_topics, "by_source": tech_by_source},
            "techniques_by_source": tech_by_source,
            "cves": cve_s,
            "bypasses": {"tag_links": tags_n, "ref_edges": refs_n},
            "programs": {"with_subdomains": prog_assets, "with_logos": prog_logos},
            "custom_docs": {"total": custom_n},
            "embeddings": {
                "models": emb_meta,
                "counts": emb_counts,
                "coverage": emb_coverage,
            },
            "trainset_builds": trainsets,
            "portable_packs": packs,
            "recent_fetch_runs": runs,
        }

    # -------------------------------------------------------------------------
    # Operator Engagements & Artifacts CRUD (routed cleanly to state DB)
    # -------------------------------------------------------------------------

    @staticmethod
    def _normalize_engagement_slug(raw: str) -> str:
        cleaned = (raw or "").replace("\x00", "").strip().lower()
        if ".." in cleaned or "/" in cleaned or "\\" in cleaned:
            raise ValueError("engagement slug must not contain path separators or '..'")
        slug = _ENG_SLUG_CLEAN_RE.sub("-", cleaned).strip("-")
        if not slug or not any(ch.isalnum() for ch in slug):
            raise ValueError("engagement slug must contain alphanumeric characters")
        return slug[:128]

    @staticmethod
    def _shape_engagement(row: Any) -> Dict[str, Any]:
        d = dict(row)
        raw_scope = d.pop("scope_json", None)
        if isinstance(raw_scope, str) and raw_scope.strip():
            try:
                d["scope"] = json.loads(raw_scope)
            except Exception:
                d["scope"] = raw_scope
        else:
            d["scope"] = []
        return d

    def list_engagements(
        self,
        *,
        status: Optional[str] = None,
        program: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Dict[str, Any]:
        lim = min(max(int(limit or 50), 1), 200)
        off = max(int(offset or 0), 0)
        try:
            has_tbl = self.state_fetchone(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='engagements'"
            )
            if not has_tbl:
                return {"total": 0, "engagements": []}
        except Exception:
            return {"total": 0, "engagements": []}
        where_parts: List[str] = []
        args: List[Any] = []
        if status and status.strip():
            where_parts.append("lower(e.status) = lower(?)")
            args.append(status.strip())
        if program and program.strip():
            where_parts.append("lower(COALESCE(e.program, '')) LIKE ? ESCAPE '\\'")
            args.append(escape_like(program.strip().lower()))
        w_sql = ("WHERE " + " AND ".join(where_parts)) if where_parts else ""
        total = int(
            self.state_fetchone(f"SELECT COUNT(*) AS n FROM engagements e {w_sql}", tuple(args))["n"]
        )
        rows = self.state_fetchall(
            f"SELECT e.id, e.slug, e.name, e.target, e.program, e.scope_json, e.status, e.notes, "
            f"e.created_at, e.updated_at, "
            f"(SELECT COUNT(*) FROM engagement_artifacts a WHERE a.engagement_slug = e.slug) AS artifact_count "
            f"FROM engagements e {w_sql} ORDER BY e.updated_at DESC, e.id DESC LIMIT ? OFFSET ?",
            tuple(args + [lim, off]),
        )
        return {"total": total, "engagements": [self._shape_engagement(r) for r in rows]}

    def get_engagement(self, slug: str, *, include_artifacts: bool = True) -> Optional[Dict[str, Any]]:
        try:
            row = self.state_fetchone(
                "SELECT id, slug, name, target, program, scope_json, status, notes, created_at, updated_at "
                "FROM engagements WHERE slug = ?",
                (slug,),
            )
        except Exception:
            return None
        if not row:
            return None
        out = self._shape_engagement(row)
        if include_artifacts:
            out["artifacts"] = self.list_engagement_artifacts(slug)
        return out

    def upsert_engagement(
        self,
        *,
        slug: str,
        name: str,
        target: Optional[str] = None,
        program: Optional[str] = None,
        scope: Any = None,
        status: str = "active",
        notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        clean_slug = self._normalize_engagement_slug(slug)
        clean_name = (name or "").strip()
        if not clean_name:
            raise ValueError("engagement name is required")
        clean_status = (status or "active").strip().lower()
        if clean_status not in ("active", "paused", "completed", "archived"):
            raise ValueError("status must be one of: active, paused, completed, archived")
        scope_json = json.dumps(scope if scope is not None else [])
        now = _now_iso()
        with self.state_write_tx() as conn:
            conn.execute(
                """
                INSERT INTO engagements (slug, name, target, program, scope_json, status, notes, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(slug) DO UPDATE SET
                    name = excluded.name,
                    target = excluded.target,
                    program = excluded.program,
                    scope_json = excluded.scope_json,
                    status = excluded.status,
                    notes = excluded.notes,
                    updated_at = excluded.updated_at
                """,
                (
                    clean_slug,
                    clean_name,
                    target.strip() if target and target.strip() else None,
                    program.strip() if program and program.strip() else None,
                    scope_json,
                    clean_status,
                    notes,
                    now,
                    now,
                ),
            )
        eng = self.get_engagement(clean_slug)
        assert eng is not None
        return eng

    def update_engagement(
        self,
        slug: str,
        *,
        name: Optional[str] = None,
        target: Optional[str] = None,
        program: Optional[str] = None,
        scope: Any = None,
        status: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Partially update an existing engagement's metadata; returns None if not found."""
        updates: List[str] = []
        args: List[Any] = []
        if name is not None:
            clean_name = name.strip()
            if not clean_name:
                raise ValueError("engagement name cannot be empty")
            updates.append("name = ?")
            args.append(clean_name)
        if target is not None:
            updates.append("target = ?")
            args.append(target.strip() or None)
        if program is not None:
            updates.append("program = ?")
            args.append(program.strip() or None)
        if scope is not None:
            updates.append("scope_json = ?")
            args.append(json.dumps(scope))
        if status is not None:
            clean_status = status.strip().lower()
            if clean_status not in ("active", "paused", "completed", "archived"):
                raise ValueError("status must be one of: active, paused, completed, archived")
            updates.append("status = ?")
            args.append(clean_status)
        if notes is not None:
            updates.append("notes = ?")
            args.append(notes)

        now = _now_iso()
        with self.state_write_tx() as conn:
            exists = conn.execute("SELECT 1 FROM engagements WHERE slug = ?", (slug,)).fetchone()
            if not exists:
                return None
            if updates:
                updates.append("updated_at = ?")
                args.append(now)
                args.append(slug)
                # Static column-name allowlist only; all values are bound via `?`.
                sql_upd = "UPDATE engagements SET " + ", ".join(updates) + " WHERE slug = ?"  # nosec B608
                conn.execute(sql_upd, tuple(args))
        return self.get_engagement(slug)

    def delete_engagement(self, slug: str) -> bool:
        with self.state_write_tx() as conn:
            cur = conn.execute("DELETE FROM engagements WHERE slug = ?", (slug,))
            return cur.rowcount > 0

    def delete_engagement_artifact(self, slug: str, artifact_id: int) -> bool:
        """Delete one pinned artifact from an engagement and bump engagement `updated_at`."""
        now = _now_iso()
        with self.state_write_tx() as conn:
            cur = conn.execute(
                "DELETE FROM engagement_artifacts WHERE engagement_slug = ? AND id = ?",
                (slug, int(artifact_id)),
            )
            if cur.rowcount > 0:
                conn.execute(
                    "UPDATE engagements SET updated_at = ? WHERE slug = ?",
                    (now, slug),
                )
                return True
            return False

    def add_engagement_artifact(
        self,
        engagement_slug: str,
        *,
        kind: str,
        title: str,
        ref_id: Optional[str] = None,
        payload: Any = None,
        content_md: Optional[str] = None,
    ) -> Dict[str, Any]:
        clean_kind = (kind or "other").strip().lower()[:32]
        clean_title = (title or "").strip()[:256]
        if not clean_title:
            raise ValueError("artifact title is required")
        payload_json = json.dumps(payload, default=str) if payload is not None else None
        hash_src = (content_md or payload_json or clean_title).encode("utf-8", errors="replace")
        digest = hashlib.sha256(hash_src).hexdigest()
        now = _now_iso()
        with self.state_write_tx() as conn:
            exists = conn.execute(
                "SELECT 1 FROM engagements WHERE slug = ?", (engagement_slug,)
            ).fetchone()
            if not exists:
                raise KeyError(f"Engagement not found: {engagement_slug}")
            cur = conn.execute(
                """
                INSERT INTO engagement_artifacts (
                    engagement_slug, kind, title, ref_id, payload_json, content_md, content_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    engagement_slug,
                    clean_kind,
                    clean_title,
                    str(ref_id) if ref_id is not None else None,
                    payload_json,
                    content_md,
                    digest,
                    now,
                ),
            )
            conn.execute(
                "UPDATE engagements SET updated_at = ? WHERE slug = ?",
                (now, engagement_slug),
            )
            art_id = int(cur.lastrowid)
        row = self.state_fetchone(
            "SELECT id, engagement_slug, kind, title, ref_id, payload_json, content_md, content_sha256, created_at "
            "FROM engagement_artifacts WHERE id = ?",
            (art_id,),
        )
        assert row is not None
        d = dict(row)
        pj = d.pop("payload_json", None)
        if pj:
            try:
                d["payload"] = json.loads(pj)
            except Exception:
                d["payload"] = pj
        else:
            d["payload"] = None
        return d

    def list_engagement_artifacts(
        self,
        engagement_slug: str,
        *,
        kind: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        lim = min(max(int(limit or 100), 1), 500)
        args: List[Any] = [engagement_slug]
        extra = ""
        if kind and kind.strip():
            extra = " AND kind = ?"
            args.append(kind.strip().lower())
        try:
            rows = self.state_fetchall(
                f"SELECT id, engagement_slug, kind, title, ref_id, payload_json, content_md, content_sha256, created_at "
                f"FROM engagement_artifacts WHERE engagement_slug = ?{extra} ORDER BY id DESC LIMIT ?",
                tuple(args + [lim]),
            )
        except Exception:
            return []
        out: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            pj = d.pop("payload_json", None)
            if pj:
                try:
                    d["payload"] = json.loads(pj)
                except Exception:
                    d["payload"] = pj
            else:
                d["payload"] = None
            out.append(d)
        return out


_DEFAULT_DB: Optional[Database] = None
_DEFAULT_DB_LOCK = threading.Lock()


def get_db() -> Database:
    global _DEFAULT_DB
    if _DEFAULT_DB is None:
        with _DEFAULT_DB_LOCK:
            if _DEFAULT_DB is None:
                _DEFAULT_DB = Database(settings=get_settings())
    return _DEFAULT_DB


def set_db(database: Optional[Database]) -> None:
    global _DEFAULT_DB
    with _DEFAULT_DB_LOCK:
        _DEFAULT_DB = database
