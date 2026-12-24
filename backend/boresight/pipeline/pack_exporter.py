"""360-degree Portable Knowledge Pack exporter, verifier, importer & full-state backup (`data/portable/`).

Exports a self-contained, zero-lock-in Boresight Knowledge Pack consumable by
Python, Node/TS (`node:sqlite`), C/ASMIE (`examples/19/local_rag.c`), Rust, Go,
WASM, DuckDB, FAISS, LanceDB, or HuggingFace Datasets:

  <pack_dir>/
  ├── manifest.json                   # SHA-256 of EVERY file, schema/model/row/asset stats
  ├── boresight.db                    # Clean VACUUM'd SQLite (journal_mode=DELETE, full canonical indexes)
  ├── assets/
  │   ├── subdomains/<handle>.txt.gz  # Bundled Chaos attack surfaces (when include_assets=True)
  │   └── logos/<program>.<ext>       # Bundled offline program logos (when include_assets=True)
  ├── jsonl/
  │   ├── reports.jsonl.gz
  │   ├── sections.jsonl.gz
  │   ├── techniques.jsonl.gz
  │   ├── cves.jsonl.gz
  │   ├── bypasses.jsonl.gz
  │   └── custom_docs.jsonl.gz        # Only when --include-private is set
  └── vectors/
      ├── <scope>.i8.bin              # Contiguous row-major int8[N, dim]
      ├── <scope>.scales.f32.bin      # Contiguous float32[N] scales
      ├── <scope>.norms.f32.bin       # Contiguous float32[N] L2(q) norms
      ├── <scope>.ids.json            # Row index -> primary key mapping
      └── asmie_rag_v1.bin            # Single-file 64B-aligned binary (ARAG v1 + SHA-256)

`asmie_rag_v1.bin` binary layout (Little-Endian, 64B aligned for zero-copy mmap):
  [0..63]                   Header (64 B): `<4sHHIIIIQQQ16s`
                              magic="ARAG", version=1, header_size=64, dim, n_scopes,
                              flags (bit0=Int8+scale+norm, bit1=trailing SHA-256),
                              reserved=0, total_vectors, dir_offset=64, data_offset, model_tag[16]
  [64 .. 64+64*n_scopes)    Scope Directory (64 B each): `<16sQQQQQQ`
                              scope_name[16], count, ids_offset (int64/FNV64),
                              q_offset (64B-aligned int8[count,dim]),
                              scales_offset (64B-aligned f32[count]),
                              norms_offset (64B-aligned f32[count]), reserved=0
  [data_offset .. EOF-32)   64-byte aligned vector payloads per scope
  [EOF-32 .. EOF)           SHA-256 over [0..EOF-32)
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import gzip
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import struct
import sys
import tarfile
import tempfile
import time
import zipfile
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover (Windows)
    _fcntl = None  # type: ignore[assignment]

try:
    import msvcrt as _msvcrt
except ImportError:  # pragma: no cover (POSIX)
    _msvcrt = None  # type: ignore[assignment]

import numpy as np

ARAG_MAGIC = b"ARAG"
ARAG_VERSION = 1
ARAG_HEADER_SIZE = 64
ARAG_DIR_ENTRY_SIZE = 64
ARAG_FLAG_INT8_NORM = 1 << 0
ARAG_FLAG_HAS_SHA256 = 1 << 1
ARAG_HDR_STRUCT = struct.Struct("<4sHHIIIIQQQ16s")
ARAG_DIR_STRUCT = struct.Struct("<16sQQQQQQ")

assert ARAG_HDR_STRUCT.size == ARAG_HEADER_SIZE
assert ARAG_DIR_STRUCT.size == ARAG_DIR_ENTRY_SIZE

FTS_TABLES: Tuple[str, ...] = (
    "reports_fts",
    "sections_fts",
    "techniques_fts",
    "cves_fts",
    "cve_info_fts",
    "custom_docs_fts",
)

VECTOR_SCOPES_PUBLIC: Tuple[str, ...] = ("reports", "sections", "techniques", "cves")

MAX_IMPORT_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB safety cap on uncompressed extraction
MAX_IMPORT_ARCHIVE_FILES = 50_000
_STREAM_CHUNK_BYTES = 64 * 1024

_LOGO_EXTENSIONS: frozenset[str] = frozenset(
    {".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".bmp", ".avif", ".svg"}
)

# Canonical fallback index catalog (merged with live `db/schema.sql` parsing).
_FALLBACK_CANONICAL_INDEXES: Tuple[Tuple[str, str, str], ...] = (
    ("reports_weakness", "reports", "CREATE INDEX IF NOT EXISTS reports_weakness ON reports(weakness)"),
    (
        "reports_weakness_eff",
        "reports",
        "CREATE INDEX IF NOT EXISTS reports_weakness_eff ON reports(COALESCE(weakness, NULLIF(weakness_guess, '')))",
    ),
    ("reports_disclosed", "reports", "CREATE INDEX IF NOT EXISTS reports_disclosed ON reports(disclosed_at)"),
    ("reports_votes", "reports", "CREATE INDEX IF NOT EXISTS reports_votes ON reports(votes DESC, id DESC)"),
    ("reports_bounty", "reports", "CREATE INDEX IF NOT EXISTS reports_bounty ON reports(bounty DESC, votes DESC)"),
    ("reports_program", "reports", "CREATE INDEX IF NOT EXISTS reports_program ON reports(COALESCE(program_name, program))"),
    ("reports_handle", "reports", "CREATE INDEX IF NOT EXISTS reports_handle ON reports(lower(program))"),
    ("reports_substate", "reports", "CREATE INDEX IF NOT EXISTS reports_substate ON reports(substate)"),
    ("reports_severity", "reports", "CREATE INDEX IF NOT EXISTS reports_severity ON reports(severity)"),
    ("reports_cwe", "reports", "CREATE INDEX IF NOT EXISTS reports_cwe ON reports(cwe_id)"),
    ("reports_h1_weakness", "reports", "CREATE INDEX IF NOT EXISTS reports_h1_weakness ON reports(h1_weakness_id)"),
    (
        "reports_original",
        "reports",
        "CREATE INDEX IF NOT EXISTS reports_original ON reports(original_report_id) WHERE original_report_id IS NOT NULL",
    ),
    (
        "reports_detail_queue",
        "reports",
        "CREATE INDEX IF NOT EXISTS reports_detail_queue ON reports(detail_at, detail_status, votes DESC, id DESC)",
    ),
    (
        "fetch_runs_source_started",
        "fetch_runs",
        "CREATE INDEX IF NOT EXISTS fetch_runs_source_started ON fetch_runs(source, started_at DESC)",
    ),
    ("programs_handle", "programs", "CREATE INDEX IF NOT EXISTS programs_handle ON programs(lower(handle))"),
    ("sections_report", "sections", "CREATE INDEX IF NOT EXISTS sections_report ON sections(report_id, seq)"),
    (
        "sections_report_seq_uniq",
        "sections",
        "CREATE UNIQUE INDEX IF NOT EXISTS sections_report_seq_uniq ON sections(report_id, seq)",
    ),
    ("report_tags_tag", "report_tags", "CREATE INDEX IF NOT EXISTS report_tags_tag ON report_tags(tag)"),
    ("report_refs_ref", "report_refs", "CREATE INDEX IF NOT EXISTS report_refs_ref ON report_refs(ref_id)"),
    ("techniques_topic", "techniques", "CREATE INDEX IF NOT EXISTS techniques_topic ON techniques(topic)"),
    ("techniques_class", "techniques", "CREATE INDEX IF NOT EXISTS techniques_class ON techniques(class_id)"),
    (
        "techniques_source_lower",
        "techniques",
        "CREATE INDEX IF NOT EXISTS techniques_source_lower ON techniques(lower(source))",
    ),
    (
        "techniques_source_key",
        "techniques",
        "CREATE UNIQUE INDEX IF NOT EXISTS techniques_source_key ON techniques(source_key) WHERE source_key IS NOT NULL",
    ),
    ("cves_product", "cves", "CREATE INDEX IF NOT EXISTS cves_product ON cves(product)"),
    ("cves_vendor", "cves", "CREATE INDEX IF NOT EXISTS cves_vendor ON cves(vendor)"),
    ("cves_product_lower", "cves", "CREATE INDEX IF NOT EXISTS cves_product_lower ON cves(lower(product))"),
    ("cves_vendor_lower", "cves", "CREATE INDEX IF NOT EXISTS cves_vendor_lower ON cves(lower(vendor))"),
    ("cves_kev_epss", "cves", "CREATE INDEX IF NOT EXISTS cves_kev_epss ON cves(kev DESC, epss DESC)"),
    ("cve_map_place", "cve_map", "CREATE INDEX IF NOT EXISTS cve_map_place ON cve_map(year, band, pos)"),
    ("cve_map_month", "cve_map", "CREATE INDEX IF NOT EXISTS cve_map_month ON cve_map(year, month, band, pos)"),
    ("custom_docs_program", "custom_docs", "CREATE INDEX IF NOT EXISTS custom_docs_program ON custom_docs(program)"),
    ("custom_docs_class", "custom_docs", "CREATE INDEX IF NOT EXISTS custom_docs_class ON custom_docs(vuln_class)"),
    (
        "report_embeddings_model",
        "report_embeddings",
        "CREATE INDEX IF NOT EXISTS report_embeddings_model ON report_embeddings(model_id)",
    ),
    (
        "section_embeddings_model",
        "section_embeddings",
        "CREATE INDEX IF NOT EXISTS section_embeddings_model ON section_embeddings(model_id)",
    ),
    (
        "section_embeddings_report",
        "section_embeddings",
        "CREATE INDEX IF NOT EXISTS section_embeddings_report ON section_embeddings(report_id, model_id)",
    ),
    (
        "technique_embeddings_model",
        "technique_embeddings",
        "CREATE INDEX IF NOT EXISTS technique_embeddings_model ON technique_embeddings(model_id)",
    ),
    (
        "cve_embeddings_model",
        "cve_embeddings",
        "CREATE INDEX IF NOT EXISTS cve_embeddings_model ON cve_embeddings(model_id)",
    ),
    (
        "custom_doc_embeddings_model",
        "custom_doc_embeddings",
        "CREATE INDEX IF NOT EXISTS custom_doc_embeddings_model ON custom_doc_embeddings(model_id)",
    ),
    (
        "agent_sessions_updated",
        "agent_sessions",
        "CREATE INDEX IF NOT EXISTS agent_sessions_updated ON agent_sessions(updated_at DESC)",
    ),
    (
        "agent_messages_session",
        "agent_messages",
        "CREATE INDEX IF NOT EXISTS agent_messages_session ON agent_messages(session_id, turn_index)",
    ),
    (
        "tool_receipts_session",
        "tool_receipts",
        "CREATE INDEX IF NOT EXISTS tool_receipts_session ON tool_receipts(session_id, id)",
    ),
    (
        "tool_receipts_tool",
        "tool_receipts",
        "CREATE INDEX IF NOT EXISTS tool_receipts_tool ON tool_receipts(tool_name, created_at DESC)",
    ),
    (
        "tool_receipts_caller",
        "tool_receipts",
        "CREATE INDEX IF NOT EXISTS tool_receipts_caller ON tool_receipts(caller, id DESC)",
    ),
    (
        "agent_memory_scope",
        "agent_memory",
        "CREATE INDEX IF NOT EXISTS agent_memory_scope ON agent_memory(scope, scope_key, created_at DESC)",
    ),
    (
        "entity_links_src",
        "entity_links",
        "CREATE INDEX IF NOT EXISTS entity_links_src ON entity_links(src_type, src_id)",
    ),
    (
        "entity_links_dst",
        "entity_links",
        "CREATE INDEX IF NOT EXISTS entity_links_dst ON entity_links(dst_type, dst_id)",
    ),
    (
        "entity_links_rel",
        "entity_links",
        "CREATE INDEX IF NOT EXISTS entity_links_rel ON entity_links(rel, src_type, dst_type)",
    ),
    (
        "osv_adv_eco_pkg",
        "osv_advisories",
        "CREATE INDEX IF NOT EXISTS osv_adv_eco_pkg ON osv_advisories(lower(ecosystem), lower(package))",
    ),
    (
        "osv_adv_pkg",
        "osv_advisories",
        "CREATE INDEX IF NOT EXISTS osv_adv_pkg ON osv_advisories(lower(package))",
    ),
    (
        "engagements_status",
        "engagements",
        "CREATE INDEX IF NOT EXISTS engagements_status ON engagements(status, updated_at DESC)",
    ),
    (
        "engagement_artifacts_slug",
        "engagement_artifacts",
        "CREATE INDEX IF NOT EXISTS engagement_artifacts_slug ON engagement_artifacts(engagement_slug, id DESC)",
    ),
)

_CANONICAL_BASE_TABLES: frozenset[str] = frozenset(
    {
        "meta",
        "reports",
        "fetch_runs",
        "programs",
        "program_assets",
        "sections",
        "report_tags",
        "report_refs",
        "techniques",
        "cves",
        "cve_info",
        "cve_map",
        "custom_docs",
        "embedding_meta",
        "report_embeddings",
        "section_embeddings",
        "technique_embeddings",
        "cve_embeddings",
        "custom_doc_embeddings",
        "trainset_builds",
        "portable_packs",
        "agent_sessions",
        "agent_messages",
        "tool_receipts",
        "agent_memory",
        "entity_links",
        "osv_advisories",
        "engagements",
        "engagement_artifacts",
    }
)

_CANONICAL_FTS_STEMS: frozenset[str] = frozenset(
    {
        "reports_fts",
        "sections_fts",
        "techniques_fts",
        "cves_fts",
        "cve_info_fts",
        "custom_docs_fts",
        "bypasses_fts",
        "osv_advisories_fts",
    }
)

_FTS_SHADOW_SUFFIXES: Tuple[str, ...] = ("", "_data", "_idx", "_content", "_docsize", "_config")

_SQLITE_INTERNAL_TABLES: frozenset[str] = frozenset(
    {"sqlite_sequence", "sqlite_stat1", "sqlite_stat2", "sqlite_stat3", "sqlite_stat4"}
)

_SQL_KEYWORDS_AND_FUNCS: frozenset[str] = frozenset(
    {
        "coalesce",
        "nullif",
        "lower",
        "upper",
        "asc",
        "desc",
        "collate",
        "nocase",
        "binary",
        "rtrim",
        "is",
        "not",
        "null",
        "and",
        "or",
        "where",
        "on",
        "if",
        "exists",
        "trim",
        "ltrim",
        "length",
        "substr",
        "cast",
        "as",
        "text",
        "integer",
        "real",
        "blob",
        "true",
        "false",
        "in",
        "like",
        "glob",
        "case",
        "when",
        "then",
        "else",
        "end",
    }
)

_CREATE_INDEX_RE = re.compile(
    r"CREATE\s+(?:(?P<unique>UNIQUE)\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s+ON\s+(?P<table>[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"(?P<tail>\(.*?);",
    re.IGNORECASE | re.DOTALL,
)
_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+(?:VIRTUAL\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)
_CREATE_TRIGGER_RE = re.compile(
    r"CREATE\s+TRIGGER\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)
_CREATE_VIEW_RE = re.compile(
    r"CREATE\s+VIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)
_SQL_LINE_COMMENT_RE = re.compile(r"--[^\n]*")
_SQL_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_SQL_SINGLE_QUOTED_RE = re.compile(r"'(?:''|[^'])*'")
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_AUTOINDEX_RE = re.compile(r"^sqlite_autoindex_(?P<table>[A-Za-z_][A-Za-z0-9_]*)_\d+$")
_SAFE_FLAT_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$")
_SAFE_FTS_TRIGGER_HDR_RE = re.compile(
    r"^CREATE\s+TRIGGER\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r'(?:"?(?P<name>[A-Za-z_][A-Za-z0-9_]*)"?)\s+'
    r"AFTER\s+(?:INSERT|DELETE|UPDATE(?:\s+OF\s+[A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*)?)\s+"
    r'ON\s+(?:"?(?P<table>[A-Za-z_][A-Za-z0-9_]*)"?)'
    r"(?:\s+FOR\s+EACH\s+ROW)?$",
    re.IGNORECASE | re.DOTALL,
)
_SAFE_FTS_INSERT_STMT_RE = re.compile(
    r"^INSERT\s+INTO\s+(?P<fts>[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"\((?P<cols>[^()]+)\)\s*VALUES\s*\((?P<vals>[^()]+)\)$",
    re.IGNORECASE | re.DOTALL,
)
_SAFE_IDENT_ONLY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SAFE_TRIGGER_VAL_RE = re.compile(
    r"^(?:'delete'|(?:new|old)\.[A-Za-z_][A-Za-z0-9_]*)$",
    re.IGNORECASE,
)
_FORBIDDEN_TABLE_DDL_RE = re.compile(
    r"\b(?:SELECT|ATTACH|DETACH|PRAGMA|LOAD_EXTENSION|GENERATED\s+ALWAYS)\b|\bCHECK\s*\(",
    re.IGNORECASE,
)
_CREATE_VIRTUAL_FTS5_RE = re.compile(
    r"^CREATE\s+VIRTUAL\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r'(?:"?[A-Za-z_][A-Za-z0-9_]*"?)\s+USING\s+fts5\s*\(',
    re.IGNORECASE,
)
_FTS_BASE_TABLE_MAP: Dict[str, str] = {
    "reports_fts": "reports",
    "sections_fts": "sections",
    "techniques_fts": "techniques",
    "cves_fts": "cves",
    "cve_info_fts": "cve_info",
    "custom_docs_fts": "custom_docs",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _align64(offset: int) -> int:
    rem = offset & 63
    return offset if rem == 0 else (offset + (64 - rem))


def _fnv1a_64(text: str) -> int:
    h = 0xCBF29CE484222325
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def _sqlite_ro_uri(db_path: Path, *, immutable: bool = False) -> str:
    """Build a cross-platform (Linux/macOS/Windows) SQLite read-only file URI."""
    suffix = "?mode=ro&immutable=1" if immutable else "?mode=ro"
    return db_path.resolve().as_uri() + suffix


def _resolve_work_dir(fallback_dir: Optional[Path] = None) -> Optional[Path]:
    """Resolve configurable scratch dir (`BORESIGHT_WORK_DIR`) avoiding small 64 MiB `/tmp` tmpfs mounts."""
    env_work = (os.environ.get("BORESIGHT_WORK_DIR") or "").strip()
    if env_work:
        p = Path(env_work).expanduser().resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p
    try:
        from ..config import get_settings

        cfg_work = getattr(get_settings(), "work_dir", None)
        if cfg_work is not None:
            p = Path(cfg_work).expanduser().resolve()
            p.mkdir(parents=True, exist_ok=True)
            return p
    except Exception:
        pass
    if fallback_dir is not None:
        try:
            fb = Path(fallback_dir).expanduser().resolve()
            fb.mkdir(parents=True, exist_ok=True)
            return fb
        except OSError:
            return None
    return None


def _has_disk_headroom(dir_path: Path, required_bytes: int) -> bool:
    try:
        usage = shutil.disk_usage(str(dir_path))
        return int(usage.free) >= int(required_bytes)
    except OSError:
        return False


def _fsync_file(path: Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _fsync_dir(dir_path: Path) -> None:
    if os.name == "nt":
        return
    try:
        fd = os.open(str(dir_path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


@contextmanager
def _restore_file_lock(lock_dir: Path) -> Iterator[None]:
    """Cross-process exclusive advisory lock (`.restore.lock`) protecting atomic DB & state restores."""
    lock_dir.mkdir(parents=True, exist_ok=True)
    lock_path = lock_dir / ".restore.lock"
    fh = lock_path.open("a+b")
    try:
        if _fcntl is not None:
            _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX)
        elif _msvcrt is not None:
            fh.seek(0)
            if fh.tell() == 0 and lock_path.stat().st_size == 0:
                fh.write(b"\x00")
                fh.flush()
            fh.seek(0)
            _msvcrt.locking(fh.fileno(), _msvcrt.LK_LOCK, 1)
        yield
    finally:
        try:
            if _fcntl is not None:
                _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)
            elif _msvcrt is not None:
                fh.seek(0)
                _msvcrt.locking(fh.fileno(), _msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        fh.close()


def _sha256_fd(fd: int) -> Tuple[str, int]:
    """Compute SHA-256 hex digest and byte length directly from an open file descriptor."""
    os.lseek(fd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            break
        h.update(chunk)
        total += len(chunk)
    os.lseek(fd, 0, os.SEEK_SET)
    return h.hexdigest(), total


def _copy_fd_and_hash(fd: int, dst_path: Path) -> Tuple[str, int]:
    """Copy an open file descriptor into `dst_path` while hashing the written bytes (zero TOCTOU)."""
    os.lseek(fd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    total = 0
    with dst_path.open("wb") as out_f:
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            out_f.write(chunk)
            h.update(chunk)
            total += len(chunk)
        out_f.flush()
        os.fsync(out_f.fileno())
    os.lseek(fd, 0, os.SEEK_SET)
    return h.hexdigest(), total


def _normalize_index_ddl(sql: str) -> str:
    """Normalize a CREATE [UNIQUE] INDEX statement for strict canonical DDL comparison."""
    cleaned = _strip_sql_comments(sql).strip().rstrip(";")
    cleaned = re.sub(r"\bIF\s+NOT\s+EXISTS\s+", "", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.replace('"', "")
    cleaned = re.sub(r"\s+", " ", cleaned)
    cleaned = re.sub(r"\s*\(\s*", "(", cleaned)
    cleaned = re.sub(r"\s*\)\s*", ")", cleaned)
    cleaned = re.sub(r"\s*,\s*", ",", cleaned)
    return cleaned.strip().lower()


def _connect_rw(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 30000;")
    return conn


def _connect_for_backup(db_path: Path) -> sqlite3.Connection:
    """Open SQLite source DB for online `Connection.backup()`, handling read-only mounts."""
    try:
        conn = sqlite3.connect(str(db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000;")
        return conn
    except sqlite3.OperationalError:
        conn = sqlite3.connect(_sqlite_ro_uri(db_path), uri=True, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000;")
        return conn


def _resolve_schema_path() -> Optional[Path]:
    try:
        from ..config import get_settings

        cand = get_settings().schema_path
        if cand.is_file():
            return cand
    except Exception:
        pass
    repo_cand = Path(__file__).resolve().parents[3] / "db" / "schema.sql"
    if repo_cand.is_file():
        return repo_cand
    return None


def _strip_sql_comments(sql_text: str) -> str:
    no_block = _SQL_BLOCK_COMMENT_RE.sub(" ", sql_text)
    return _SQL_LINE_COMMENT_RE.sub("", no_block)


_CORE_REQUIRED_INDEX_NAMES: frozenset[str] = frozenset(
    {
        "reports_bounty",
        "reports_weakness_eff",
        "techniques_source_lower",
        "cves_product_lower",
        "cves_vendor_lower",
        "cves_kev_epss",
        "tool_receipts_caller",
    }
)


def _parse_canonical_schema(
    schema_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Parse canonical tables, indexes, triggers, and views from `db/schema.sql` + built-in fallback."""
    sp = schema_path if schema_path is not None else _resolve_schema_path()
    required_by_name: Dict[str, Tuple[str, str, str]] = {}
    allowed_index_names: Set[str] = set()
    allowed_index_specs: Dict[str, Tuple[str, Set[str]]] = {}
    tables: Set[str] = set(_CANONICAL_BASE_TABLES)
    fts_stems: Set[str] = set(_CANONICAL_FTS_STEMS)
    triggers: Set[str] = set()
    views: Set[str] = set()
    view_sql_by_name: Dict[str, str] = {}

    has_schema_file = sp is not None and sp.is_file()
    if has_schema_file and sp is not None:
        cleaned = _strip_sql_comments(sp.read_text(encoding="utf-8"))
        for m in _CREATE_TABLE_RE.finditer(cleaned):
            tname = m.group("name")
            tables.add(tname)
            if tname.endswith("_fts"):
                fts_stems.add(tname)
        for m in _CREATE_TRIGGER_RE.finditer(cleaned):
            triggers.add(m.group("name"))
        for m in re.finditer(
            r"(CREATE\s+VIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s+AS\s+.*?);",
            cleaned,
            re.IGNORECASE | re.DOTALL,
        ):
            vname = m.group("name")
            views.add(vname)
            view_sql_by_name[vname] = _normalize_index_ddl(m.group(1))
        for m in _CREATE_INDEX_RE.finditer(cleaned):
            uniq = "UNIQUE " if m.group("unique") else ""
            idx_name = m.group("name")
            tbl_name = m.group("table")
            tail = " ".join(m.group("tail").split())
            sql_norm = f"CREATE {uniq}INDEX IF NOT EXISTS {idx_name} ON {tbl_name} {tail}"
            required_by_name[idx_name] = (idx_name, tbl_name, sql_norm)
            allowed_index_names.add(idx_name)
            norm_ddl = _normalize_index_ddl(sql_norm)
            if idx_name not in allowed_index_specs:
                allowed_index_specs[idx_name] = (tbl_name, {norm_ddl})
            else:
                allowed_index_specs[idx_name][1].add(norm_ddl)

    # Always allow all known canonical fallback indexes in the schema allowlist,
    # and enforce core indexes (or all fallback indexes if schema.sql is unavailable).
    for idx_name, tbl_name, create_sql in _FALLBACK_CANONICAL_INDEXES:
        allowed_index_names.add(idx_name)
        norm_ddl = _normalize_index_ddl(create_sql)
        if idx_name not in allowed_index_specs:
            allowed_index_specs[idx_name] = (tbl_name, {norm_ddl})
        else:
            allowed_index_specs[idx_name][1].add(norm_ddl)
        if not has_schema_file or idx_name in _CORE_REQUIRED_INDEX_NAMES:
            required_by_name.setdefault(idx_name, (idx_name, tbl_name, create_sql))

    for stem in fts_stems:
        for suf in _FTS_SHADOW_SUFFIXES:
            tables.add(f"{stem}{suf}")
        for trig_suf in ("_ai", "_ad", "_au"):
            triggers.add(f"{stem}{trig_suf}")
    tables.update(_SQLITE_INTERNAL_TABLES)

    return {
        "indexes": list(required_by_name.values()),
        "index_names": allowed_index_names,
        "index_specs": allowed_index_specs,
        "tables": tables,
        "fts_stems": fts_stems,
        "triggers": triggers,
        "views": views,
        "view_sql": view_sql_by_name,
    }


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table_name,)
    ).fetchone()
    return row is not None


def _table_columns_lower(conn: sqlite3.Connection, table_name: str) -> Set[str]:
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", table_name):
        return set()
    rows = conn.execute(f'PRAGMA table_info("{table_name}")').fetchall()
    return {str(r[1]).lower() for r in rows}


def _index_columns_available(table_cols_lower: Set[str], create_sql: str) -> bool:
    """Return True when every column identifier referenced by a CREATE INDEX exists on the table."""
    m = _CREATE_INDEX_RE.search(create_sql.rstrip(";") + ";")
    if not m:
        return True
    tail = m.group("tail")
    scrubbed = _SQL_SINGLE_QUOTED_RE.sub(" ", tail)
    for ident in _IDENT_RE.findall(scrubbed):
        low = ident.lower()
        if low in _SQL_KEYWORDS_AND_FUNCS:
            continue
        if low not in table_cols_lower:
            return False
    return True


def _ensure_canonical_indexes(
    conn: sqlite3.Connection,
    schema_path: Optional[Path] = None,
) -> List[str]:
    """Create all canonical SQLite indexes for tables & columns present in `conn`."""
    schema = _parse_canonical_schema(schema_path)
    existing_tables = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    cols_cache: Dict[str, Set[str]] = {}
    ensured: List[str] = []
    for idx_name, tbl_name, create_sql in schema["indexes"]:
        if tbl_name not in existing_tables:
            continue
        if tbl_name not in cols_cache:
            cols_cache[tbl_name] = _table_columns_lower(conn, tbl_name)
        if not _index_columns_available(cols_cache[tbl_name], create_sql):
            continue
        conn.execute(create_sql)
        ensured.append(idx_name)
    return ensured


def _check_canonical_index_parity(
    conn: sqlite3.Connection,
    schema_path: Optional[Path] = None,
) -> List[str]:
    """Return sorted list of canonical indexes missing for tables & columns present in `conn`."""
    schema = _parse_canonical_schema(schema_path)
    existing_tables = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    existing_indexes = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
    }
    cols_cache: Dict[str, Set[str]] = {}
    missing: List[str] = []
    for idx_name, tbl_name, create_sql in schema["indexes"]:
        if tbl_name not in existing_tables:
            continue
        if tbl_name not in cols_cache:
            cols_cache[tbl_name] = _table_columns_lower(conn, tbl_name)
        if not _index_columns_available(cols_cache[tbl_name], create_sql):
            continue
        if idx_name not in existing_indexes:
            missing.append(idx_name)
    return sorted(missing)


def _is_safe_fts_trigger_sql(
    name: str,
    sql: Optional[str],
    allowed_fts_stems: Set[str],
    *,
    expected_table: Optional[str] = None,
) -> bool:
    """Strictly validate FTS5 trigger header & body, blocking WHEN smuggling, subqueries, and function calls."""
    if not sql:
        return False
    cleaned = _strip_sql_comments(sql).strip()
    m = re.match(r"^(.*?)\bBEGIN\b(.*)\bEND\s*;?\s*$", cleaned, re.IGNORECASE | re.DOTALL)
    if not m:
        return False
    header = " ".join(m.group(1).split()).strip()
    body = m.group(2).strip()

    # Forbid any WHEN(...) clause or arbitrary trigger condition outside BEGIN...END
    if re.search(r"\bWHEN\b", header, re.IGNORECASE):
        return False
    hm = _SAFE_FTS_TRIGGER_HDR_RE.match(header)
    if not hm:
        return False
    if hm.group("name") != name:
        return False
    if expected_table is not None and hm.group("table") != expected_table:
        return False

    stmts = [s.strip() for s in body.split(";") if s.strip()]
    if not stmts or len(stmts) > 2:
        return False
    for stmt in stmts:
        sm = _SAFE_FTS_INSERT_STMT_RE.match(stmt)
        if not sm:
            return False
        target_fts = sm.group("fts")
        if target_fts not in allowed_fts_stems:
            return False
        if not name.startswith(f"{target_fts}_"):
            return False
        cols = [c.strip() for c in sm.group("cols").split(",")]
        vals = [v.strip() for v in sm.group("vals").split(",")]
        if not cols or len(cols) != len(vals):
            return False
        for c in cols:
            if not _SAFE_IDENT_ONLY_RE.match(c):
                return False
        for v in vals:
            if not _SAFE_TRIGGER_VAL_RE.match(v):
                return False
    return True


def _is_safe_table_sql(
    name: str,
    sql: Optional[str],
    allowed_fts_stems: Set[str],
) -> bool:
    """Audit CREATE [VIRTUAL] TABLE DDL against canonical FTS5/table invariants."""
    if not sql:
        return name in _SQLITE_INTERNAL_TABLES
    cleaned = _strip_sql_comments(sql).strip()
    if re.match(r"^CREATE\s+VIRTUAL\s+TABLE\b", cleaned, re.IGNORECASE):
        if name not in allowed_fts_stems:
            return False
        if not _CREATE_VIRTUAL_FTS5_RE.match(cleaned):
            return False
        scrubbed_v = _SQL_SINGLE_QUOTED_RE.sub(" ", cleaned)
        return _FORBIDDEN_TABLE_DDL_RE.search(scrubbed_v) is None
    if not re.match(r"^CREATE\s+TABLE\b", cleaned, re.IGNORECASE):
        return False
    scrubbed = _SQL_SINGLE_QUOTED_RE.sub(" ", cleaned)
    if _FORBIDDEN_TABLE_DDL_RE.search(scrubbed):
        return False
    return True


def _audit_sqlite_schema_allowlist(
    conn: sqlite3.Connection,
    schema_path: Optional[Path] = None,
) -> List[str]:
    """Validate every object AND DDL body in `sqlite_master` against Boresight's strict schema allowlist."""
    schema = _parse_canonical_schema(schema_path)
    allowed_tables: Set[str] = schema["tables"]
    allowed_indexes: Set[str] = schema["index_names"]
    allowed_index_specs: Dict[str, Tuple[str, Set[str]]] = schema["index_specs"]
    allowed_triggers: Set[str] = schema["triggers"]
    allowed_views: Set[str] = schema["views"]
    view_sql_by_name: Dict[str, str] = schema["view_sql"]
    allowed_fts_stems: Set[str] = schema["fts_stems"]

    violations: List[str] = []
    rows = conn.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
    ).fetchall()
    for obj_type, name, tbl_name, sql in rows:
        otype = str(obj_type or "")
        oname = str(name or "")
        otbl = str(tbl_name or "")
        if otype == "table":
            if oname not in allowed_tables:
                violations.append(f"unexpected table: {oname}")
            elif not _is_safe_table_sql(oname, sql, allowed_fts_stems):
                violations.append(f"disallowed table DDL in {oname}")
        elif otype == "view":
            if oname not in allowed_views:
                violations.append(f"unexpected view: {oname}")
            elif not sql or _normalize_index_ddl(sql) != view_sql_by_name.get(oname):
                violations.append(f"disallowed view SQL in {oname}")
        elif otype == "trigger":
            if oname not in allowed_triggers or otbl not in allowed_tables:
                violations.append(f"unexpected trigger: {oname} on {otbl}")
            elif not _is_safe_fts_trigger_sql(
                oname, sql, allowed_fts_stems, expected_table=otbl
            ):
                violations.append(f"disallowed trigger SQL in {oname}")
        elif otype == "index":
            if sql is None:
                am = _AUTOINDEX_RE.match(oname)
                if am and am.group("table") in allowed_tables:
                    continue
                violations.append(f"unexpected autoindex: {oname} on {otbl}")
                continue
            if oname not in allowed_indexes:
                violations.append(f"unexpected index: {oname} on {otbl}")
                continue
            spec = allowed_index_specs.get(oname)
            if spec is not None:
                exp_tbl, exp_ddls = spec
                if otbl != exp_tbl or _normalize_index_ddl(sql) not in exp_ddls:
                    violations.append(f"disallowed index DDL in {oname} on {otbl}")
        else:
            violations.append(f"unexpected schema object ({otype}): {oname}")
    return violations


def _validate_safe_flat_filename(filename: str) -> str:
    """Validate that a bundled asset filename is a clean, flat basename with zero traversal."""
    if (
        not filename
        or "\x00" in filename
        or "/" in filename
        or "\\" in filename
        or filename in (".", "..")
        or ".." in filename
        or not _SAFE_FLAT_FILENAME_RE.match(filename)
    ):
        raise ValueError(f"Unsafe asset filename rejected: {filename!r}")
    return filename


def _copy_assets_to_staging(
    staging_dir: Path,
    *,
    subdomains_src: Optional[Path],
    logos_src: Optional[Path],
) -> Dict[str, int]:
    """Copy valid `*.txt.gz` subdomains and image logos into `<staging_dir>/assets/`."""
    counts = {"subdomains": 0, "logos": 0}

    if subdomains_src is not None and subdomains_src.is_dir():
        dst_sub = staging_dir / "assets" / "subdomains"
        sub_files = [
            f
            for f in sorted(subdomains_src.iterdir())
            if f.is_file() and not f.is_symlink() and f.name.endswith(".txt.gz")
        ]
        if sub_files:
            dst_sub.mkdir(parents=True, exist_ok=True)
            for f in sub_files:
                fname = _validate_safe_flat_filename(f.name)
                shutil.copy2(f, dst_sub / fname)
                counts["subdomains"] += 1

    if logos_src is not None and logos_src.is_dir():
        dst_logo = staging_dir / "assets" / "logos"
        logo_files = [
            f
            for f in sorted(logos_src.iterdir())
            if f.is_file() and not f.is_symlink() and f.suffix.lower() in _LOGO_EXTENSIONS
        ]
        if logo_files:
            dst_logo.mkdir(parents=True, exist_ok=True)
            for f in logo_files:
                fname = _validate_safe_flat_filename(f.name)
                shutil.copy2(f, dst_logo / fname)
                counts["logos"] += 1

    return counts


def _restore_assets_from_staging(
    staging_dir: Path,
    *,
    subdomains_dst: Path,
    logos_dst: Path,
) -> Dict[str, Any]:
    """Atomically restore bundled `assets/subdomains/*` and `assets/logos/*` with traversal checks."""
    restored_sub = 0
    restored_logo = 0

    src_sub = staging_dir / "assets" / "subdomains"
    if src_sub.is_dir():
        dst_sub_resolved = subdomains_dst.resolve()
        sub_entries = [p for p in sorted(src_sub.rglob("*")) if p.is_file() or p.is_symlink()]
        if sub_entries:
            dst_sub_resolved.mkdir(parents=True, exist_ok=True)
            for entry in sub_entries:
                if entry.is_symlink():
                    raise ValueError(f"Symlink forbidden in bundled subdomains: {entry.name!r}")
                rel_parts = entry.relative_to(src_sub).parts
                if len(rel_parts) != 1:
                    raise ValueError(f"Nested path forbidden in bundled subdomains: {rel_parts!r}")
                fname = _validate_safe_flat_filename(rel_parts[0])
                if not fname.endswith(".txt.gz"):
                    raise ValueError(f"Unexpected subdomain asset extension: {fname!r}")
                target = (dst_sub_resolved / fname).resolve()
                if not _is_within_dir(dst_sub_resolved, target):
                    raise ValueError(f"Subdomain restore target escapes destination: {fname!r}")
                with tempfile.NamedTemporaryFile(
                    dir=str(dst_sub_resolved),
                    prefix=f".{fname}.",
                    suffix=".tmp",
                    delete=False,
                ) as tf_s:
                    tmp = Path(tf_s.name)
                try:
                    shutil.copy2(entry, tmp)
                    _fsync_file(tmp)
                    os.replace(tmp, target)
                except Exception:
                    tmp.unlink(missing_ok=True)
                    raise
                restored_sub += 1

    src_logo = staging_dir / "assets" / "logos"
    if src_logo.is_dir():
        dst_logo_resolved = logos_dst.resolve()
        logo_entries = [p for p in sorted(src_logo.rglob("*")) if p.is_file() or p.is_symlink()]
        if logo_entries:
            dst_logo_resolved.mkdir(parents=True, exist_ok=True)
            for entry in logo_entries:
                if entry.is_symlink():
                    raise ValueError(f"Symlink forbidden in bundled logos: {entry.name!r}")
                rel_parts = entry.relative_to(src_logo).parts
                if len(rel_parts) != 1:
                    raise ValueError(f"Nested path forbidden in bundled logos: {rel_parts!r}")
                fname = _validate_safe_flat_filename(rel_parts[0])
                if Path(fname).suffix.lower() not in _LOGO_EXTENSIONS:
                    raise ValueError(f"Unexpected logo asset extension: {fname!r}")
                target = (dst_logo_resolved / fname).resolve()
                if not _is_within_dir(dst_logo_resolved, target):
                    raise ValueError(f"Logo restore target escapes destination: {fname!r}")
                with tempfile.NamedTemporaryFile(
                    dir=str(dst_logo_resolved),
                    prefix=f".{fname}.",
                    suffix=".tmp",
                    delete=False,
                ) as tf_l:
                    tmp = Path(tf_l.name)
                try:
                    shutil.copy2(entry, tmp)
                    _fsync_file(tmp)
                    os.replace(tmp, target)
                except Exception:
                    tmp.unlink(missing_ok=True)
                    raise
                restored_logo += 1

    return {
        "subdomains": restored_sub,
        "logos": restored_logo,
        "subdomains_dir": str(subdomains_dst.resolve()),
        "logos_dir": str(logos_dst.resolve()),
    }


def _resolve_model_meta(conn: sqlite3.Connection, model_id: Optional[str]) -> Optional[Dict[str, Any]]:
    if model_id:
        row = conn.execute(
            "SELECT * FROM embedding_meta WHERE model_id = ?", (model_id,)
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT * FROM embedding_meta ORDER BY is_default DESC, created_at DESC LIMIT 1"
        ).fetchone()
    return dict(row) if row else None


def _write_jsonl_gz(path: Path, rows: Sequence[Dict[str, Any]]) -> Tuple[int, int]:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Deterministic mtime=0 gzip header for reproducible SHA-256 hashes;
    # escape Unicode line-break codepoints so str.splitlines() readers never split a JSONL record.
    with path.open("wb") as raw_f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_f, compresslevel=6, mtime=0) as gz:
            for r in rows:
                line = (
                    json.dumps(r, ensure_ascii=False)
                    .replace("\u0085", "\\u0085")
                    .replace("\u2028", "\\u2028")
                    .replace("\u2029", "\\u2029")
                )
                gz.write((line + "\n").encode("utf-8"))
    return len(rows), path.stat().st_size


def _export_jsonl_files(
    conn: sqlite3.Connection,
    jsonl_dir: Path,
    exclude_private: bool,
) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}

    # reports.jsonl.gz (omit raw_json_gz binary blob; retain raw_json_sha256)
    rep_rows = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, title, program, program_name, severity, weakness, weakness_guess,
                   cve_ids, bounty, bounty_amount, has_bounty, votes, reporter, substate,
                   asset_type, asset, disclosed_at, submitted_at, summary, body,
                   detail_at, detail_status, cvss_score, cvss_vector, cwe_id,
                   h1_weakness_id, original_report_id, visibility, activities_count,
                   attachments_count, raw_json_sha256, updated_at
            FROM reports ORDER BY id
            """
        )
    ]
    n, sz = _write_jsonl_gz(jsonl_dir / "reports.jsonl.gz", rep_rows)
    out["jsonl/reports.jsonl.gz"] = {"records": n, "bytes": sz}

    sec_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT id, report_id, seq, origin, heading, text FROM sections ORDER BY report_id, seq"
        )
    ]
    n, sz = _write_jsonl_gz(jsonl_dir / "sections.jsonl.gz", sec_rows)
    out["jsonl/sections.jsonl.gz"] = {"records": n, "bytes": sz}

    tech_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT id, source, topic, class_id, path, text, url FROM techniques ORDER BY id"
        )
    ]
    n, sz = _write_jsonl_gz(jsonl_dir / "techniques.jsonl.gz", tech_rows)
    out["jsonl/techniques.jsonl.gz"] = {"records": n, "bytes": sz}

    cve_rows = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, name, severity, description, impact, remediation, vendor, product,
                   cpe, cvss, cwe, tags, verified, protocol, refs, template_path,
                   check_summary, kev, kev_added, kev_ransomware, kev_action, epss, epss_pct
            FROM cves ORDER BY kev DESC, COALESCE(epss, 0.0) DESC, id
            """
        )
    ]
    n, sz = _write_jsonl_gz(jsonl_dir / "cves.jsonl.gz", cve_rows)
    out["jsonl/cves.jsonl.gz"] = {"records": n, "bytes": sz}

    # bypasses.jsonl.gz (aggregated tags + refs per tagged/referencing report)
    tags_map: Dict[int, List[str]] = {}
    for r in conn.execute("SELECT report_id, tag FROM report_tags ORDER BY report_id, tag"):
        tags_map.setdefault(int(r["report_id"]), []).append(str(r["tag"]))
    refs_map: Dict[int, List[int]] = {}
    for r in conn.execute("SELECT report_id, ref_id FROM report_refs ORDER BY report_id, ref_id"):
        refs_map.setdefault(int(r["report_id"]), []).append(int(r["ref_id"]))
    bypass_ids = sorted(set(tags_map.keys()) | set(refs_map.keys()))
    bypass_rows: List[Dict[str, Any]] = []
    if bypass_ids:
        rep_meta = {
            int(r["id"]): dict(r)
            for r in conn.execute(
                "SELECT id, title, program, program_name, weakness, weakness_guess, severity, votes FROM reports"
            )
        }
        for rid in bypass_ids:
            rm = rep_meta.get(rid, {})
            bypass_rows.append(
                {
                    "report_id": rid,
                    "title": rm.get("title"),
                    "program": rm.get("program"),
                    "program_name": rm.get("program_name"),
                    "weakness": rm.get("weakness") or rm.get("weakness_guess"),
                    "severity": rm.get("severity"),
                    "votes": rm.get("votes", 0),
                    "tags": tags_map.get(rid, []),
                    "refs": refs_map.get(rid, []),
                }
            )
    n, sz = _write_jsonl_gz(jsonl_dir / "bypasses.jsonl.gz", bypass_rows)
    out["jsonl/bypasses.jsonl.gz"] = {"records": n, "bytes": sz}

    if not exclude_private:
        cd_rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT id, slug, title, program, vuln_class, severity, tags,
                       source_path, content, content_sha256, created_at, updated_at
                FROM custom_docs ORDER BY id
                """
            )
        ]
        if cd_rows:
            n, sz = _write_jsonl_gz(jsonl_dir / "custom_docs.jsonl.gz", cd_rows)
            out["jsonl/custom_docs.jsonl.gz"] = {"records": n, "bytes": sz}

    return out


def _export_vectors(
    conn: sqlite3.Connection,
    vectors_dir: Path,
    model_meta: Optional[Dict[str, Any]],
    exclude_private: bool,
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, int]]:
    """Export raw Int8 binary matrices + single-file ASMIE `asmie_rag_v1.bin`."""
    vectors_dir.mkdir(parents=True, exist_ok=True)
    dim = int(model_meta["dim"]) if model_meta else 384
    model_id = str(model_meta["model_id"]) if model_meta else "none"

    scopes = list(VECTOR_SCOPES_PUBLIC)
    if not exclude_private:
        cd_cnt = conn.execute("SELECT COUNT(*) FROM custom_doc_embeddings").fetchone()[0]
        if cd_cnt > 0:
            scopes.append("custom_docs")

    scope_sql = {
        "reports": ("SELECT report_id AS pk, vector, scale, norm FROM report_embeddings WHERE model_id = ? ORDER BY report_id", True),
        "sections": ("SELECT section_id AS pk, vector, scale, norm FROM section_embeddings WHERE model_id = ? ORDER BY section_id", True),
        "techniques": ("SELECT technique_id AS pk, vector, scale, norm FROM technique_embeddings WHERE model_id = ? ORDER BY technique_id", True),
        "cves": ("SELECT cve_id AS pk, vector, scale, norm FROM cve_embeddings WHERE model_id = ? ORDER BY cve_id", False),
        "custom_docs": ("SELECT doc_id AS pk, vector, scale, norm FROM custom_doc_embeddings WHERE model_id = ? ORDER BY doc_id", True),
    }

    vec_counts: Dict[str, int] = {}
    arag_blobs: List[Tuple[str, int, bytes, bytes, bytes, bytes]] = []

    for scope in scopes:
        sql, is_int_pk = scope_sql[scope]
        rows = conn.execute(sql, (model_id,)).fetchall() if model_meta else []
        ids: List[Any] = []
        q_chunks: List[bytes] = []
        scales_list: List[float] = []
        norms_list: List[float] = []
        id_u64s: List[int] = []

        for r in rows:
            blob = bytes(r["vector"])
            if len(blob) != dim:
                raise ValueError(
                    f"Corrupt vector length in {scope}_embeddings: expected {dim}, got {len(blob)}"
                )
            pk = int(r["pk"]) if is_int_pk else str(r["pk"])
            ids.append(pk)
            id_u64s.append(int(pk) & 0xFFFFFFFFFFFFFFFF if is_int_pk else _fnv1a_64(str(pk)))
            q_chunks.append(blob)
            scales_list.append(float(r["scale"]))
            norms_list.append(float(r["norm"]))

        q_bytes = b"".join(q_chunks)
        scales_bytes = np.asarray(scales_list, dtype="<f4").tobytes()
        norms_bytes = np.asarray(norms_list, dtype="<f4").tobytes()
        ids_u64_bytes = np.asarray(id_u64s, dtype="<u8").tobytes()

        (vectors_dir / f"{scope}.i8.bin").write_bytes(q_bytes)
        (vectors_dir / f"{scope}.scales.f32.bin").write_bytes(scales_bytes)
        (vectors_dir / f"{scope}.norms.f32.bin").write_bytes(norms_bytes)
        ids_payload = {
            "scope": scope,
            "model_id": model_id,
            "dim": dim,
            "dtype": "int8",
            "count": len(ids),
            "ids": ids,
        }
        (vectors_dir / f"{scope}.ids.json").write_text(
            json.dumps(ids_payload, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        vec_counts[scope] = len(ids)
        arag_blobs.append((scope, len(ids), ids_u64_bytes, q_bytes, scales_bytes, norms_bytes))

    # Assemble single-file 64B-aligned `vectors/asmie_rag_v1.bin`
    n_scopes = len(arag_blobs)
    dir_offset = ARAG_HEADER_SIZE
    data_offset = _align64(dir_offset + n_scopes * ARAG_DIR_ENTRY_SIZE)
    cursor = data_offset

    dir_entries: List[bytes] = []
    payload_buf = bytearray()
    total_vectors = 0

    for scope, cnt, ids_b, q_b, sc_b, nm_b in arag_blobs:
        total_vectors += cnt

        def _append_aligned(chunk: bytes) -> int:
            nonlocal cursor
            aligned = _align64(cursor)
            if aligned > cursor:
                payload_buf.extend(b"\x00" * (aligned - cursor))
                cursor = aligned
            off = cursor
            payload_buf.extend(chunk)
            cursor += len(chunk)
            return off

        ids_off = _append_aligned(ids_b)
        q_off = _append_aligned(q_b)
        sc_off = _append_aligned(sc_b)
        nm_off = _append_aligned(nm_b)

        sname = scope.encode("ascii")[:15].ljust(16, b"\x00")
        dir_entries.append(ARAG_DIR_STRUCT.pack(sname, cnt, ids_off, q_off, sc_off, nm_off, 0))

    mtag = model_id.encode("ascii", errors="ignore")[:15].ljust(16, b"\x00")
    hdr = ARAG_HDR_STRUCT.pack(
        ARAG_MAGIC,
        ARAG_VERSION,
        ARAG_HEADER_SIZE,
        dim,
        n_scopes,
        ARAG_FLAG_INT8_NORM | ARAG_FLAG_HAS_SHA256,
        0,
        total_vectors,
        dir_offset,
        data_offset,
        mtag,
    )

    body = bytearray(hdr)
    for de in dir_entries:
        body.extend(de)
    if len(body) < data_offset:
        body.extend(b"\x00" * (data_offset - len(body)))
    body.extend(payload_buf)
    trailer_sha = hashlib.sha256(body).digest()
    body.extend(trailer_sha)

    arag_path = vectors_dir / "asmie_rag_v1.bin"
    arag_path.write_bytes(body)

    vec_meta: Dict[str, Dict[str, Any]] = {}
    for scope in scopes:
        vec_meta[scope] = {
            "count": vec_counts[scope],
            "dim": dim,
            "i8_file": f"vectors/{scope}.i8.bin",
            "scales_file": f"vectors/{scope}.scales.f32.bin",
            "norms_file": f"vectors/{scope}.norms.f32.bin",
            "ids_file": f"vectors/{scope}.ids.json",
        }
    return vec_meta, vec_counts


def _run_fts_integrity_checks(conn: sqlite3.Connection) -> Dict[str, str]:
    results: Dict[str, str] = {}
    for fts in FTS_TABLES:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (fts,)
        ).fetchone()
        if exists:
            conn.execute(f"INSERT INTO {fts}({fts}) VALUES ('integrity-check')")  # nosec B608
            results[fts] = "ok"
    return results


def _run_fts_readonly_structural_checks(conn: sqlite3.Connection) -> Dict[str, str]:
    """Zero-copy read-only FTS5 integrity & docsize parity check safe on `?mode=ro&immutable=1`."""
    results: Dict[str, str] = {}
    for fts in FTS_TABLES:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (fts,)
        ).fetchone()
        if not exists:
            continue
        base_tbl = _FTS_BASE_TABLE_MAP.get(fts)
        # Verify shadow tables (`_config`, `_data`, `_idx`, `_docsize`) are readable
        conn.execute(f"SELECT COUNT(*) FROM {fts}_config").fetchone()  # nosec B608
        conn.execute(f"SELECT COUNT(*) FROM {fts}_data").fetchone()  # nosec B608
        conn.execute(f"SELECT COUNT(*) FROM {fts}_idx").fetchone()  # nosec B608
        docsize_cnt = int(conn.execute(f"SELECT COUNT(*) FROM {fts}_docsize").fetchone()[0])  # nosec B608
        if base_tbl and _table_exists(conn, base_tbl):
            base_cnt = int(conn.execute(f"SELECT COUNT(*) FROM {base_tbl}").fetchone()[0])  # nosec B608
            if docsize_cnt != base_cnt:
                raise RuntimeError(
                    f"FTS5 {fts} docsize count ({docsize_cnt}) != base table {base_tbl} count ({base_cnt})"
                )
        conn.execute(f"SELECT rowid FROM {fts} LIMIT 1").fetchone()  # nosec B608
        results[fts] = "ok"
    return results


def export_pack(
    db_path: Path | str,
    out_dir: Path | str,
    *,
    pack_id: Optional[str] = None,
    model_id: Optional[str] = None,
    exclude_private: bool = True,
    include_assets: bool = True,
    logos_dir: Optional[Path | str] = None,
    subdomains_dir: Optional[Path | str] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """Export a 360-degree self-contained Portable Knowledge Pack with SHA-256 manifest."""
    t0 = time.perf_counter()
    db_p = Path(db_path).resolve()
    if not db_p.is_file():
        raise FileNotFoundError(f"SQLite DB not found: {db_p}")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    eff_pack_id = pack_id or f"boresight-pack-{stamp}"
    out_root = Path(out_dir).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    # If caller passed `data/portable`, place pack in `data/portable/<pack_id>`;
    # if caller passed an explicit leaf name (like `/tmp/my-pack`), write directly there.
    if out_root.name == "portable":
        pack_dir = out_root / eff_pack_id
    else:
        pack_dir = out_root

    if pack_dir.exists():
        shutil.rmtree(pack_dir)
    pack_dir.mkdir(parents=True, exist_ok=True)
    jsonl_dir = pack_dir / "jsonl"
    vectors_dir = pack_dir / "vectors"

    exported_db = pack_dir / "boresight.db"

    # 1. Online backup snapshot from live WAL DB (safe while background fetchers write)
    src_conn = _connect_rw(db_p)
    try:
        dst_conn = sqlite3.connect(str(exported_db), timeout=30.0)
        try:
            src_conn.backup(dst_conn, pages=256, sleep=0.01)
        finally:
            dst_conn.close()

        # 2. Clean up exported snapshot: strip private tables, enforce ALL canonical indexes, DELETE journal + VACUUM
        clean_conn = sqlite3.connect(str(exported_db), timeout=30.0, isolation_level=None)
        clean_conn.row_factory = sqlite3.Row
        try:
            clean_conn.execute("PRAGMA foreign_keys = ON;")
            if exclude_private:
                clean_conn.execute("BEGIN;")
                try:
                    if _table_exists(clean_conn, "custom_doc_embeddings"):
                        clean_conn.execute("DELETE FROM custom_doc_embeddings;")
                    if _table_exists(clean_conn, "custom_docs"):
                        clean_conn.execute("DELETE FROM custom_docs;")
                    if _table_exists(clean_conn, "engagement_artifacts"):
                        clean_conn.execute("DELETE FROM engagement_artifacts;")
                    if _table_exists(clean_conn, "engagements"):
                        clean_conn.execute("DELETE FROM engagements;")
                    if _table_exists(clean_conn, "tool_receipts"):
                        clean_conn.execute("DELETE FROM tool_receipts;")
                    if _table_exists(clean_conn, "agent_messages"):
                        clean_conn.execute("DELETE FROM agent_messages;")
                    if _table_exists(clean_conn, "agent_memory"):
                        clean_conn.execute("DELETE FROM agent_memory;")
                    if _table_exists(clean_conn, "agent_sessions"):
                        clean_conn.execute("DELETE FROM agent_sessions;")
                    if _table_exists(clean_conn, "custom_docs_fts"):
                        clean_conn.execute("INSERT INTO custom_docs_fts(custom_docs_fts) VALUES ('rebuild');")
                    clean_conn.execute("COMMIT;")
                except Exception:
                    clean_conn.execute("ROLLBACK;")
                    raise

            # Ensure ALL canonical SQLite indexes exist BEFORE VACUUM + ANALYZE
            ensured_indexes = _ensure_canonical_indexes(clean_conn)

            # Verify exported DB integrity BEFORE finalizing DELETE + VACUUM
            ic = clean_conn.execute("PRAGMA integrity_check;").fetchone()[0]
            if ic != "ok":
                raise RuntimeError(f"Exported DB integrity_check failed: {ic}")
            fk = clean_conn.execute("PRAGMA foreign_key_check;").fetchall()
            if fk:
                raise RuntimeError(f"Exported DB foreign_key_check failed ({len(fk)} violations)")
            _run_fts_integrity_checks(clean_conn)

            clean_conn.execute("PRAGMA journal_mode = DELETE;")
            clean_conn.execute("VACUUM;")
            clean_conn.execute("ANALYZE;")

            # Collect table counts & embedder metadata from the clean snapshot
            model_meta = _resolve_model_meta(clean_conn, model_id)
            meta_row = clean_conn.execute("SELECT v FROM meta WHERE k = 'data_at'").fetchone()
            db_data_at = meta_row["v"] if meta_row else _utc_now()

            table_counts: Dict[str, int] = {}
            for tbl in (
                "reports",
                "programs",
                "program_assets",
                "sections",
                "report_tags",
                "report_refs",
                "techniques",
                "cves",
                "cve_info",
                "cve_map",
                "custom_docs",
                "report_embeddings",
                "section_embeddings",
                "technique_embeddings",
                "cve_embeddings",
                "custom_doc_embeddings",
            ):
                table_counts[tbl] = int(clean_conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])  # nosec B608

            for opt_tbl in ("entity_links", "osv_advisories"):
                if _table_exists(clean_conn, opt_tbl):
                    table_counts[opt_tbl] = int(
                        clean_conn.execute(f"SELECT COUNT(*) FROM {opt_tbl}").fetchone()[0]  # nosec B608
                    )

            techniques_by_source: Dict[str, int] = {
                str(r[0]): int(r[1])
                for r in clean_conn.execute(
                    "SELECT source, COUNT(*) FROM techniques GROUP BY source ORDER BY COUNT(*) DESC, source"
                )
            }

            # 3. Export JSONL.gz + raw Int8 matrices + ASMIE examples/19 `asmie_rag_v1.bin`
            if progress_cb:
                progress_cb(f"[pack] Exporting JSONL.gz & Int8 binary vector matrices -> {pack_dir}")
            jsonl_info = _export_jsonl_files(clean_conn, jsonl_dir, exclude_private=exclude_private)
            vec_meta, vec_counts = _export_vectors(
                clean_conn, vectors_dir, model_meta, exclude_private=exclude_private
            )
        finally:
            clean_conn.close()

        # Ensure zero WAL/SHM sidecars remain next to boresight.db
        for sidecar in (Path(f"{exported_db}-wal"), Path(f"{exported_db}-shm")):
            if sidecar.exists():
                sidecar.unlink()

        # 3b. Bundle subdomains & logos under assets/ when include_assets=True
        assets_counts: Dict[str, int] = {"subdomains": 0, "logos": 0}
        if include_assets:
            sub_src = (
                Path(subdomains_dir).expanduser().resolve()
                if subdomains_dir is not None
                else (db_p.parent / "subdomains")
            )
            logo_src = (
                Path(logos_dir).expanduser().resolve()
                if logos_dir is not None
                else (db_p.parent / "logos")
            )
            if progress_cb:
                progress_cb(f"[pack] Bundling offline assets (subdomains={sub_src}, logos={logo_src})")
            assets_counts = _copy_assets_to_staging(
                pack_dir,
                subdomains_src=sub_src,
                logos_src=logo_src,
            )

        # 4. Compute SHA-256 of EVERY single file inside pack_dir
        files_manifest: Dict[str, Dict[str, Any]] = {}
        for fpath in sorted(pack_dir.rglob("*")):
            if not fpath.is_file() or fpath.name == "manifest.json":
                continue
            rel = fpath.relative_to(pack_dir).as_posix()
            entry: Dict[str, Any] = {
                "sha256": _sha256_file(fpath),
                "bytes": fpath.stat().st_size,
            }
            if rel in jsonl_info:
                entry["records"] = jsonl_info[rel]["records"]
            files_manifest[rel] = entry

        db_sha256 = files_manifest["boresight.db"]["sha256"]
        total_pack_bytes = sum(v["bytes"] for v in files_manifest.values())

        manifest: Dict[str, Any] = {
            "schema": "boresight-portable-pack-v1",
            "format_version": "1.0",
            "pack_id": eff_pack_id,
            "created_at": _utc_now(),
            "db_data_at": db_data_at,
            "exclude_private": bool(exclude_private),
            "include_assets": bool(include_assets),
            "assets_counts": assets_counts,
            "canonical_indexes_ensured": len(ensured_indexes),
            "embedder": model_meta,
            "table_counts": table_counts,
            "techniques_by_source": techniques_by_source,
            "vector_scopes": vec_meta,
            "vector_counts": vec_counts,
            "asmie_rag_v1": {
                "file": "vectors/asmie_rag_v1.bin",
                "magic": "ARAG",
                "version": ARAG_VERSION,
                "header_bytes": ARAG_HEADER_SIZE,
                "dir_entry_bytes": ARAG_DIR_ENTRY_SIZE,
                "alignment_bytes": 64,
                "quantization": "symmetric_int8_with_f32_scale_and_norm_q (ASMIE examples/19 compatible)",
                "has_trailing_sha256": True,
            },
            "total_bytes": total_pack_bytes,
            "elapsed_sec": round(time.perf_counter() - t0, 3),
            "files": files_manifest,
        }

        manifest_path = pack_dir / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        manifest_sha256 = _sha256_file(manifest_path)

        # Update `data/portable/latest` symlink when writing inside `data/portable/`
        # Fallback to `latest.txt` pointer file on platforms without symlink privileges (e.g. Windows).
        if out_root.name == "portable":
            latest_link = out_root / "latest"
            try:
                if latest_link.is_symlink() or latest_link.exists():
                    if latest_link.is_dir() and not latest_link.is_symlink():
                        shutil.rmtree(latest_link)
                    else:
                        latest_link.unlink()
                latest_link.symlink_to(pack_dir.name)
            except OSError:
                (out_root / "latest.txt").write_text(pack_dir.name + "\n", encoding="utf-8")

        # 5. Record provenance row in source DB's `portable_packs` table
        stats_payload = {
            "table_counts": table_counts,
            "vector_counts": vec_counts,
            "assets_counts": assets_counts,
            "total_bytes": total_pack_bytes,
            "exclude_private": bool(exclude_private),
        }
        if _table_exists(src_conn, "portable_packs"):
            with src_conn:
                src_conn.execute(
                    """
                    INSERT INTO portable_packs (
                        pack_id, format_version, output_dir, db_sha256, manifest_sha256, stats_json
                    ) VALUES (?, '1.0', ?, ?, ?, ?)
                    ON CONFLICT(pack_id) DO UPDATE SET
                        output_dir = excluded.output_dir,
                        db_sha256 = excluded.db_sha256,
                        manifest_sha256 = excluded.manifest_sha256,
                        stats_json = excluded.stats_json
                    """,
                    (
                        eff_pack_id,
                        str(pack_dir),
                        db_sha256,
                        manifest_sha256,
                        json.dumps(stats_payload, sort_keys=True),
                    ),
                )

        manifest["pack_dir"] = str(pack_dir)
        manifest["db_sha256"] = db_sha256
        manifest["manifest_sha256"] = manifest_sha256
        return manifest
    finally:
        src_conn.close()


def _verify_arag_binary(arag_path: Path, expected_counts: Dict[str, int], expected_dim: int) -> Dict[str, Any]:
    raw = arag_path.read_bytes()
    if len(raw) < ARAG_HEADER_SIZE + 32:
        raise ValueError(f"asmie_rag_v1.bin truncated ({len(raw)} B)")

    magic, ver, hdr_sz, dim, n_scopes, flags, _res, total_vecs, dir_off, data_off, mtag = (
        ARAG_HDR_STRUCT.unpack_from(raw, 0)
    )
    if magic != ARAG_MAGIC or ver != ARAG_VERSION or hdr_sz != ARAG_HEADER_SIZE:
        raise ValueError(f"Invalid ARAG header: magic={magic!r} ver={ver} hdr_sz={hdr_sz}")
    if dim != expected_dim:
        raise ValueError(f"ARAG dim mismatch: {dim} != {expected_dim}")
    if (flags & ARAG_FLAG_HAS_SHA256) != 0:
        got_sha = raw[-32:]
        calc_sha = hashlib.sha256(raw[:-32]).digest()
        if got_sha != calc_sha:
            raise ValueError("ARAG trailing SHA-256 mismatch!")

    scopes_found: Dict[str, int] = {}
    sum_cnt = 0
    end_payload = len(raw) - (32 if (flags & ARAG_FLAG_HAS_SHA256) else 0)
    for i in range(n_scopes):
        off = dir_off + i * ARAG_DIR_ENTRY_SIZE
        sname_b, cnt, ids_off, q_off, sc_off, nm_off, _ = ARAG_DIR_STRUCT.unpack_from(raw, off)
        sname = sname_b.split(b"\x00", 1)[0].decode("ascii")
        for ptr_name, ptr, length in (
            ("ids", ids_off, cnt * 8),
            ("q", q_off, cnt * dim),
            ("scales", sc_off, cnt * 4),
            ("norms", nm_off, cnt * 4),
        ):
            if (ptr & 63) != 0:
                raise ValueError(f"ARAG {sname}.{ptr_name} offset {ptr} not 64B aligned")
            if ptr < data_off or ptr + length > end_payload:
                raise ValueError(f"ARAG {sname}.{ptr_name} span [{ptr}, {ptr+length}) out of bounds")
        scopes_found[sname] = cnt
        sum_cnt += cnt

    if sum_cnt != total_vecs:
        raise ValueError(f"ARAG total_vectors mismatch: header={total_vecs} sum={sum_cnt}")
    for sname, exp_c in expected_counts.items():
        if scopes_found.get(sname) != exp_c:
            raise ValueError(f"ARAG scope {sname} count mismatch: {scopes_found.get(sname)} != {exp_c}")

    return {
        "valid": True,
        "dim": dim,
        "total_vectors": total_vecs,
        "scopes": scopes_found,
        "model_tag": mtag.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
    }


def _verify_directory_manifest_files(
    root_dir: Path,
    files_spec: Dict[str, Dict[str, Any]],
    *,
    manifest_filename: str,
) -> Tuple[int, List[str], List[str]]:
    """Verify every manifest entry's path safety, size, SHA-256, and reject unmanifested files/symlinks."""
    errors: List[str] = []
    unmanifested_files: List[str] = []
    verified_files = 0
    normalized_manifest_keys: Set[str] = set()

    for rel, info in files_spec.items():
        try:
            rel_clean = _validate_archive_member_name(rel).as_posix()
        except ValueError as exc:
            errors.append(f"Unsafe manifest path {rel!r}: {exc}")
            continue
        if rel_clean in (".", manifest_filename):
            errors.append(f"Invalid manifest entry path: {rel!r}")
            continue
        normalized_manifest_keys.add(rel_clean)
        fpath = root_dir / rel_clean
        if fpath.is_symlink():
            errors.append(f"Symlink forbidden for manifest entry: {rel_clean}")
            continue
        if not _is_within_dir(root_dir, fpath):
            errors.append(f"Manifest entry escapes root directory: {rel_clean}")
            continue
        if not fpath.is_file():
            errors.append(f"Missing file: {rel_clean}")
            continue
        actual_bytes = fpath.stat().st_size
        if actual_bytes != int(info["bytes"]):
            errors.append(f"Size mismatch for {rel_clean}: expected {info['bytes']}, got {actual_bytes}")
            continue
        actual_sha = _sha256_file(fpath)
        if not hmac.compare_digest(actual_sha.lower(), str(info["sha256"]).strip().lower()):
            errors.append(f"SHA-256 mismatch for {rel_clean}: expected {info['sha256']}, got {actual_sha}")
            continue
        verified_files += 1

    # Walk directory to detect unmanifested extra files or symlinks
    for entry in sorted(root_dir.rglob("*")):
        rel = entry.relative_to(root_dir).as_posix()
        if entry.is_symlink():
            errors.append(f"Unexpected symlink inside package: {rel}")
            continue
        if entry.is_file():
            if rel == manifest_filename:
                continue
            if rel not in normalized_manifest_keys:
                unmanifested_files.append(rel)
                errors.append(f"Unmanifested extra file inside package: {rel}")

    return verified_files, unmanifested_files, errors


def verify_pack(
    pack_dir: Path | str,
    *,
    expected_manifest_sha256: Optional[str] = None,
    check_indexes: bool = True,
    work_dir: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Cryptographically and structurally verify a Portable Knowledge Pack.

    Eliminates 64 MiB `/tmp` ENOSPC crashes by opening `boresight.db` via a pinned
    read-only FD (`?mode=ro&immutable=1`) and hashing that exact FD (closing TOCTOU).
    Full copy-based FTS5 `integrity-check` runs in `BORESIGHT_WORK_DIR` (or tempdir)
    only when sufficient disk headroom exists; otherwise zero-copy immutable FTS5
    structural & docsize parity verification runs directly on the pinned FD.
    """
    pdir = Path(pack_dir).resolve()
    manifest_path = pdir / "manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise FileNotFoundError(f"manifest.json not found in {pdir}")

    actual_manifest_sha256 = _sha256_file(manifest_path)
    errors: List[str] = []

    if expected_manifest_sha256 is not None:
        exp_sha = expected_manifest_sha256.strip().lower()
        if not hmac.compare_digest(actual_manifest_sha256.lower(), exp_sha):
            errors.append(
                f"Manifest SHA-256 mismatch: expected {exp_sha}, got {actual_manifest_sha256}"
            )

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files_spec: Dict[str, Dict[str, Any]] = manifest.get("files") or {}
    if not files_spec:
        raise ValueError("manifest.json contains no file entries")

    # 1. Verify EVERY listed file exists, size & SHA-256 match, and reject unmanifested extras/symlinks
    verified_files, unmanifested_files, file_errors = _verify_directory_manifest_files(
        pdir, files_spec, manifest_filename="manifest.json"
    )
    errors.extend(file_errors)

    # 2. Verify SQLite integrity + schema allowlist + index parity + FK check + all 6 FTS5 checks
    # Pin boresight.db via an open O_RDONLY|O_NOFOLLOW FD and re-verify its exact digest (zero TOCTOU).
    db_file = pdir / "boresight.db"
    db_checks: Dict[str, Any] = {}
    if db_file.is_file() and not db_file.is_symlink():
        schema_violations: List[str] = []
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        db_fd: Optional[int] = None
        try:
            db_fd = os.open(str(db_file), open_flags)
            pinned_sha, pinned_size = _sha256_fd(db_fd)
            db_spec = files_spec.get("boresight.db") or {}
            exp_db_sha = str(db_spec.get("sha256") or "").strip().lower()
            if exp_db_sha and not hmac.compare_digest(pinned_sha.lower(), exp_db_sha):
                errors.append(
                    f"TOCTOU/SHA-256 mismatch on pinned boresight.db FD: expected {exp_db_sha}, got {pinned_sha}"
                )
            db_checks["pinned_sha256"] = pinned_sha

            proc_fd_path = Path(f"/proc/self/fd/{db_fd}")
            if sys.platform.startswith("linux") and proc_fd_path.exists():
                ro_uri = f"file:/proc/self/fd/{db_fd}?mode=ro&immutable=1"
            else:
                ro_uri = _sqlite_ro_uri(db_file, immutable=True)

            ro_conn = sqlite3.connect(ro_uri, uri=True)
            try:
                ro_conn.execute("PRAGMA trusted_schema = OFF;")
                schema_violations = _audit_sqlite_schema_allowlist(ro_conn)
                db_checks["trusted_schema"] = "OFF"
                db_checks["unexpected_schema_objects"] = schema_violations
                if schema_violations:
                    errors.append(
                        f"Untrusted SQLite schema objects detected ({len(schema_violations)}): "
                        + "; ".join(schema_violations[:10])
                    )

                if check_indexes:
                    missing_indexes = _check_canonical_index_parity(ro_conn)
                    db_checks["missing_indexes"] = missing_indexes
                    db_checks["index_parity"] = len(missing_indexes) == 0
                    if missing_indexes:
                        errors.append(
                            f"Missing canonical SQLite indexes ({len(missing_indexes)}): "
                            + ", ".join(missing_indexes)
                        )
                else:
                    db_checks["missing_indexes"] = []
                    db_checks["index_parity"] = None

                ic = ro_conn.execute("PRAGMA integrity_check;").fetchone()[0]
                fk = ro_conn.execute("PRAGMA foreign_key_check;").fetchall()
                jm = ro_conn.execute("PRAGMA journal_mode;").fetchone()[0]
                db_checks["integrity_check"] = ic
                db_checks["foreign_key_violations"] = len(fk)
                db_checks["journal_mode"] = jm
                if ic != "ok":
                    errors.append(f"PRAGMA integrity_check failed: {ic}")
                if fk:
                    errors.append(f"PRAGMA foreign_key_check found {len(fk)} violations")

                if not schema_violations:
                    try:
                        db_checks["fts5"] = _run_fts_readonly_structural_checks(ro_conn)
                        db_checks["fts5_mode"] = "readonly_immutable"
                    except Exception as exc:
                        errors.append(f"FTS5 read-only integrity-check failed: {exc}")
            finally:
                ro_conn.close()

            # Optional full FTS5 write-command integrity-check on a hash-verified copy
            # ONLY when scratch dir has headroom (prevents 64 MiB /tmp ENOSPC in Docker/K8s).
            skip_copy = os.environ.get("BORESIGHT_VERIFY_NO_COPY", "0").strip().lower() in (
                "1",
                "true",
                "yes",
            )
            if not schema_violations and not skip_copy:
                explicit_work = Path(work_dir).expanduser().resolve() if work_dir is not None else _resolve_work_dir()
                scratch_base = explicit_work if explicit_work is not None else Path(tempfile.gettempdir())
                if explicit_work is not None:
                    scratch_base.mkdir(parents=True, exist_ok=True)
                headroom_needed = pinned_size + (64 * 1024 * 1024)
                if _has_disk_headroom(scratch_base, headroom_needed):
                    try:
                        with tempfile.TemporaryDirectory(
                            prefix="boresight_verify_",
                            dir=str(scratch_base),
                        ) as td:
                            tmp_db = Path(td) / "check.db"
                            copy_sha, _copy_sz = _copy_fd_and_hash(db_fd, tmp_db)
                            if not hmac.compare_digest(copy_sha.lower(), pinned_sha.lower()):
                                errors.append("Pinned copy SHA-256 mismatch during FTS5 verification")
                            else:
                                rw_tmp = sqlite3.connect(str(tmp_db))
                                try:
                                    rw_tmp.execute("PRAGMA trusted_schema = OFF;")
                                    db_checks["fts5"] = _run_fts_integrity_checks(rw_tmp)
                                    db_checks["fts5_mode"] = "full_copy_verified"
                                except Exception as exc:
                                    errors.append(f"FTS5 integrity-check failed: {exc}")
                                finally:
                                    rw_tmp.close()
                    except OSError as exc:
                        if exc.errno != errno.ENOSPC:
                            errors.append(f"FTS5 temp copy failed: {exc}")
        except OSError as exc:
            errors.append(f"Failed to open boresight.db safely: {exc}")
        finally:
            if db_fd is not None:
                os.close(db_fd)
    else:
        errors.append("Missing boresight.db")

    # 3. Verify raw Int8 vector matrices match ids.json & dim
    vec_scopes: Dict[str, Dict[str, Any]] = manifest.get("vector_scopes") or {}
    expected_counts: Dict[str, int] = {}
    expected_dim = int((manifest.get("embedder") or {}).get("dim", 384))
    for scope, vinfo in vec_scopes.items():
        dim = int(vinfo["dim"])
        expected_dim = dim
        ids_path = pdir / vinfo["ids_file"]
        i8_path = pdir / vinfo["i8_file"]
        sc_path = pdir / vinfo["scales_file"]
        nm_path = pdir / vinfo["norms_file"]
        if not (ids_path.is_file() and i8_path.is_file() and sc_path.is_file() and nm_path.is_file()):
            errors.append(f"Missing vector files for scope {scope}")
            continue
        ids_obj = json.loads(ids_path.read_text(encoding="utf-8"))
        cnt = len(ids_obj["ids"])
        expected_counts[scope] = cnt
        if cnt != int(vinfo["count"]) or cnt != int(ids_obj["count"]):
            errors.append(f"Vector ID count mismatch in {scope}: ids={cnt}, manifest={vinfo['count']}")
        i8_sz = i8_path.stat().st_size
        sc_sz = sc_path.stat().st_size
        nm_sz = nm_path.stat().st_size
        if i8_sz != cnt * dim:
            errors.append(f"{scope}.i8.bin size {i8_sz} != {cnt} * {dim}")
        if sc_sz != cnt * 4:
            errors.append(f"{scope}.scales.f32.bin size {sc_sz} != {cnt} * 4")
        if nm_sz != cnt * 4:
            errors.append(f"{scope}.norms.f32.bin size {nm_sz} != {cnt} * 4")

    # 4. Verify single-file ASMIE `vectors/asmie_rag_v1.bin`
    arag_check: Dict[str, Any] = {}
    arag_path = pdir / "vectors" / "asmie_rag_v1.bin"
    if arag_path.is_file() and not arag_path.is_symlink():
        try:
            arag_check = _verify_arag_binary(arag_path, expected_counts, expected_dim)
        except Exception as exc:
            errors.append(f"asmie_rag_v1.bin verification failed: {exc}")
    else:
        errors.append("Missing vectors/asmie_rag_v1.bin")

    result = {
        "pack_dir": str(pdir),
        "pack_id": manifest.get("pack_id"),
        "manifest_sha256": actual_manifest_sha256,
        "passed": len(errors) == 0,
        "verified_files": verified_files,
        "total_manifest_files": len(files_spec),
        "unmanifested_files": unmanifested_files,
        "assets_counts": manifest.get("assets_counts") or {"subdomains": 0, "logos": 0},
        "db_checks": db_checks,
        "vector_counts": expected_counts,
        "asmie_rag_v1": arag_check,
        "errors": errors,
    }
    return result


def _is_within_dir(base_dir: Path, target: Path) -> bool:
    try:
        target.resolve().relative_to(base_dir.resolve())
        return True
    except ValueError:
        return False


def _validate_archive_member_name(name: str) -> Path:
    if not name or "\x00" in name:
        raise ValueError(f"Unsafe archive entry name: {name!r}")
    norm = name.replace("\\", "/")
    if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
        raise ValueError(f"Absolute path forbidden in pack archive: {name!r}")
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError(f"Path traversal ('..') forbidden in pack archive: {name!r}")
    return Path(*parts) if parts else Path(".")


def _ensure_no_symlink_ancestors(base_dir: Path, target: Path) -> None:
    cur = target
    base_res = base_dir.resolve()
    while True:
        if cur.is_symlink():
            raise ValueError(f"Symlink ancestor forbidden during extraction: {cur}")
        if cur == base_res or cur.parent == cur:
            break
        cur = cur.parent


def _copy_stream_bounded(
    src_f: Any,
    dst_path: Path,
    *,
    remaining_bytes: int,
    max_limit: int,
) -> int:
    """Stream-copy decompressed bytes while enforcing an exact byte cap on actual bytes read."""
    written = 0
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with dst_path.open("wb") as dst_f:
            while True:
                to_read = min(_STREAM_CHUNK_BYTES, remaining_bytes - written + 1)
                chunk = src_f.read(to_read)
                if not chunk:
                    break
                written += len(chunk)
                if written > remaining_bytes:
                    raise ValueError(
                        f"Pack archive exceeds maximum uncompressed size limit ({max_limit} bytes)."
                    )
                dst_f.write(chunk)
    except Exception:
        try:
            dst_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return written


def _extract_pack_archive(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_bytes: Optional[int] = None,
    required_manifest: str = "manifest.json",
) -> Path:
    """Safely extract a `.tar.gz`/`.tgz`/`.tar` or `.zip` archive with zip-slip/tar-slip & actual-byte zip-bomb guards."""
    dest_resolved = dest_dir.resolve()
    name_low = archive_path.name.lower()
    limit_bytes = MAX_IMPORT_ARCHIVE_BYTES if max_bytes is None else int(max_bytes)
    if limit_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    total_extracted = 0
    file_count = 0

    if name_low.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                file_count += 1
                if file_count > MAX_IMPORT_ARCHIVE_FILES:
                    raise ValueError("Pack archive exceeds maximum member file count.")
                # Reject ALL non-regular unix modes (symlinks 0o120000, FIFOs 0o010000,
                # char devices 0o020000, block devices 0o060000, sockets 0o140000)
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    raise ValueError(f"Symlinks are forbidden in pack archive: {info.filename!r}")
                if unix_mode != 0:
                    if info.is_dir():
                        if unix_mode != 0o040000:
                            raise ValueError(
                                f"Non-directory unix mode ({oct(unix_mode)}) forbidden in pack archive: {info.filename!r}"
                            )
                    elif unix_mode != 0o100000:
                        raise ValueError(
                            f"Non-regular file mode ({oct(unix_mode)}) forbidden in pack archive: {info.filename!r}"
                        )
                rel = _validate_archive_member_name(info.filename)
                if rel == Path("."):
                    continue
                target = (dest_resolved / rel).resolve()
                if not _is_within_dir(dest_resolved, target):
                    raise ValueError(f"Zip-slip target escapes extraction root: {info.filename!r}")
                _ensure_no_symlink_ancestors(dest_resolved, target)
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if int(info.file_size) < 0 or (int(info.file_size) == 0 and int(info.compress_size) > 2):
                    raise ValueError(
                        f"Suspicious zip member header size in pack archive: {info.filename!r}"
                    )
                if int(info.file_size) > limit_bytes - total_extracted:
                    raise ValueError(
                        f"Pack archive exceeds maximum uncompressed size limit ({limit_bytes} bytes)."
                    )
                with zf.open(info, "r") as src_f:
                    written = _copy_stream_bounded(
                        src_f,
                        target,
                        remaining_bytes=limit_bytes - total_extracted,
                        max_limit=limit_bytes,
                    )
                total_extracted += written
    elif name_low.endswith((".tar.gz", ".tgz", ".tar")):
        with tarfile.open(archive_path, "r:*") as tf:
            # Stream tar headers lazily to prevent header-flood OOM before member-count cap
            while (member := tf.next()) is not None:
                file_count += 1
                if file_count > MAX_IMPORT_ARCHIVE_FILES:
                    raise ValueError("Pack archive exceeds maximum member file count.")
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    raise ValueError(f"Links/special files are forbidden in pack archive: {member.name!r}")
                rel = _validate_archive_member_name(member.name)
                if rel == Path("."):
                    continue
                target = (dest_resolved / rel).resolve()
                if not _is_within_dir(dest_resolved, target):
                    raise ValueError(f"Tar-slip target escapes extraction root: {member.name!r}")
                _ensure_no_symlink_ancestors(dest_resolved, target)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    raise ValueError(f"Unsupported non-regular member in pack archive: {member.name!r}")
                if int(member.size) > limit_bytes - total_extracted:
                    raise ValueError(
                        f"Pack archive exceeds maximum uncompressed size limit ({limit_bytes} bytes)."
                    )
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                with extracted:
                    written = _copy_stream_bounded(
                        extracted,
                        target,
                        remaining_bytes=limit_bytes - total_extracted,
                        max_limit=limit_bytes,
                    )
                total_extracted += written
    else:
        raise ValueError(f"Unsupported pack archive format: {archive_path.name}")

    if (dest_resolved / required_manifest).is_file():
        return dest_resolved
    subdirs = [p for p in dest_resolved.iterdir() if p.is_dir() and (p / required_manifest).is_file()]
    if len(subdirs) == 1:
        return subdirs[0]
    raise FileNotFoundError(
        f"Extracted archive {archive_path.name} does not contain a valid {required_manifest}"
    )


def _stage_validated_sqlite(src_db: Path, target_dir: Path, name_prefix: str) -> Path:
    """Stage `src_db` into a unique O_EXCL temp file in `target_dir`, audit under trusted_schema=OFF, and fsync."""
    target_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        dir=str(target_dir),
        prefix=f".{name_prefix}.restore.",
        suffix=".tmp",
        delete=False,
    ) as tf:
        tmp_dst = Path(tf.name)
    try:
        shutil.copy2(src_db, tmp_dst)
        conn = sqlite3.connect(str(tmp_dst), timeout=30.0, isolation_level=None)
        try:
            # ALWAYS disable trusted_schema BEFORE integrity_check or schema inspection
            conn.execute("PRAGMA trusted_schema = OFF;")
            violations = _audit_sqlite_schema_allowlist(conn)
            if violations:
                raise RuntimeError(
                    f"Restored DB failed schema allowlist: {'; '.join(violations[:10])}"
                )
            ic = conn.execute("PRAGMA integrity_check;").fetchone()[0]
            if ic != "ok":
                raise RuntimeError(f"Restored DB failed integrity_check: {ic}")
            # Keep staged file in DELETE journal mode so bytes 18-19 are (1, 1) during swap;
            # SQLite will never replay stale -wal frames onto the swapped file before WAL re-enable.
            conn.execute("PRAGMA journal_mode = DELETE;")
        finally:
            conn.close()
        for sc in (Path(f"{tmp_dst}-wal"), Path(f"{tmp_dst}-shm")):
            sc.unlink(missing_ok=True)
        _fsync_file(tmp_dst)
        return tmp_dst
    except Exception:
        for sc in (tmp_dst, Path(f"{tmp_dst}-wal"), Path(f"{tmp_dst}-shm")):
            sc.unlink(missing_ok=True)
        raise


def _finalize_wal_post_swap(dst_db: Path) -> None:
    """Clean orphaned sidecars AFTER swap and re-enable WAL mode safely."""
    for sc in (Path(f"{dst_db}-wal"), Path(f"{dst_db}-shm")):
        sc.unlink(missing_ok=True)
    conn = sqlite3.connect(str(dst_db), timeout=30.0)
    try:
        conn.execute("PRAGMA trusted_schema = OFF;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
    finally:
        conn.close()
    _fsync_dir(dst_db.parent)


def _atomic_restore_sqlite(src_db: Path, dst_db: Path, *, acquire_lock: bool = True) -> None:
    """Atomically stage, verify (`trusted_schema=OFF`), fsync, lock, and swap `src_db` -> `dst_db`.

    NEVER unlinks live `-wal`/`-shm` prior to `os.replace()`.
    """
    dst_db.parent.mkdir(parents=True, exist_ok=True)

    def _do_swap() -> None:
        tmp_dst = _stage_validated_sqlite(src_db, dst_db.parent, dst_db.name)
        rollback_path: Optional[Path] = None
        try:
            if dst_db.is_file():
                with tempfile.NamedTemporaryFile(
                    dir=str(dst_db.parent),
                    prefix=f".{dst_db.name}.rollback.",
                    suffix=".bak",
                    delete=False,
                ) as rf:
                    rollback_path = Path(rf.name)
                shutil.copy2(dst_db, rollback_path)
                _fsync_file(rollback_path)

            # Swap staged DELETE-mode DB directly without touching live -wal/-shm first!
            os.replace(tmp_dst, dst_db)
            _finalize_wal_post_swap(dst_db)
        except Exception:
            tmp_dst.unlink(missing_ok=True)
            if rollback_path is not None and rollback_path.is_file():
                try:
                    os.replace(rollback_path, dst_db)
                    _fsync_dir(dst_db.parent)
                except OSError:
                    pass
            raise
        finally:
            if rollback_path is not None:
                rollback_path.unlink(missing_ok=True)

    if acquire_lock:
        with _restore_file_lock(dst_db.parent):
            _do_swap()
    else:
        _do_swap()


def _stage_secret_file(src_file: Path, target_dir: Path, name_prefix: str, mode: int = 0o600) -> Path:
    """Stage a sensitive key file using O_EXCL unique NamedTemporaryFile with 0600 mode and fsync."""
    target_dir.mkdir(parents=True, exist_ok=True)
    raw = src_file.read_bytes()
    with tempfile.NamedTemporaryFile(
        dir=str(target_dir),
        prefix=f".{name_prefix}.restore.",
        suffix=".tmp",
        delete=False,
    ) as tf:
        tmp_dst = Path(tf.name)
        try:
            os.chmod(tmp_dst, mode)
        except OSError:
            pass
        tf.write(raw)
        tf.flush()
        os.fsync(tf.fileno())
    try:
        os.chmod(tmp_dst, mode)
    except OSError:
        pass
    return tmp_dst


def _atomic_write_secret_file(src_file: Path, dst_file: Path, mode: int = 0o600) -> None:
    """Atomically install a sensitive key file with strict `0600` permissions and fsync."""
    tmp_dst = _stage_secret_file(src_file, dst_file.parent, dst_file.name, mode=mode)
    try:
        os.replace(tmp_dst, dst_file)
        try:
            os.chmod(dst_file, mode)
        except OSError:
            pass
        _fsync_dir(dst_file.parent)
    except Exception:
        tmp_dst.unlink(missing_ok=True)
        raise


def import_pack(
    pack_dir: Path | str,
    target_db_path: Path | str,
    *,
    overwrite: bool = False,
    expected_manifest_sha256: Optional[str] = None,
    logos_dir: Optional[Path | str] = None,
    subdomains_dir: Optional[Path | str] = None,
    restore_assets: bool = True,
) -> Dict[str, Any]:
    """Verify a Portable Knowledge Pack directory or `.tar.gz`/`.tgz`/`.zip` archive and restore `boresight.db` + assets atomically."""
    src_path = Path(pack_dir).expanduser().resolve()
    dst_db_preview = Path(target_db_path).expanduser().resolve()
    if src_path.is_file():
        work_base = _resolve_work_dir(fallback_dir=dst_db_preview.parent)
        with tempfile.TemporaryDirectory(
            prefix="boresight_import_",
            dir=str(work_base) if work_base is not None else None,
        ) as td:
            extracted_dir = _extract_pack_archive(src_path, Path(td))
            res = import_pack(
                extracted_dir,
                target_db_path,
                overwrite=overwrite,
                expected_manifest_sha256=expected_manifest_sha256,
                logos_dir=logos_dir,
                subdomains_dir=subdomains_dir,
                restore_assets=restore_assets,
            )
            res["source_archive"] = str(src_path)
            return res

    ver = verify_pack(src_path, expected_manifest_sha256=expected_manifest_sha256)
    if not ver["passed"]:
        raise RuntimeError(f"Refusing to import invalid pack: {ver['errors']}")

    src_db = src_path / "boresight.db"
    dst_db = dst_db_preview
    if dst_db.exists() and not overwrite:
        raise FileExistsError(f"Target DB already exists (pass overwrite=True): {dst_db}")

    _atomic_restore_sqlite(src_db, dst_db)

    dst_subdomains = (
        Path(subdomains_dir).expanduser().resolve()
        if subdomains_dir is not None
        else (dst_db.parent / "subdomains")
    )
    dst_logos = (
        Path(logos_dir).expanduser().resolve()
        if logos_dir is not None
        else (dst_db.parent / "logos")
    )
    if restore_assets:
        restored_assets = _restore_assets_from_staging(
            src_path,
            subdomains_dst=dst_subdomains,
            logos_dst=dst_logos,
        )
    else:
        restored_assets = {
            "subdomains": 0,
            "logos": 0,
            "subdomains_dir": str(dst_subdomains),
            "logos_dir": str(dst_logos),
        }

    return {
        "imported": True,
        "pack_id": ver["pack_id"],
        "manifest_sha256": ver["manifest_sha256"],
        "target_db": str(dst_db),
        "verified_files": ver["verified_files"],
        "vector_counts": ver["vector_counts"],
        "restored_assets": restored_assets,
    }


def _snapshot_sqlite_online(src_db: Path, dst_db: Path) -> None:
    """Create a consistent single-file DELETE-journal SQLite snapshot using online `backup()`."""
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    src_conn = _connect_for_backup(src_db)
    try:
        dst_conn = sqlite3.connect(str(dst_db), timeout=30.0)
        try:
            src_conn.backup(dst_conn, pages=256, sleep=0.01)
        finally:
            dst_conn.close()
    finally:
        src_conn.close()

    fin_conn = sqlite3.connect(str(dst_db), timeout=30.0, isolation_level=None)
    try:
        fin_conn.execute("PRAGMA trusted_schema = OFF;")
        ic = fin_conn.execute("PRAGMA integrity_check;").fetchone()[0]
        if ic != "ok":
            raise RuntimeError(f"Backup snapshot failed integrity_check ({src_db.name}): {ic}")
        fin_conn.execute("PRAGMA journal_mode = DELETE;")
    finally:
        fin_conn.close()

    for sc in (Path(f"{dst_db}-wal"), Path(f"{dst_db}-shm")):
        if sc.exists():
            sc.unlink()


def backup_state(
    db_path: Path | str,
    dest_archive: Path | str,
    *,
    state_db_path: Optional[Path | str] = None,
    receipt_key_path: Optional[Path | str] = None,
    logos_dir: Optional[Path | str] = None,
    subdomains_dir: Optional[Path | str] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """Create a full-state online `.tar.gz` backup preserving ALL private data, state DB, keys, and assets."""
    t0 = time.perf_counter()
    db_p = Path(db_path).expanduser().resolve()
    if not db_p.is_file():
        raise FileNotFoundError(f"SQLite DB not found: {db_p}")

    dest_p = Path(dest_archive).expanduser().resolve()
    dest_p.parent.mkdir(parents=True, exist_ok=True)

    resolved_state_db: Optional[Path] = None
    if state_db_path is not None:
        cand = Path(state_db_path).expanduser().resolve()
        if cand.is_file() and cand != db_p:
            resolved_state_db = cand
    else:
        cand = db_p.parent / "boresight_state.db"
        if cand.is_file() and cand != db_p:
            resolved_state_db = cand

    key_p = (
        Path(receipt_key_path).expanduser().resolve()
        if receipt_key_path is not None
        else (db_p.parent / ".receipt_key")
    )
    keyring_p = key_p.parent / ".receipt_keys.json"

    sub_src = (
        Path(subdomains_dir).expanduser().resolve()
        if subdomains_dir is not None
        else (db_p.parent / "subdomains")
    )
    logo_src = (
        Path(logos_dir).expanduser().resolve()
        if logos_dir is not None
        else (db_p.parent / "logos")
    )

    work_base = _resolve_work_dir(fallback_dir=dest_p.parent)
    with tempfile.TemporaryDirectory(
        prefix="boresight_backup_",
        dir=str(work_base) if work_base is not None else None,
    ) as td:
        staging = Path(td)

        # 1. Online backup of main corpus DB (keeping ALL private data intact)
        if progress_cb:
            progress_cb(f"[backup] Online snapshotting corpus DB: {db_p}")
        _snapshot_sqlite_online(db_p, staging / "boresight.db")

        # 2. Optional state DB (`boresight_state.db`)
        has_state_db = False
        if resolved_state_db is not None:
            if progress_cb:
                progress_cb(f"[backup] Online snapshotting state DB: {resolved_state_db}")
            _snapshot_sqlite_online(resolved_state_db, staging / "state" / "boresight_state.db")
            has_state_db = True

        # 3. Optional HMAC receipt key & keyring (`0600` metadata)
        has_receipt_key = False
        has_receipt_keyring = False
        sensitive_rels: Set[str] = set()
        if key_p.is_file() and not key_p.is_symlink():
            dst_k = staging / "keys" / ".receipt_key"
            _atomic_write_secret_file(key_p, dst_k, mode=0o600)
            has_receipt_key = True
            sensitive_rels.add("keys/.receipt_key")
        if keyring_p.is_file() and not keyring_p.is_symlink():
            dst_kr = staging / "keys" / ".receipt_keys.json"
            _atomic_write_secret_file(keyring_p, dst_kr, mode=0o600)
            has_receipt_keyring = True
            sensitive_rels.add("keys/.receipt_keys.json")

        # 4. Bundled offline assets (`subdomains/` and `logos/`)
        assets_counts = _copy_assets_to_staging(
            staging,
            subdomains_src=sub_src,
            logos_src=logo_src,
        )

        # 5. Compute SHA-256 manifest for EVERY staged file
        files_manifest: Dict[str, Dict[str, Any]] = {}
        for fpath in sorted(staging.rglob("*")):
            if not fpath.is_file() or fpath.name == "backup_manifest.json":
                continue
            rel = fpath.relative_to(staging).as_posix()
            entry: Dict[str, Any] = {
                "sha256": _sha256_file(fpath),
                "bytes": fpath.stat().st_size,
            }
            if rel in sensitive_rels:
                entry["mode"] = "0600"
            files_manifest[rel] = entry

        total_bytes = sum(v["bytes"] for v in files_manifest.values())
        manifest: Dict[str, Any] = {
            "schema": "boresight-state-backup-v1",
            "format_version": "1.0",
            "created_at": _utc_now(),
            "includes_private": True,
            "has_state_db": has_state_db,
            "has_receipt_key": has_receipt_key,
            "has_receipt_keyring": has_receipt_keyring,
            "assets_counts": assets_counts,
            "total_bytes": total_bytes,
            "files": files_manifest,
        }
        manifest_path = staging / "backup_manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        manifest_sha256 = _sha256_file(manifest_path)

        # 6. Package atomically into `.tar.gz`, preserving `0600` on keys and archive when keys included
        has_sensitive = has_receipt_key or has_receipt_keyring
        with tempfile.NamedTemporaryFile(
            dir=str(dest_p.parent),
            prefix=f".{dest_p.name}.",
            suffix=".tmp",
            delete=False,
        ) as tf_arc:
            tmp_archive = Path(tf_arc.name)
        try:
            with tarfile.open(tmp_archive, "w:gz") as tf:
                tf.add(manifest_path, arcname="backup_manifest.json")
                for rel in sorted(files_manifest.keys()):
                    fp = staging / rel
                    ti = tf.gettarinfo(str(fp), arcname=rel)
                    if rel in sensitive_rels:
                        ti.mode = 0o600
                    with fp.open("rb") as fh:
                        tf.addfile(ti, fh)
            _fsync_file(tmp_archive)
            if has_sensitive:
                try:
                    os.chmod(tmp_archive, 0o600)
                except OSError:
                    pass
            os.replace(tmp_archive, dest_p)
            if has_sensitive:
                try:
                    os.chmod(dest_p, 0o600)
                except OSError:
                    pass
            _fsync_dir(dest_p.parent)
        except Exception:
            tmp_archive.unlink(missing_ok=True)
            raise

    return {
        "ok": True,
        "backed_up": True,
        "archive": str(dest_p),
        "archive_path": str(dest_p),
        "archive_bytes": dest_p.stat().st_size,
        "archive_sha256": _sha256_file(dest_p),
        "manifest_sha256": manifest_sha256,
        "includes_private": True,
        "has_state_db": has_state_db,
        "has_receipt_key": has_receipt_key,
        "has_receipt_keyring": has_receipt_keyring,
        "assets_counts": assets_counts,
        "file_count": len(files_manifest),
        "elapsed_sec": round(time.perf_counter() - t0, 3),
    }


def _verify_backup_sqlite(db_file: Path) -> None:
    """Verify an extracted backup SQLite file under `PRAGMA trusted_schema = OFF` + allowlist."""
    ro_conn = sqlite3.connect(_sqlite_ro_uri(db_file), uri=True)
    try:
        ro_conn.execute("PRAGMA trusted_schema = OFF;")
        violations = _audit_sqlite_schema_allowlist(ro_conn)
        if violations:
            raise RuntimeError(
                f"Backup SQLite {db_file.name} failed schema allowlist: {'; '.join(violations[:10])}"
            )
        ic = ro_conn.execute("PRAGMA integrity_check;").fetchone()[0]
        if ic != "ok":
            raise RuntimeError(f"Backup SQLite {db_file.name} failed integrity_check: {ic}")
    finally:
        ro_conn.close()


def restore_state(
    archive_path: Path | str,
    target_db_path: Path | str,
    *,
    state_db_path: Optional[Path | str] = None,
    receipt_key_path: Optional[Path | str] = None,
    logos_dir: Optional[Path | str] = None,
    subdomains_dir: Optional[Path | str] = None,
    overwrite: bool = False,
    expected_manifest_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify and atomically restore a full-state `.tar.gz` backup (DB, state DB, `0600` keys, and assets)."""
    arch_p = Path(archive_path).expanduser().resolve()
    if not arch_p.is_file():
        raise FileNotFoundError(f"Backup archive not found: {arch_p}")

    dst_db = Path(target_db_path).expanduser().resolve()
    dst_state = (
        Path(state_db_path).expanduser().resolve()
        if state_db_path is not None
        else (dst_db.parent / "boresight_state.db")
    )
    dst_key = (
        Path(receipt_key_path).expanduser().resolve()
        if receipt_key_path is not None
        else (dst_db.parent / ".receipt_key")
    )
    dst_keyring = dst_key.parent / ".receipt_keys.json"
    dst_subdomains = (
        Path(subdomains_dir).expanduser().resolve()
        if subdomains_dir is not None
        else (dst_db.parent / "subdomains")
    )
    dst_logos = (
        Path(logos_dir).expanduser().resolve()
        if logos_dir is not None
        else (dst_db.parent / "logos")
    )

    work_base = _resolve_work_dir(fallback_dir=dst_db.parent)
    with _restore_file_lock(dst_db.parent):
        with tempfile.TemporaryDirectory(
            prefix="boresight_restore_",
            dir=str(work_base) if work_base is not None else None,
        ) as td:
            extracted = _extract_pack_archive(
                arch_p,
                Path(td),
                required_manifest="backup_manifest.json",
            )
            manifest_path = extracted / "backup_manifest.json"
            actual_manifest_sha256 = _sha256_file(manifest_path)

            if expected_manifest_sha256 is not None:
                exp_sha = expected_manifest_sha256.strip().lower()
                if not hmac.compare_digest(actual_manifest_sha256.lower(), exp_sha):
                    raise RuntimeError(
                        f"Backup manifest SHA-256 mismatch: expected {exp_sha}, got {actual_manifest_sha256}"
                    )

            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if manifest.get("schema") != "boresight-state-backup-v1":
                raise ValueError(f"Unsupported backup manifest schema: {manifest.get('schema')!r}")
            files_spec: Dict[str, Dict[str, Any]] = manifest.get("files") or {}
            if not files_spec or "boresight.db" not in files_spec:
                raise ValueError("backup_manifest.json is missing required boresight.db entry")

            verified_files, _unmanifested, file_errors = _verify_directory_manifest_files(
                extracted, files_spec, manifest_filename="backup_manifest.json"
            )
            if file_errors:
                raise RuntimeError(f"Refusing to restore invalid backup: {file_errors}")

            src_db = extracted / "boresight.db"
            src_state = extracted / "state" / "boresight_state.db"
            src_key = extracted / "keys" / ".receipt_key"
            src_keyring = extracted / "keys" / ".receipt_keys.json"

            # Refuse overwrite unless explicitly authorized BEFORE touching any destination file
            if not overwrite:
                if dst_db.exists():
                    raise FileExistsError(f"Target DB already exists (pass overwrite=True): {dst_db}")
                if src_state.is_file() and dst_state.exists():
                    raise FileExistsError(f"Target state DB already exists (pass overwrite=True): {dst_state}")
                if src_key.is_file() and dst_key.exists():
                    raise FileExistsError(f"Target receipt key already exists (pass overwrite=True): {dst_key}")
                if src_keyring.is_file() and dst_keyring.exists():
                    raise FileExistsError(
                        f"Target receipt keyring already exists (pass overwrite=True): {dst_keyring}"
                    )

            # Verify SQLite snapshots under trusted_schema=OFF BEFORE staging/replacing destination files
            _verify_backup_sqlite(src_db)
            if src_state.is_file():
                _verify_backup_sqlite(src_state)

            # Pre-stage ALL files (SQLite DBs + 0600 keys) into unique temp files in target dirs
            # and build a rollback journal so a mid-restore failure NEVER causes split-brain state!
            staged_ops: List[Tuple[Path, Path, bool, Optional[int]]] = []
            # Each tuple: (staged_tmp, final_dst, is_sqlite, chmod_mode)
            rollback_journal: List[Tuple[Path, Optional[Path]]] = []
            swapped_targets: List[Path] = []
            restored_state: Optional[str] = None
            restored_key: Optional[str] = None
            restored_keyring: Optional[str] = None

            try:
                staged_ops.append((_stage_validated_sqlite(src_db, dst_db.parent, dst_db.name), dst_db, True, None))
                if src_state.is_file():
                    staged_ops.append(
                        (_stage_validated_sqlite(src_state, dst_state.parent, dst_state.name), dst_state, True, None)
                    )
                    restored_state = str(dst_state)
                if src_key.is_file():
                    staged_ops.append((_stage_secret_file(src_key, dst_key.parent, dst_key.name, 0o600), dst_key, False, 0o600))
                    restored_key = str(dst_key)
                if src_keyring.is_file():
                    staged_ops.append(
                        (
                            _stage_secret_file(src_keyring, dst_keyring.parent, dst_keyring.name, 0o600),
                            dst_keyring,
                            False,
                            0o600,
                        )
                    )
                    restored_keyring = str(dst_keyring)

                # Capture rollback snapshots for all pre-existing destination files
                for _staged, final_dst, _is_db, _mode in staged_ops:
                    if final_dst.is_file():
                        with tempfile.NamedTemporaryFile(
                            dir=str(final_dst.parent),
                            prefix=f".{final_dst.name}.rollback.",
                            suffix=".bak",
                            delete=False,
                        ) as rf:
                            rb_path = Path(rf.name)
                        shutil.copy2(final_dst, rb_path)
                        _fsync_file(rb_path)
                        rollback_journal.append((final_dst, rb_path))
                    else:
                        rollback_journal.append((final_dst, None))

                # Perform atomic swaps (NEVER unlinking live -wal/-shm prior to os.replace!)
                sqlite_swapped: List[Path] = []
                for staged_tmp, final_dst, is_db, chmod_mode in staged_ops:
                    os.replace(staged_tmp, final_dst)
                    swapped_targets.append(final_dst)
                    if chmod_mode is not None:
                        try:
                            os.chmod(final_dst, chmod_mode)
                        except OSError:
                            pass
                    if is_db:
                        sqlite_swapped.append(final_dst)

                # Post-swap WAL finalization + dir fsync
                for db_target in sqlite_swapped:
                    _finalize_wal_post_swap(db_target)
                for _staged, final_dst, is_db, _mode in staged_ops:
                    if not is_db:
                        _fsync_dir(final_dst.parent)

                restored_assets = _restore_assets_from_staging(
                    extracted,
                    subdomains_dst=dst_subdomains,
                    logos_dst=dst_logos,
                )
            except Exception:
                # Roll back all already-swapped files atomically from rollback journal
                for final_dst, rb_path in reversed(rollback_journal):
                    if final_dst in swapped_targets:
                        try:
                            if rb_path is not None and rb_path.is_file():
                                os.replace(rb_path, final_dst)
                            else:
                                final_dst.unlink(missing_ok=True)
                            _fsync_dir(final_dst.parent)
                        except OSError:
                            pass
                raise
            finally:
                for staged_tmp, _final_dst, _is_db, _mode in staged_ops:
                    staged_tmp.unlink(missing_ok=True)
                for _final_dst, rb_path in rollback_journal:
                    if rb_path is not None:
                        rb_path.unlink(missing_ok=True)

    return {
        "ok": True,
        "restored": True,
        "archive_path": str(arch_p),
        "manifest_sha256": actual_manifest_sha256,
        "target_db": str(dst_db),
        "state_db": restored_state,
        "receipt_key": restored_key,
        "receipt_keyring": restored_keyring,
        "restored_assets": restored_assets,
        "verified_files": verified_files,
    }
