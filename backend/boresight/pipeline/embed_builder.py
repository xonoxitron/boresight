"""Incremental, resumable 6x1T offline ONNX INT8 batch embedder for Boresight.

Generates 384-dim L2-normalized symmetric Int8 dense vectors matching ASMIE v0.4.0
`examples/19_local_rag_hybrid_search/local_rag.c` (`scale = max(|v|)/127`,
`q = clip(round(v/scale), -127, 127)` as signed `<i1`, `norm = ||q||_2`) and
writes incrementally via `content_hash` (SHA-256) into:
  - `embedding_meta`
  - `report_embeddings`
  - `section_embeddings`
  - `technique_embeddings`
  - `cve_embeddings`
  - `custom_doc_embeddings`

Coexists safely with `h1-fetcher` using WAL mode, `busy_timeout=30000`, and small
commit batches (500-1000 rows per transaction). Never mutates corpus tables.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import queue
import sqlite3
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

DEFAULT_MODEL_NAME = "all-MiniLM-L6-v2"
ALL_SCOPES: Tuple[str, ...] = (
    "reports",
    "sections",
    "techniques",
    "cves",
    "custom_docs",
)


@dataclass(frozen=True)
class EmbedderSpec:
    name: str
    model_id: str
    rel_dir: str
    onnx_file: str
    dim: int
    pooling: str  # "mean" | "cls"
    query_prefix: str
    is_default: bool


EMBEDDER_SPECS: Dict[str, EmbedderSpec] = {
    "all-MiniLM-L6-v2": EmbedderSpec(
        name="all-MiniLM-L6-v2",
        model_id="all-MiniLM-L6-v2-int8",
        rel_dir="data/models/embedders/all-MiniLM-L6-v2",
        onnx_file="model_int8.onnx",
        dim=384,
        pooling="mean",
        query_prefix="",
        is_default=True,
    ),
    "bge-small-en-v1.5": EmbedderSpec(
        name="bge-small-en-v1.5",
        model_id="bge-small-en-v1.5-int8",
        rel_dir="data/models/embedders/bge-small-en-v1.5",
        onnx_file="model_int8.onnx",
        dim=384,
        pooling="cls",
        query_prefix="Represent this sentence for searching relevant passages: ",
        is_default=False,
    ),
}

# Alias lookup by model_id as well as short directory name
_SPEC_ALIASES: Dict[str, str] = {
    "all-minilm-l6-v2": "all-MiniLM-L6-v2",
    "all-minilm-l6-v2-int8": "all-MiniLM-L6-v2",
    "minilm": "all-MiniLM-L6-v2",
    "bge-small-en-v1.5": "bge-small-en-v1.5",
    "bge-small-en-v1.5-int8": "bge-small-en-v1.5",
    "bge-small": "bge-small-en-v1.5",
}


def resolve_embedder_spec(model_name: str) -> EmbedderSpec:
    if model_name in EMBEDDER_SPECS:
        return EMBEDDER_SPECS[model_name]
    key = model_name.strip().lower()
    if key in _SPEC_ALIASES:
        return EMBEDDER_SPECS[_SPEC_ALIASES[key]]
    valid = ", ".join(sorted(EMBEDDER_SPECS.keys()))
    raise ValueError(f"Unknown embedder model {model_name!r}; expected one of: {valid}")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _repo_root() -> Path:
    # backend/boresight/pipeline/embed_builder.py -> repo root is 3 levels up
    return Path(__file__).resolve().parents[3]


def _connect_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 30000;")
    return conn


def quantize_f32_to_i8(vecs: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Symmetric Int8 quantization matching ASMIE examples/19/local_rag.c.

    Args:
        vecs: L2-normalized float32 array of shape [B, D].

    Returns:
        (q_i8 [B, D] int8, scales [B] float32, norms [B] float32)
    """
    arr = np.asarray(vecs, dtype=np.float32)
    if arr.ndim == 1:
        arr = arr[None, :]
    max_abs = np.max(np.abs(arr), axis=1)
    nonzero = max_abs > 1e-12
    scales = np.where(nonzero, max_abs / 127.0, 1.0).astype(np.float32)
    inv_scales = np.where(nonzero, 127.0 / np.where(nonzero, max_abs, 1.0), 0.0).astype(np.float32)
    scaled = arr * inv_scales[:, None]
    # Round-half-away-from-zero to match C `(x >= 0 ? (int)(x + 0.5) : (int)(x - 0.5))`
    rounded = np.where(scaled >= 0.0, np.floor(scaled + 0.5), np.ceil(scaled - 0.5))
    q_i8 = np.clip(rounded, -127.0, 127.0).astype("<i1")
    norms = np.linalg.norm(q_i8.astype(np.float32), axis=1).astype(np.float32)
    return q_i8, scales, norms


class _OnnxWorker:
    """Single-threaded ORT session + dedicated Rust tokenizer instance."""

    def __init__(self, onnx_path: Path, tok_path: Path, pooling: str, max_length: int) -> None:
        self.pooling = pooling
        self.tokenizer = Tokenizer.from_file(str(tok_path))
        self.tokenizer.enable_truncation(max_length=max_length)
        self.tokenizer.enable_padding(pad_id=0, pad_token="[PAD]")

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 1
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        opts.log_severity_level = 3
        self.session = ort.InferenceSession(
            str(onnx_path),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        self.input_names = {inp.name for inp in self.session.get_inputs()}

    def encode_batch(self, texts: Sequence[str]) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        encs = self.tokenizer.encode_batch(list(texts))
        ids = np.array([e.ids for e in encs], dtype=np.int64)
        mask = np.array([e.attention_mask for e in encs], dtype=np.int64)
        feeds: Dict[str, np.ndarray] = {
            "input_ids": ids,
            "attention_mask": mask,
        }
        if "token_type_ids" in self.input_names:
            feeds["token_type_ids"] = np.array([e.type_ids for e in encs], dtype=np.int64)

        token_embs = self.session.run(None, feeds)[0].astype(np.float32)  # [B, L, D]
        if self.pooling == "cls":
            pooled = token_embs[:, 0, :]
        else:
            m = mask[:, :, None].astype(np.float32)
            denom = np.clip(m.sum(axis=1), 1e-9, None)
            pooled = (token_embs * m).sum(axis=1) / denom

        l2 = np.linalg.norm(pooled, axis=1, keepdims=True)
        normed = pooled / np.clip(l2, 1e-12, None)
        return quantize_f32_to_i8(normed)


class OfflineOnnxBatchEmbedder:
    """Pool of 6x1T ONNX Runtime workers for high-throughput offline embedding."""

    def __init__(
        self,
        spec: EmbedderSpec,
        model_dir: Path,
        *,
        workers: int = 6,
        max_length: int = 256,
    ) -> None:
        self.spec = spec
        self.model_dir = model_dir
        self.onnx_path = model_dir / spec.onnx_file
        self.tok_path = model_dir / "tokenizer.json"
        if not self.onnx_path.is_file():
            raise FileNotFoundError(f"ONNX model not found: {self.onnx_path}")
        if not self.tok_path.is_file():
            raise FileNotFoundError(f"Tokenizer file not found: {self.tok_path}")

        self.model_sha256 = _sha256_file(self.onnx_path)
        self.workers = max(1, int(workers))
        self.max_length = int(max_length)
        self._pool_workers: List[_OnnxWorker] = [
            _OnnxWorker(self.onnx_path, self.tok_path, spec.pooling, self.max_length)
            for _ in range(self.workers)
        ]
        self._worker_queue: queue.Queue[_OnnxWorker] = queue.Queue()
        for w in self._pool_workers:
            self._worker_queue.put(w)

    def embed_mini_batches(
        self,
        batches: Sequence[Sequence[str]],
    ) -> List[Tuple[np.ndarray, np.ndarray, np.ndarray]]:
        if not batches:
            return []
        if self.workers == 1 or len(batches) == 1:
            return [self._pool_workers[0].encode_batch(b) for b in batches]

        def _run(batch: Sequence[str]) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
            worker = self._worker_queue.get()
            try:
                return worker.encode_batch(batch)
            finally:
                self._worker_queue.put(worker)

        with ThreadPoolExecutor(max_workers=self.workers) as ex:
            return list(ex.map(_run, batches))


@dataclass
class ScopeStats:
    scope: str
    total_source_rows: int = 0
    skipped_unchanged: int = 0
    embedded_new_or_updated: int = 0
    total_embedded_rows: int = 0
    elapsed_sec: float = 0.0
    passages_per_sec: float = 0.0


@dataclass
class EmbedBuildStats:
    db_path: str
    model_id: str
    model_name: str
    model_sha256: str
    dim: int
    dtype: str
    workers: int
    batch_size: int
    max_length: int
    started_at: str
    finished_at: str = ""
    total_elapsed_sec: float = 0.0
    scopes: Dict[str, ScopeStats] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "db_path": self.db_path,
            "model_id": self.model_id,
            "model_name": self.model_name,
            "model_sha256": self.model_sha256,
            "dim": self.dim,
            "dtype": self.dtype,
            "workers": self.workers,
            "batch_size": self.batch_size,
            "max_length": self.max_length,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "total_elapsed_sec": round(self.total_elapsed_sec, 3),
            "scopes": {k: asdict(v) for k, v in self.scopes.items()},
        }


def _clean_snippet(s: Optional[str], max_chars: int) -> str:
    if not s:
        return ""
    # Collapse excessive whitespace without altering technical payload symbols
    text = " ".join(s.replace("\r\n", "\n").split())
    if len(text) > max_chars:
        return text[:max_chars]
    return text


def _canonical_report_text(row: sqlite3.Row) -> str:
    prog = row["program_name"] or row["program"] or ""
    weak = row["weakness"] or row["weakness_guess"] or ""
    sev = row["severity"] or ""
    cwe = row["cwe_id"] or ""
    title = _clean_snippet(row["title"], 300)
    summary = _clean_snippet(row["summary"], 600)
    body = _clean_snippet(row["body"], 1200)
    header_parts = [p for p in (prog, weak, sev, cwe) if p]
    header = " | ".join(header_parts)
    chunks = [title]
    if header:
        chunks.append(header)
    if summary:
        chunks.append(summary)
    if body:
        chunks.append(body)
    return "\n".join(chunks).strip() or f"report #{row['id']}"


def _canonical_section_text(row: sqlite3.Row) -> str:
    prog = row["program_name"] or row["program"] or ""
    weak = row["weakness"] or row["weakness_guess"] or ""
    title = _clean_snippet(row["report_title"], 180)
    heading = _clean_snippet(row["heading"], 160)
    body = _clean_snippet(row["text"], 1400)
    ctx_parts = [p for p in (prog, weak) if p]
    prefix = f"[{' | '.join(ctx_parts)}] " if ctx_parts else ""
    head_line = f"{prefix}{title}"
    if heading:
        head_line = f"{head_line} :: {heading}" if head_line else heading
    return f"{head_line}\n{body}".strip() or f"section #{row['id']}"


def _canonical_technique_text(row: sqlite3.Row) -> str:
    src = (row["source"] or "").strip()
    cls = row["class_id"] or "GENERAL"
    topic = _clean_snippet(row["topic"], 160)
    path = _clean_snippet(row["path"], 180)
    body = _clean_snippet(row["text"], 1400)
    # Preserve exact canonical string for PayloadsAllTheThings so existing content_hash
    # cache entries remain 100% valid; include source tag for lateral infosec corpora.
    if src and src != "PayloadsAllTheThings":
        return f"[{src}] {topic} ({cls}) - {path}\n{body}".strip()
    return f"{topic} ({cls}) - {path}\n{body}".strip()


def _canonical_cve_text(row: sqlite3.Row) -> str:
    cid = row["id"]
    vp = " ".join(p for p in (row["vendor"], row["product"]) if p).strip()
    name = _clean_snippet(row["name"], 240)
    sev = row["severity"] or ""
    cwe = row["cwe"] or ""
    tags = _clean_snippet(row["tags"], 160)
    desc = _clean_snippet(row["description"], 900)
    impact = _clean_snippet(row["impact"], 300)
    check = _clean_snippet(row["check_summary"], 240)
    meta = " | ".join(p for p in (cid, vp, name, sev, cwe, tags) if p)
    parts = [meta]
    if desc:
        parts.append(desc)
    if impact:
        parts.append(impact)
    if check:
        parts.append(check)
    return "\n".join(parts).strip() or cid


def _canonical_custom_doc_text(row: sqlite3.Row) -> str:
    title = _clean_snippet(row["title"], 240)
    meta = " | ".join(
        p for p in (row["program"], row["vuln_class"], row["severity"], row["tags"]) if p
    )
    content = _clean_snippet(row["content"], 1500)
    parts = [title]
    if meta:
        parts.append(meta)
    if content:
        parts.append(content)
    return "\n".join(parts).strip() or f"custom_doc #{row['id']}"


def _upsert_embedding_meta(
    conn: sqlite3.Connection,
    embedder: OfflineOnnxBatchEmbedder,
    repo_root: Path,
) -> None:
    try:
        rel_model = str(embedder.onnx_path.resolve().relative_to(repo_root.resolve()))
    except ValueError:
        rel_model = str(embedder.onnx_path)
    now = _utc_now()
    with conn:
        if embedder.spec.is_default:
            conn.execute(
                "UPDATE embedding_meta SET is_default = 0 WHERE model_id != ?",
                (embedder.spec.model_id,),
            )
        conn.execute(
            """
            INSERT INTO embedding_meta (
                model_id, backend, model_path, model_sha256, dim, dtype,
                pooling, query_prefix, normalize, is_default, created_at
            ) VALUES (?, 'onnxruntime', ?, ?, ?, 'int8', ?, ?, 1, ?, ?)
            ON CONFLICT(model_id) DO UPDATE SET
                backend      = excluded.backend,
                model_path   = excluded.model_path,
                model_sha256 = excluded.model_sha256,
                dim          = excluded.dim,
                dtype        = excluded.dtype,
                pooling      = excluded.pooling,
                query_prefix = excluded.query_prefix,
                normalize    = excluded.normalize,
                is_default   = excluded.is_default,
                created_at   = excluded.created_at
            """,
            (
                embedder.spec.model_id,
                rel_model,
                embedder.model_sha256,
                embedder.spec.dim,
                embedder.spec.pooling,
                embedder.spec.query_prefix,
                1 if embedder.spec.is_default else 0,
                now,
            ),
        )


def _fetch_pending_items(
    conn: sqlite3.Connection,
    scope: str,
    model_id: str,
    limit: Optional[int] = None,
) -> Tuple[int, int, List[Tuple[Any, Optional[int], str, str]]]:
    """Return (total_source_rows, skipped_unchanged, pending_items).

    Each pending item is `(pk, extra_report_id_or_None, canonical_text, content_hash)`.
    """
    lim_clause = f" LIMIT {int(limit)}" if limit and limit > 0 else ""

    if scope == "reports":
        existing = {
            r[0]: r[1]
            for r in conn.execute(
                "SELECT report_id, content_hash FROM report_embeddings WHERE model_id = ?",
                (model_id,),
            )
        }
        if limit is not None:
            rows = conn.execute(
                """
                SELECT id, title, program, program_name, weakness, weakness_guess,
                       severity, cwe_id, summary, body
                FROM reports
                ORDER BY votes DESC, id DESC
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, title, program, program_name, weakness, weakness_guess,
                       severity, cwe_id, summary, body
                FROM reports
                ORDER BY votes DESC, id DESC
                """
            ).fetchall()
        fn = _canonical_report_text
        extra_fn = lambda r: None
    elif scope == "sections":
        existing = {
            r[0]: r[1]
            for r in conn.execute(
                "SELECT section_id, content_hash FROM section_embeddings WHERE model_id = ?",
                (model_id,),
            )
        }
        if limit is not None:
            rows = conn.execute(
                """
                SELECT s.id, s.report_id, s.heading, s.text,
                       r.title AS report_title, r.program, r.program_name,
                       r.weakness, r.weakness_guess
                FROM sections s
                JOIN reports r ON r.id = s.report_id
                ORDER BY s.report_id, s.seq
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT s.id, s.report_id, s.heading, s.text,
                       r.title AS report_title, r.program, r.program_name,
                       r.weakness, r.weakness_guess
                FROM sections s
                JOIN reports r ON r.id = s.report_id
                ORDER BY s.report_id, s.seq
                """
            ).fetchall()
        fn = _canonical_section_text
        extra_fn = lambda r: int(r["report_id"])
    elif scope == "techniques":
        if limit is None:
            with conn:
                conn.execute(
                    """
                    DELETE FROM technique_embeddings
                    WHERE model_id = ?
                      AND NOT EXISTS (SELECT 1 FROM techniques t WHERE t.id = technique_embeddings.technique_id)
                    """,
                    (model_id,),
                )
        existing = {
            r[0]: r[1]
            for r in conn.execute(
                "SELECT technique_id, content_hash FROM technique_embeddings WHERE model_id = ?",
                (model_id,),
            )
        }
        if limit is not None:
            rows = conn.execute(
                "SELECT id, source, topic, class_id, path, text FROM techniques ORDER BY id LIMIT ?",
                (int(limit),),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, source, topic, class_id, path, text FROM techniques ORDER BY id"
            ).fetchall()
        fn = _canonical_technique_text
        extra_fn = lambda r: None
    elif scope == "cves":
        existing = {
            r[0]: r[1]
            for r in conn.execute(
                "SELECT cve_id, content_hash FROM cve_embeddings WHERE model_id = ?",
                (model_id,),
            )
        }
        if limit is not None:
            rows = conn.execute(
                """
                SELECT id, name, severity, vendor, product, cwe, tags,
                       description, impact, check_summary
                FROM cves
                ORDER BY kev DESC, COALESCE(epss, 0.0) DESC, id
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, name, severity, vendor, product, cwe, tags,
                       description, impact, check_summary
                FROM cves
                ORDER BY kev DESC, COALESCE(epss, 0.0) DESC, id
                """
            ).fetchall()
        fn = _canonical_cve_text
        extra_fn = lambda r: None
    elif scope == "custom_docs":
        existing = {
            r[0]: r[1]
            for r in conn.execute(
                "SELECT doc_id, content_hash FROM custom_doc_embeddings WHERE model_id = ?",
                (model_id,),
            )
        }
        if limit is not None:
            rows = conn.execute(
                """
                SELECT id, title, program, vuln_class, severity, tags, content
                FROM custom_docs
                ORDER BY id
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, title, program, vuln_class, severity, tags, content
                FROM custom_docs
                ORDER BY id
                """
            ).fetchall()
        fn = _canonical_custom_doc_text
        extra_fn = lambda r: None
    else:
        raise ValueError(f"Unknown embedding scope: {scope!r}")

    total_src = len(rows)
    skipped = 0
    pending: List[Tuple[Any, Optional[int], str, str]] = []
    for row in rows:
        pk = row["id"]
        text = fn(row)
        chash = _sha256_text(text)
        if existing.get(pk) == chash:
            skipped += 1
            continue
        pending.append((pk, extra_fn(row), text, chash))

    return total_src, skipped, pending


def _write_embedding_batch(
    conn: sqlite3.Connection,
    scope: str,
    model_id: str,
    dim: int,
    records: Sequence[Tuple[Any, Optional[int], bytes, float, float, str]],
) -> None:
    if not records:
        return
    now = _utc_now()
    if scope == "reports":
        sql = """
            INSERT INTO report_embeddings (
                report_id, model_id, dim, dtype, vector, scale, norm, content_hash, created_at
            ) VALUES (?, ?, ?, 'int8', ?, ?, ?, ?, ?)
            ON CONFLICT(report_id, model_id) DO UPDATE SET
                dim = excluded.dim, dtype = excluded.dtype,
                vector = excluded.vector, scale = excluded.scale,
                norm = excluded.norm, content_hash = excluded.content_hash,
                created_at = excluded.created_at
        """
        params = [(pk, model_id, dim, vec, sc, nm, ch, now) for pk, _, vec, sc, nm, ch in records]
    elif scope == "sections":
        sql = """
            INSERT INTO section_embeddings (
                section_id, report_id, model_id, dim, dtype, vector, scale, norm, content_hash, created_at
            ) VALUES (?, ?, ?, ?, 'int8', ?, ?, ?, ?, ?)
            ON CONFLICT(section_id, model_id) DO UPDATE SET
                report_id = excluded.report_id, dim = excluded.dim,
                dtype = excluded.dtype, vector = excluded.vector,
                scale = excluded.scale, norm = excluded.norm,
                content_hash = excluded.content_hash, created_at = excluded.created_at
        """
        params = [(pk, rid, model_id, dim, vec, sc, nm, ch, now) for pk, rid, vec, sc, nm, ch in records]
    elif scope == "techniques":
        sql = """
            INSERT INTO technique_embeddings (
                technique_id, model_id, dim, dtype, vector, scale, norm, content_hash, created_at
            ) VALUES (?, ?, ?, 'int8', ?, ?, ?, ?, ?)
            ON CONFLICT(technique_id, model_id) DO UPDATE SET
                dim = excluded.dim, dtype = excluded.dtype,
                vector = excluded.vector, scale = excluded.scale,
                norm = excluded.norm, content_hash = excluded.content_hash,
                created_at = excluded.created_at
        """
        params = [(pk, model_id, dim, vec, sc, nm, ch, now) for pk, _, vec, sc, nm, ch in records]
    elif scope == "cves":
        sql = """
            INSERT INTO cve_embeddings (
                cve_id, model_id, dim, dtype, vector, scale, norm, content_hash, created_at
            ) VALUES (?, ?, ?, 'int8', ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id, model_id) DO UPDATE SET
                dim = excluded.dim, dtype = excluded.dtype,
                vector = excluded.vector, scale = excluded.scale,
                norm = excluded.norm, content_hash = excluded.content_hash,
                created_at = excluded.created_at
        """
        params = [(pk, model_id, dim, vec, sc, nm, ch, now) for pk, _, vec, sc, nm, ch in records]
    elif scope == "custom_docs":
        sql = """
            INSERT INTO custom_doc_embeddings (
                doc_id, model_id, dim, dtype, vector, scale, norm, content_hash, created_at
            ) VALUES (?, ?, ?, 'int8', ?, ?, ?, ?, ?)
            ON CONFLICT(doc_id, model_id) DO UPDATE SET
                dim = excluded.dim, dtype = excluded.dtype,
                vector = excluded.vector, scale = excluded.scale,
                norm = excluded.norm, content_hash = excluded.content_hash,
                created_at = excluded.created_at
        """
        params = [(pk, model_id, dim, vec, sc, nm, ch, now) for pk, _, vec, sc, nm, ch in records]
    else:
        raise ValueError(f"Unknown scope: {scope!r}")

    # Retry transient SQLITE_BUSY politely even beyond busy_timeout
    for attempt in range(5):
        try:
            with conn:
                conn.executemany(sql, params)
            return
        except sqlite3.OperationalError as exc:
            if "locked" in str(exc).lower() and attempt < 4:
                time.sleep(0.5 * (attempt + 1))
                continue
            raise


def _count_embedded_rows(conn: sqlite3.Connection, scope: str, model_id: str) -> int:
    tbl = {
        "reports": "report_embeddings",
        "sections": "section_embeddings",
        "techniques": "technique_embeddings",
        "cves": "cve_embeddings",
        "custom_docs": "custom_doc_embeddings",
    }[scope]
    row = conn.execute(f"SELECT COUNT(*) FROM {tbl} WHERE model_id = ?", (model_id,)).fetchone()  # nosec B608
    return int(row[0]) if row else 0


def _resolve_embedder_dir(spec: EmbedderSpec, model_dir: Optional[Path | str], repo_root: Path) -> Path:
    """Resolve embedder directory honoring explicit override -> BORESIGHT_MODELS_DIR -> BORESIGHT_DATA_DIR -> repo."""
    if model_dir:
        return Path(model_dir).expanduser().resolve()
    env_emb_dir = (os.environ.get("BORESIGHT_EMBEDDER_DIR") or "").strip()
    if env_emb_dir:
        cand = Path(env_emb_dir).expanduser().resolve()
        if cand.name == spec.name or (cand / spec.onnx_file).is_file():
            return cand
    env_models = (os.environ.get("BORESIGHT_MODELS_DIR") or "").strip()
    if env_models:
        return (Path(env_models).expanduser().resolve() / "embedders" / spec.name).resolve()
    env_data = (os.environ.get("BORESIGHT_DATA_DIR") or "").strip()
    if env_data:
        cand = (Path(env_data).expanduser().resolve() / "models" / "embedders" / spec.name).resolve()
        if cand.exists() or not (repo_root / spec.rel_dir).exists():
            return cand
    return (repo_root / spec.rel_dir).resolve()


def build_embeddings(
    db_path: Path | str,
    *,
    model_name: str = DEFAULT_MODEL_NAME,
    model_dir: Optional[Path | str] = None,
    scopes: Sequence[str] = ALL_SCOPES,
    workers: int = 6,
    batch_size: int = 32,
    commit_batch_size: int = 640,
    max_length: int = 256,
    limit: Optional[int] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> EmbedBuildStats:
    """Incrementally embed all requested Boresight scopes using 6x1T INT8 ONNX."""
    repo_root = _repo_root()
    db_p = Path(db_path).expanduser().resolve()
    if not db_p.is_file():
        raise FileNotFoundError(f"SQLite DB not found: {db_p}")

    spec = resolve_embedder_spec(model_name)
    m_dir = _resolve_embedder_dir(spec, model_dir, repo_root)

    t_all0 = time.perf_counter()
    started_at = _utc_now()
    embedder = OfflineOnnxBatchEmbedder(
        spec,
        m_dir,
        workers=workers,
        max_length=max_length,
    )

    stats = EmbedBuildStats(
        db_path=str(db_p),
        model_id=spec.model_id,
        model_name=spec.name,
        model_sha256=embedder.model_sha256,
        dim=spec.dim,
        dtype="int8",
        workers=embedder.workers,
        batch_size=max(1, int(batch_size)),
        max_length=embedder.max_length,
        started_at=started_at,
    )

    conn = _connect_db(db_p)
    try:
        _upsert_embedding_meta(conn, embedder, repo_root)

        # Process scopes in caller-provided order
        commit_chunk = max(stats.batch_size * embedder.workers, int(commit_batch_size))
        for scope in scopes:
            if scope not in ALL_SCOPES:
                raise ValueError(f"Unknown scope {scope!r}; expected subset of {ALL_SCOPES}")

            t0 = time.perf_counter()
            total_src, skipped, pending = _fetch_pending_items(conn, scope, spec.model_id, limit=limit)
            s_stat = ScopeStats(
                scope=scope,
                total_source_rows=total_src,
                skipped_unchanged=skipped,
            )

            if pending:
                # Length-sort pending items to minimize attention padding waste across mini-batches
                pending.sort(key=lambda item: len(item[2]))

                done = 0
                total_pending = len(pending)
                for chunk_start in range(0, total_pending, commit_chunk):
                    chunk = pending[chunk_start : chunk_start + commit_chunk]
                    mini_slices = [
                        chunk[i : i + stats.batch_size]
                        for i in range(0, len(chunk), stats.batch_size)
                    ]
                    text_batches = [[it[2] for it in sl] for sl in mini_slices]
                    encoded_batches = embedder.embed_mini_batches(text_batches)

                    db_records: List[Tuple[Any, Optional[int], bytes, float, float, str]] = []
                    for sl, (q_arr, sc_arr, nm_arr) in zip(mini_slices, encoded_batches):
                        for idx, (pk, extra_rid, _txt, chash) in enumerate(sl):
                            db_records.append(
                                (
                                    pk,
                                    extra_rid,
                                    q_arr[idx].tobytes(),
                                    float(sc_arr[idx]),
                                    float(nm_arr[idx]),
                                    chash,
                                )
                            )

                    _write_embedding_batch(conn, scope, spec.model_id, spec.dim, db_records)
                    done += len(chunk)
                    if progress_cb and (done == total_pending or done % (commit_chunk * 4) == 0):
                        dt_so_far = max(time.perf_counter() - t0, 1e-6)
                        progress_cb(
                            f"[embed:{scope}] {done}/{total_pending} new "
                            f"({skipped} cached) | {done / dt_so_far:.1f} docs/s"
                        )

                s_stat.embedded_new_or_updated = done
            elif progress_cb:
                progress_cb(f"[embed:{scope}] 0 new ({skipped}/{total_src} already up-to-date)")

            dt = max(time.perf_counter() - t0, 1e-6)
            s_stat.elapsed_sec = round(dt, 3)
            s_stat.passages_per_sec = round(s_stat.embedded_new_or_updated / dt, 2) if s_stat.embedded_new_or_updated else 0.0
            s_stat.total_embedded_rows = _count_embedded_rows(conn, scope, spec.model_id)
            stats.scopes[scope] = s_stat

        # Refresh embedding_meta.created_at + meta.embeddings_at so HybridSearchEngine reloads Int8 matrices cleanly
        _upsert_embedding_meta(conn, embedder, repo_root)
        emb_ts = _utc_now()
        with conn:
            conn.execute(
                """
                INSERT INTO meta (k, v, updated_at) VALUES ('embeddings_at', ?, ?)
                ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at
                """,
                (emb_ts, emb_ts),
            )
    finally:
        conn.close()

    stats.finished_at = _utc_now()
    stats.total_elapsed_sec = round(time.perf_counter() - t_all0, 3)
    return stats
