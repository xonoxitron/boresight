"""100% offline ONNX INT8 embeddings + lazy in-RAM Int8 vector matrix + tunable RRF hybrid search."""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Tuple

import numpy as np

from ..config import BoresightSettings, EMBEDDER_PRESETS, get_settings
from ..core.cves import find_cves
from ..core.custom_docs import search_custom_docs_fts
from ..core.taxonomy import CLASS_BY_ID, CLASS_ORDER, OTHER, SEVERITIES, STATUSES, class_of, guess_weakness, sev_index, status_label

if TYPE_CHECKING:
    from ..core.db import Database


def quantize_int8(vec_f32: np.ndarray) -> Tuple[bytes, float, float]:
    """Symmetric Int8 quantization matching ASMIE examples/19/local_rag.c."""
    v = np.asarray(vec_f32, dtype=np.float32).reshape(-1)
    max_abs = float(np.max(np.abs(v))) if v.size else 0.0
    scale = (max_abs / 127.0) if max_abs > 1e-12 else 1.0
    q = np.clip(np.round(v / scale), -127, 127).astype("<i1")
    norm = float(np.linalg.norm(q.astype(np.float32)))
    return q.tobytes(), float(scale), norm


class OnnxEmbedder:
    """Lazy 100% offline ONNX Runtime INT8 sentence embedder (all-MiniLM-L6-v2 / bge-small-en-v1.5)."""

    def __init__(self, embedder_dir: Path, *, threads: int = 4) -> None:
        self.embedder_dir = Path(embedder_dir).expanduser().resolve()
        self.name = self.embedder_dir.name
        preset = EMBEDDER_PRESETS.get(self.name, EMBEDDER_PRESETS["all-MiniLM-L6-v2"])
        self.model_id = str(preset["model_id"])
        self.dim = int(preset["dim"])
        self.pooling = str(preset["pooling"])
        self.query_prefix = str(preset["query_prefix"])
        self.max_length = int(preset["max_length"])
        self.onnx_path = self.embedder_dir / str(preset["onnx_file"])
        if not self.onnx_path.exists():
            alt = self.embedder_dir / "model.onnx"
            if alt.exists():
                self.onnx_path = alt
        self.tokenizer_path = self.embedder_dir / "tokenizer.json"
        self.threads = max(1, min(6, int(threads)))

        self._lock = threading.Lock()
        self._session: Any = None
        self._tokenizer: Any = None
        self._input_names: List[str] = []

    @property
    def available(self) -> bool:
        return self.onnx_path.exists() and self.tokenizer_path.exists()

    @property
    def loaded(self) -> bool:
        return self._session is not None and self._tokenizer is not None

    def _ensure_loaded(self) -> None:
        if self._session is not None:
            return
        with self._lock:
            if self._session is not None:
                return
            if not self.available:
                raise FileNotFoundError(
                    f"Offline embedder files missing under {self.embedder_dir} "
                    f"(expected {self.onnx_path.name} & tokenizer.json)"
                )
            import onnxruntime as ort
            from tokenizers import Tokenizer

            opts = ort.SessionOptions()
            opts.intra_op_num_threads = self.threads
            opts.inter_op_num_threads = 1
            opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            sess = ort.InferenceSession(
                str(self.onnx_path),
                sess_options=opts,
                providers=["CPUExecutionProvider"],
            )
            tok = Tokenizer.from_file(str(self.tokenizer_path))
            tok.enable_truncation(max_length=self.max_length)
            tok.enable_padding(pad_id=0, pad_token="[PAD]")
            self._input_names = [i.name for i in sess.get_inputs()]
            self._tokenizer = tok
            self._session = sess

    def encode(self, texts: Sequence[str], *, is_query: bool = False) -> np.ndarray:
        """Return L2-normalized FP32 vectors of shape (len(texts), dim)."""
        if not texts:
            return np.zeros((0, self.dim), dtype=np.float32)
        self._ensure_loaded()
        prepped = [
            (self.query_prefix + (t or "") if (is_query and self.query_prefix) else (t or ""))
            for t in texts
        ]
        # Process in modest batches to avoid excessive padding waste
        batch_size = 32
        chunks: List[np.ndarray] = []
        with self._lock:
            tok = self._tokenizer
            sess = self._session
            in_names = self._input_names
            for i in range(0, len(prepped), batch_size):
                batch = prepped[i : i + batch_size]
                encs = tok.encode_batch(batch)
                input_ids = np.asarray([e.ids for e in encs], dtype=np.int64)
                attn_mask = np.asarray([e.attention_mask for e in encs], dtype=np.int64)
                feeds: Dict[str, Any] = {}
                if "input_ids" in in_names:
                    feeds["input_ids"] = input_ids
                if "attention_mask" in in_names:
                    feeds["attention_mask"] = attn_mask
                if "token_type_ids" in in_names:
                    feeds["token_type_ids"] = np.zeros_like(input_ids, dtype=np.int64)
                outputs = sess.run(None, feeds)
                hidden = np.asarray(outputs[0], dtype=np.float32)
                if hidden.ndim == 2:
                    pooled = hidden
                elif self.pooling == "cls":
                    pooled = hidden[:, 0, :]
                else:
                    mask_f = attn_mask[:, :, None].astype(np.float32)
                    denom = np.clip(mask_f.sum(axis=1), 1e-9, None)
                    pooled = (hidden * mask_f).sum(axis=1) / denom
                norms = np.linalg.norm(pooled, axis=1, keepdims=True)
                pooled = pooled / np.clip(norms, 1e-12, None)
                chunks.append(pooled.astype(np.float32))
        return np.vstack(chunks)


@dataclass
class _ScopeMatrix:
    scope: str
    model_id: str
    dim: int
    dtype: str
    ids: List[Any]
    parent_ids: Optional[List[int]]  # report_id for sections
    matrix: np.ndarray  # (N, dim) int8 / float16 / float32
    scales: np.ndarray  # (N,) float32
    id_to_row: Dict[Any, int]
    version_sig: Tuple[int, str, str]
    loaded_at: float

    @property
    def nbytes(self) -> int:
        return int(self.matrix.nbytes + self.scales.nbytes)

    def score_query(self, q_f32: np.ndarray) -> np.ndarray:
        n = self.matrix.shape[0]
        if n == 0:
            return np.zeros((0,), dtype=np.float32)
        q = np.asarray(q_f32, dtype=np.float32).reshape(-1)
        if self.dtype == "int8":
            out = np.empty((n,), dtype=np.float32)
            chunk = 16384
            for start in range(0, n, chunk):
                end = min(n, start + chunk)
                out[start:end] = (self.matrix[start:end].astype(np.float32) @ q) * self.scales[start:end]
            return out
        return (self.matrix.astype(np.float32) @ q) * self.scales

    def vector_for_id(self, item_id: Any) -> Optional[np.ndarray]:
        idx = self.id_to_row.get(item_id)
        if idx is None:
            return None
        v = self.matrix[idx].astype(np.float32) * float(self.scales[idx])
        norm = float(np.linalg.norm(v))
        return (v / norm) if norm > 1e-12 else v


_SCOPE_TABLES: Dict[str, Tuple[str, str, Optional[str]]] = {
    "reports": ("report_embeddings", "report_id", None),
    "sections": ("section_embeddings", "section_id", "report_id"),
    "techniques": ("technique_embeddings", "technique_id", None),
    "cves": ("cve_embeddings", "cve_id", None),
    "custom_docs": ("custom_doc_embeddings", "doc_id", None),
}


class HybridSearchEngine:
    """Lazy Int8 vector matrix manager + tunable RRF hybrid search across all 5 scopes."""

    def __init__(
        self,
        db: "Database",
        *,
        embedder_dir: Optional[Path | str] = None,
        settings: Optional[BoresightSettings] = None,
    ) -> None:
        self.db = db
        self.settings = settings or db.settings or get_settings()
        emb_dir = Path(embedder_dir) if embedder_dir is not None else self.settings.embedder_dir
        self.embedder = OnnxEmbedder(emb_dir, threads=min(6, self.settings.threads))
        self._lock = threading.Lock()
        self._matrices: Dict[str, _ScopeMatrix] = {}
        self._smap_lock = threading.Lock()
        self._smap_cache: Optional[Tuple[Tuple[Any, ...], Dict[str, Any]]] = None
        self._smap_payload_cache: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        self._smap_bytes_cache: Dict[Tuple[Any, ...], bytes] = {}

    def _active_model_id(self, table: str) -> Optional[str]:
        # Prefer DB default model matching our local embedder, else any populated model_id
        rows = self.db.fetchall(
            "SELECT model_id, is_default FROM embedding_meta ORDER BY is_default DESC, created_at DESC"
        )
        for r in rows:
            if r["model_id"] == self.embedder.model_id:
                cnt = self.db.fetchone(f"SELECT 1 FROM {table} WHERE model_id = ? LIMIT 1", (r["model_id"],))
                if cnt:
                    return str(r["model_id"])
        for r in rows:
            cnt = self.db.fetchone(f"SELECT 1 FROM {table} WHERE model_id = ? LIMIT 1", (r["model_id"],))
            if cnt:
                return str(r["model_id"])
        row = self.db.fetchone(f"SELECT model_id FROM {table} LIMIT 1")
        return str(row["model_id"]) if row else None

    def _scope_version_sig(self, scope: str) -> Tuple[int, str, str]:
        table, _id_col, _parent = _SCOPE_TABLES[scope]
        row = self.db.fetchone(
            f"SELECT COUNT(*) AS n, COALESCE(MAX(created_at), '') AS mx, "
            "COALESCE((SELECT v FROM meta WHERE k = 'data_at'), '') AS da "
            f"FROM {table}"
        )
        if not row:
            return (0, "", "")
        return (int(row["n"]), str(row["mx"]), str(row["da"]))

    def _load_scope(self, scope: str) -> Optional[_ScopeMatrix]:
        if scope not in _SCOPE_TABLES:
            return None
        sig = self._scope_version_sig(scope)
        with self._lock:
            cached = self._matrices.get(scope)
            if cached is not None and cached.version_sig == sig:
                return cached
        if sig[0] == 0:
            with self._lock:
                self._matrices.pop(scope, None)
            return None

        table, id_col, parent_col = _SCOPE_TABLES[scope]
        model_id = self._active_model_id(table)
        if not model_id:
            return None

        sel_cols = f"{id_col}, {parent_col}, dim, dtype, vector, scale" if parent_col else f"{id_col}, dim, dtype, vector, scale"
        rows = self.db.fetchall(
            f"SELECT {sel_cols} FROM {table} WHERE model_id = ? ORDER BY {id_col}",
            (model_id,),
        )
        if not rows:
            return None
        dim = int(rows[0]["dim"])
        dtype = str(rows[0]["dtype"] or "int8")
        np_dtype = np.int8 if dtype == "int8" else (np.float16 if dtype == "fp16" else np.float32)
        expected_bytes = dim * np.dtype(np_dtype).itemsize

        ids: List[Any] = []
        parent_ids: Optional[List[int]] = [] if parent_col else None
        scales_list: List[float] = []
        raw_chunks: List[bytes] = []

        for r in rows:
            blob = bytes(r["vector"])
            if len(blob) != expected_bytes:
                continue
            ids.append(r[id_col])
            if parent_ids is not None and parent_col:
                parent_ids.append(int(r[parent_col]))
            scales_list.append(float(r["scale"] or 1.0))
            raw_chunks.append(blob)

        if not ids:
            return None
        mat = np.frombuffer(b"".join(raw_chunks), dtype=np_dtype).reshape(len(ids), dim).copy()
        scales = np.asarray(scales_list, dtype=np.float32)
        id_to_row = {item_id: idx for idx, item_id in enumerate(ids)}
        sm = _ScopeMatrix(
            scope=scope,
            model_id=model_id,
            dim=dim,
            dtype=dtype,
            ids=ids,
            parent_ids=parent_ids,
            matrix=mat,
            scales=scales,
            id_to_row=id_to_row,
            version_sig=sig,
            loaded_at=time.time(),
        )
        with self._lock:
            self._matrices[scope] = sm
        return sm

    def invalidate(self, scope: Optional[str] = None) -> None:
        with self._lock:
            if scope:
                self._matrices.pop(scope, None)
            else:
                self._matrices.clear()
        with self._smap_lock:
            self._smap_cache = None
            self._smap_payload_cache.clear()
            self._smap_bytes_cache.clear()

    def ensure_embedding_meta(self) -> str:
        """Ensure `embedding_meta` has an entry for the active ONNX embedder."""
        if self.db.readonly:
            return self.embedder.model_id
        preset = EMBEDDER_PRESETS.get(self.embedder.name, EMBEDDER_PRESETS["all-MiniLM-L6-v2"])
        rel_path = f"embedders/{self.embedder.name}/{self.embedder.onnx_path.name}"
        with self.db.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO embedding_meta (
                    model_id, backend, model_path, model_sha256, dim, dtype,
                    pooling, query_prefix, normalize, is_default
                ) VALUES (?, 'onnxruntime', ?, ?, ?, 'int8', ?, ?, 1, 1)
                ON CONFLICT(model_id) DO UPDATE SET
                    model_path = excluded.model_path,
                    dim = excluded.dim,
                    pooling = excluded.pooling,
                    query_prefix = excluded.query_prefix
                """,
                (
                    self.embedder.model_id,
                    rel_path,
                    str(preset.get("sha256", "")),
                    self.embedder.dim,
                    self.embedder.pooling,
                    self.embedder.query_prefix,
                ),
            )
        return self.embedder.model_id

    def embed_custom_doc(self, doc: Dict[str, Any]) -> bool:
        """Embed one custom_doc row immediately into `custom_doc_embeddings`."""
        if self.db.readonly or not self.embedder.available:
            return False
        text = f"{doc.get('title', '')}\n{doc.get('program') or ''} {doc.get('vuln_class') or ''}\n{doc.get('content', '')[:3000]}"
        vec = self.embedder.encode([text], is_query=False)[0]
        blob, scale, norm = quantize_int8(vec)
        chash = hashlib.sha256(text.encode("utf-8")).hexdigest()
        model_id = self.ensure_embedding_meta()
        with self.db.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO custom_doc_embeddings (
                    doc_id, model_id, dim, dtype, vector, scale, norm, content_hash
                ) VALUES (?, ?, ?, 'int8', ?, ?, ?, ?)
                ON CONFLICT(doc_id, model_id) DO UPDATE SET
                    dim = excluded.dim,
                    dtype = excluded.dtype,
                    vector = excluded.vector,
                    scale = excluded.scale,
                    norm = excluded.norm,
                    content_hash = excluded.content_hash,
                    created_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                """,
                (int(doc["id"]), model_id, self.embedder.dim, blob, scale, norm, chash),
            )
        self.invalidate("custom_docs")
        return True

    def _semantic_candidates(
        self, scope: str, q_vec: np.ndarray, top_k: int
    ) -> Tuple[List[Tuple[Any, float]], bool]:
        sm = self._load_scope(scope)
        if sm is None or sm.matrix.shape[0] == 0:
            return [], False
        scores = sm.score_query(q_vec)
        k = min(top_k, scores.shape[0])
        if k <= 0:
            return [], True
        if k < scores.shape[0]:
            idx = np.argpartition(scores, -k)[-k:]
            idx = idx[np.argsort(scores[idx])[::-1]]
        else:
            idx = np.argsort(scores)[::-1]
        return [(sm.ids[int(i)], float(scores[int(i)])) for i in idx], True

    def _lexical_candidates(
        self,
        scope: str,
        query: str,
        limit: int,
        *,
        program: Optional[str] = None,
        topic: Optional[str] = None,
        min_severity: Optional[str] = None,
        status: Optional[str] = None,
        source: Optional[str] = None,
    ) -> List[Tuple[Any, float]]:
        from ..core.db import PROGRAM_SQL, WEAK_SQL, escape_like, fts_query

        if scope == "reports":
            expr = fts_query(query, True, any_word=True)
            if not expr:
                return []
            where: List[str] = ["reports_fts MATCH ?"]
            args: List[Any] = [expr]
            if program:
                where.append(f"({PROGRAM_SQL} LIKE ? ESCAPE '\\' OR r.program LIKE ? ESCAPE '\\')")
                pat = escape_like(program)
                args.extend([pat, pat])
            if min_severity and min_severity.lower() in SEVERITIES:
                idx = SEVERITIES.index(min_severity.lower())
                allowed = SEVERITIES[idx:]
                where.append(f"r.severity IN ({','.join('?' for _ in allowed)})")
                args.extend(allowed)
            if status:
                sub = next((x[2] for x in STATUSES if x[0] == status.lower() or x[2] == status.lower()), None)
                if sub:
                    where.append("r.substate = ?")
                    args.append(sub)
            try:
                rows = self.db.fetchall(
                    "SELECT r.id, -bm25(reports_fts, 10.0, 4.0, 4.0, 2.0, 1.0) AS score, "
                    f"{WEAK_SQL.replace('weakness', 'r.weakness')} AS eff_weak "
                    "FROM reports_fts JOIN reports r ON r.id = reports_fts.rowid "
                    f"WHERE {' AND '.join(where)} ORDER BY bm25(reports_fts, 10.0, 4.0, 4.0, 2.0, 1.0) LIMIT ?",
                    tuple(args + [limit]),
                )
            except Exception:
                return []
            out: List[Tuple[Any, float]] = []
            for r in rows:
                if topic and not _matches_topic(r["eff_weak"], topic):
                    continue
                out.append((int(r["id"]), float(r["score"])))
            return out

        if scope == "sections":
            words = _clean_words(query)
            if not words:
                return []
            expr = " OR ".join(f'"{w}"' for w in words)
            try:
                rows = self.db.fetchall(
                    "SELECT s.id, s.report_id, -bm25(sections_fts, 2.0, 1.0) AS score, "
                    "COALESCE(r.program_name, r.program) AS prog, r.severity, r.substate, "
                    "COALESCE(r.weakness, NULLIF(r.weakness_guess, '')) AS eff_weak "
                    "FROM sections_fts JOIN sections s ON s.id = sections_fts.rowid "
                    "JOIN reports r ON r.id = s.report_id "
                    "WHERE sections_fts MATCH ? ORDER BY bm25(sections_fts, 2.0, 1.0) LIMIT ?",
                    (expr, limit * 3),
                )
            except Exception:
                return []
            out = []
            for r in rows:
                if program and program.lower() not in (r["prog"] or "").lower():
                    continue
                if topic and not _matches_topic(r["eff_weak"], topic):
                    continue
                if not _passes_sev_status(r["severity"], r["substate"], min_severity, status):
                    continue
                out.append((int(r["id"]), float(r["score"])))
                if len(out) >= limit:
                    break
            return out

        if scope == "techniques":
            words = _clean_words(query)
            if not words:
                return []
            expr = " OR ".join(f'"{w}"' for w in words)
            src_clause = " AND lower(t.source) = lower(?)" if (source and source.strip()) else ""
            q_args: List[Any] = [expr]
            if source and source.strip():
                q_args.append(source.strip())
            q_args.append(limit)
            try:
                rows = self.db.fetchall(
                    "SELECT t.id, -bm25(techniques_fts, 3.0, 6.0, 1.0) AS score "
                    "FROM techniques_fts JOIN techniques t ON t.id = techniques_fts.rowid "
                    f"WHERE techniques_fts MATCH ?{src_clause} ORDER BY bm25(techniques_fts, 3.0, 6.0, 1.0) LIMIT ?",
                    tuple(q_args),
                )
                return [(int(r["id"]), float(r["score"])) for r in rows]
            except Exception:
                return []

        if scope == "cves":
            words = _clean_words(query)
            if not words:
                return []
            expr = " OR ".join(f'"{w}"' for w in words)
            try:
                rows = self.db.fetchall(
                    "SELECT c.id, -bm25(cves_fts) AS score "
                    "FROM cves_fts JOIN cves c ON c.rowid = cves_fts.rowid "
                    "WHERE cves_fts MATCH ? ORDER BY bm25(cves_fts) LIMIT ?",
                    (expr, limit),
                )
                if rows:
                    return [(str(r["id"]), float(r["score"])) for r in rows]
            except Exception:
                pass
            hits = find_cves(self.db, query, limit=limit)
            return [(str(h["id"]), float(limit - i)) for i, h in enumerate(hits)]

        if scope == "custom_docs":
            rows = search_custom_docs_fts(self.db, query, program=program, limit=limit)
            return [(int(r["id"]), float(r.get("bm25_score") or 0.0)) for r in rows]

        return []

    def hybrid_search(
        self,
        query: str,
        *,
        scope: str = "all",
        mode: str = "hybrid",
        rrf_k: Optional[int] = None,
        alpha: Optional[float] = None,
        topic: Optional[str] = None,
        program: Optional[str] = None,
        min_severity: Optional[str] = None,
        status: Optional[str] = None,
        source: Optional[str] = None,
        limit: int = 10,
    ) -> Dict[str, Any]:
        """Search across one or all scopes with tunable Reciprocal Rank Fusion (RRF)."""
        t0 = time.perf_counter()
        if query is not None and len(query) > 4096:
            raise ValueError("query exceeds maximum length of 4096 characters")
        q = (query or "").replace("\x00", " ").strip()
        if limit is None:
            lim = 10
        else:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
                raise ValueError("limit must be an integer >= 1")
            lim = min(limit, 50)
        if rrf_k is None:
            k_val = self.settings.rrf_k
        else:
            if isinstance(rrf_k, bool) or not isinstance(rrf_k, int) or rrf_k < 1 or rrf_k > 500:
                raise ValueError("rrf_k must be an integer between 1 and 500")
            k_val = rrf_k
        if alpha is None:
            a_val = self.settings.rrf_alpha
        else:
            if isinstance(alpha, bool):
                raise ValueError("alpha must be a finite float between 0.0 and 1.0")
            try:
                a_float = float(alpha)
            except (TypeError, ValueError) as exc:
                raise ValueError("alpha must be a finite float between 0.0 and 1.0") from exc
            if not math.isfinite(a_float) or a_float < 0.0 or a_float > 1.0:
                raise ValueError("alpha must be a finite float between 0.0 and 1.0")
            a_val = a_float
        req_mode = (mode or "hybrid").strip().lower()
        if req_mode not in ("hybrid", "semantic", "lexical"):
            req_mode = "hybrid"
        src_filter = source.replace("\x00", "").strip() if (source and source.strip()) else None

        if not q:
            return {
                "query": "",
                "scope": scope,
                "source": src_filter,
                "mode": req_mode,
                "effective_mode": req_mode,
                "degraded_to_lexical": False,
                "rrf_k": k_val,
                "alpha": a_val,
                "embedder": self.embedder.model_id if self.embedder.available else None,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "total_candidates": 0,
                "results": [],
            }

        if src_filter and scope == "all":
            scopes = ["techniques"]
        elif scope == "all":
            scopes = ["reports", "sections", "techniques", "cves", "custom_docs"]
        else:
            scopes = [scope] if scope in _SCOPE_TABLES else ["reports"]

        q_vec: Optional[np.ndarray] = None
        if req_mode in ("hybrid", "semantic") and q and self.embedder.available:
            try:
                q_vec = self.embedder.encode([q], is_query=True)[0]
            except Exception:
                q_vec = None

        fused_items: List[Dict[str, Any]] = []
        any_vec_used = False
        candidate_depth = max(lim * 8, 60)

        for sc in scopes:
            vec_hits: List[Tuple[Any, float]] = []
            has_vecs = False
            if q_vec is not None and req_mode in ("hybrid", "semantic"):
                # Expand semantic candidate pool when filtering techniques by lateral source
                sem_depth = max(candidate_depth, 1000) if (sc == "techniques" and src_filter) else candidate_depth
                vec_hits, has_vecs = self._semantic_candidates(sc, q_vec, sem_depth)
                if has_vecs:
                    any_vec_used = True

            lex_hits: List[Tuple[Any, float]] = []
            if req_mode in ("hybrid", "lexical") or (req_mode == "semantic" and not has_vecs):
                lex_hits = self._lexical_candidates(
                    sc,
                    q,
                    candidate_depth,
                    program=program,
                    topic=topic,
                    min_severity=min_severity,
                    status=status,
                    source=src_filter,
                )

            vec_rank = {iid: (rank + 1, score) for rank, (iid, score) in enumerate(vec_hits)}
            lex_rank = {iid: (rank + 1, score) for rank, (iid, score) in enumerate(lex_hits)}
            all_ids = list(dict.fromkeys([iid for iid, _ in vec_hits] + [iid for iid, _ in lex_hits]))

            if not all_ids:
                continue

            hydrated = self._hydrate_scope(
                sc,
                all_ids,
                program=program,
                topic=topic,
                min_severity=min_severity,
                status=status,
                source=src_filter,
            )
            # Re-rank surviving semantic candidates contiguously after source filtering so RRF weights stay calibrated
            if sc == "techniques" and src_filter and vec_hits:
                kept_ids = {item["_raw_id"] for item in hydrated}
                filtered_vec = [(iid, sc_val) for iid, sc_val in vec_hits if iid in kept_ids]
                vec_rank = {iid: (rank + 1, score) for rank, (iid, score) in enumerate(filtered_vec)}
            for item in hydrated:
                iid = item["_raw_id"]
                vr = vec_rank.get(iid)
                lr = lex_rank.get(iid)
                if req_mode == "semantic" and has_vecs:
                    rrf = (1.0 / (k_val + vr[0])) if vr else 0.0
                elif req_mode == "lexical" or not has_vecs:
                    rrf = (1.0 / (k_val + lr[0])) if lr else 0.0
                else:
                    rrf = (a_val / (k_val + vr[0]) if vr else 0.0) + (
                        (1.0 - a_val) / (k_val + lr[0]) if lr else 0.0
                    )
                item.pop("_raw_id", None)
                item["rrf_score"] = round(rrf, 6)
                item["semantic_score"] = round(vr[1], 4) if vr else None
                item["bm25_score"] = round(lr[1], 4) if lr else None
                fused_items.append(item)

        fused_items.sort(
            key=lambda x: (
                x["rrf_score"],
                x["semantic_score"] if x["semantic_score"] is not None else -1.0,
                x["bm25_score"] if x["bm25_score"] is not None else -1.0,
            ),
            reverse=True,
        )
        results = fused_items[:lim]
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        effective_mode = req_mode
        degraded = False
        if req_mode in ("hybrid", "semantic") and not any_vec_used:
            effective_mode = "lexical"
            degraded = True

        return {
            "query": q,
            "scope": scope,
            "source": src_filter,
            "mode": req_mode,
            "effective_mode": effective_mode,
            "degraded_to_lexical": degraded,
            "rrf_k": k_val,
            "alpha": a_val,
            "embedder": self.embedder.model_id if self.embedder.available else None,
            "elapsed_ms": elapsed_ms,
            "total_candidates": len(fused_items),
            "results": results,
        }

    def _hydrate_scope(
        self,
        scope: str,
        ids: Sequence[Any],
        *,
        program: Optional[str],
        topic: Optional[str],
        min_severity: Optional[str],
        status: Optional[str],
        source: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        if not ids:
            return []
        placeholders = ",".join("?" for _ in ids)
        out: List[Dict[str, Any]] = []

        if scope == "reports":
            rows = self.db.fetchall(
                f"SELECT id, title, COALESCE(program_name, program) AS program, "
                "COALESCE(weakness, NULLIF(weakness_guess, '')) AS weakness, "
                "severity, bounty, votes, substate, cvss_score, cwe_id, "
                "substr(COALESCE(summary, body, ''), 1, 360) AS snippet "
                f"FROM reports WHERE id IN ({placeholders})",
                tuple(ids),
            )
            for r in rows:
                if program and program.lower() not in (r["program"] or "").lower():
                    continue
                if topic and not _matches_topic(r["weakness"], topic):
                    continue
                if not _passes_sev_status(r["severity"], r["substate"], min_severity, status):
                    continue
                out.append({
                    "_raw_id": int(r["id"]),
                    "scope": "reports",
                    "id": int(r["id"]),
                    "report_id": int(r["id"]),
                    "title": r["title"],
                    "program": r["program"],
                    "weakness": r["weakness"],
                    "vuln_class": class_of(r["weakness"]).name,
                    "class_id": class_of(r["weakness"]).id,
                    "severity": r["severity"] if r["severity"] != "none" else None,
                    "bounty_usd": r["bounty"] or None,
                    "votes": int(r["votes"] or 0),
                    "status": status_label(r["substate"]),
                    "cvss_score": r["cvss_score"],
                    "cwe_id": r["cwe_id"],
                    "snippet": (r["snippet"] or "").strip(),
                    "url": f"https://hackerone.com/reports/{r['id']}",
                })
            return out

        if scope == "sections":
            rows = self.db.fetchall(
                f"SELECT s.id, s.report_id, s.origin, s.heading, substr(s.text, 1, 480) AS snippet, "
                "r.title, COALESCE(r.program_name, r.program) AS program, "
                "COALESCE(r.weakness, NULLIF(r.weakness_guess, '')) AS weakness, "
                "r.severity, r.bounty, r.votes, r.substate "
                f"FROM sections s JOIN reports r ON r.id = s.report_id WHERE s.id IN ({placeholders})",
                tuple(ids),
            )
            for r in rows:
                if program and program.lower() not in (r["program"] or "").lower():
                    continue
                if topic and not _matches_topic(r["weakness"], topic):
                    continue
                if not _passes_sev_status(r["severity"], r["substate"], min_severity, status):
                    continue
                out.append({
                    "_raw_id": int(r["id"]),
                    "scope": "sections",
                    "id": int(r["id"]),
                    "report_id": int(r["report_id"]),
                    "origin": r["origin"],
                    "heading": r["heading"],
                    "title": r["title"],
                    "program": r["program"],
                    "weakness": r["weakness"],
                    "vuln_class": class_of(r["weakness"]).name,
                    "class_id": class_of(r["weakness"]).id,
                    "severity": r["severity"] if r["severity"] != "none" else None,
                    "bounty_usd": r["bounty"] or None,
                    "votes": int(r["votes"] or 0),
                    "status": status_label(r["substate"]),
                    "snippet": (r["snippet"] or "").strip(),
                    "url": f"https://hackerone.com/reports/{r['report_id']}",
                })
            return out

        if scope == "techniques":
            if program:
                return []
            rows: List[Any] = []
            # Chunk IN-clauses safely when source-filtering expanded candidate lists
            for start in range(0, len(ids), 800):
                chunk = ids[start : start + 800]
                ph = ",".join("?" for _ in chunk)
                rows.extend(
                    self.db.fetchall(
                        f"SELECT id, source, topic, class_id, path, substr(text, 1, 480) AS snippet, url "
                        f"FROM techniques WHERE id IN ({ph})",
                        tuple(chunk),
                    )
                )
            src_low = source.lower().strip() if (source and source.strip()) else None
            for r in rows:
                if src_low and (r["source"] or "").lower() != src_low:
                    continue
                if topic and r["class_id"] and not _matches_topic_by_class(r["class_id"], r["topic"], topic):
                    continue
                out.append({
                    "_raw_id": int(r["id"]),
                    "scope": "techniques",
                    "id": int(r["id"]),
                    "source": r["source"],
                    "title": f"{r['topic']} > {r['path']}",
                    "topic": r["topic"],
                    "class_id": r["class_id"],
                    "snippet": (r["snippet"] or "").strip(),
                    "url": r["url"],
                })
            return out

        if scope == "cves":
            if program:
                return []
            rows = self.db.fetchall(
                f"SELECT id, name, severity, vendor, product, cvss, kev, epss, "
                "substr(COALESCE(description, check_summary, ''), 1, 360) AS snippet, "
                "(template IS NOT NULL) AS has_check "
                f"FROM cves WHERE id IN ({placeholders})",
                tuple(ids),
            )
            for r in rows:
                if min_severity and not _passes_sev_status(r["severity"], None, min_severity, None):
                    continue
                out.append({
                    "_raw_id": str(r["id"]),
                    "scope": "cves",
                    "id": str(r["id"]),
                    "title": r["name"] or r["id"],
                    "severity": r["severity"],
                    "product": " / ".join(filter(None, [r["vendor"], r["product"]])) or None,
                    "cvss": r["cvss"],
                    "kev": bool(r["kev"]),
                    "epss": r["epss"],
                    "has_check": bool(r["has_check"]),
                    "snippet": (r["snippet"] or "").strip(),
                    "url": f"/cve/{r['id']}",
                })
            return out

        if scope == "custom_docs":
            rows = self.db.fetchall(
                f"SELECT id, slug, title, program, vuln_class, severity, tags, "
                "substr(content, 1, 480) AS snippet, updated_at "
                f"FROM custom_docs WHERE id IN ({placeholders})",
                tuple(ids),
            )
            for r in rows:
                if program and program.lower() not in (r["program"] or "").lower():
                    continue
                if topic and r["vuln_class"] and topic.lower() not in r["vuln_class"].lower():
                    continue
                try:
                    tags = json.loads(r["tags"] or "[]")
                except Exception:
                    tags = []
                out.append({
                    "_raw_id": int(r["id"]),
                    "scope": "custom_docs",
                    "id": int(r["id"]),
                    "slug": r["slug"],
                    "title": r["title"],
                    "program": r["program"],
                    "class_id": r["vuln_class"],
                    "severity": r["severity"],
                    "tags": tags,
                    "snippet": (r["snippet"] or "").strip(),
                    "updated_at": r["updated_at"],
                })
            return out

        return []

    def similar_reports(self, report_id: int, limit: int = 8) -> Dict[str, Any]:
        """Find nearest-neighbor reports via Int8 cosine + duplicate graph + bypass refs."""
        lim = min(max(int(limit or 8), 1), 30)
        target = self.db.get_report(report_id)
        if not target:
            return {"report_id": report_id, "found": False, "neighbors": [], "duplicate_cluster": [], "bypass_links": []}

        neighbors: List[Dict[str, Any]] = []
        method = "lexical_fallback"

        sm = self._load_scope("reports")
        q_vec: Optional[np.ndarray] = None
        if sm is not None and sm.matrix.shape[0] > 1:
            q_vec = sm.vector_for_id(int(report_id))
            if q_vec is None and self.embedder.available:
                text = f"{target['title']}\n{target.get('weakness') or ''}\n{(target.get('summary') or '')[:800]}\n{(target.get('body') or '')[:1600]}"
                try:
                    q_vec = self.embedder.encode([text], is_query=False)[0]
                except Exception:
                    q_vec = None

        if sm is not None and q_vec is not None:
            method = "vector_int8"
            scores = sm.score_query(q_vec)
            k = min(lim + 2, scores.shape[0])
            idx = np.argpartition(scores, -k)[-k:] if k < scores.shape[0] else np.arange(scores.shape[0])
            idx = idx[np.argsort(scores[idx])[::-1]]
            cand_ids = []
            score_map: Dict[int, float] = {}
            for i in idx:
                cid = int(sm.ids[int(i)])
                if cid == int(report_id):
                    continue
                cand_ids.append(cid)
                score_map[cid] = float(scores[int(i)])
                if len(cand_ids) >= lim:
                    break
            hydrated = self._hydrate_scope(
                "reports", cand_ids, program=None, topic=None, min_severity=None, status=None
            )
            by_id = {h["id"]: h for h in hydrated}
            for cid in cand_ids:
                h = by_id.get(cid)
                if not h:
                    continue
                h.pop("_raw_id", None)
                h["similarity"] = round(score_map[cid], 4)
                neighbors.append(h)

        if not neighbors:
            # Graceful lexical fallback: FTS5 on title + same weakness
            lex = self._lexical_candidates("reports", target["title"], lim + 2)
            cand_ids = [int(i) for i, _ in lex if int(i) != int(report_id)][:lim]
            if not cand_ids:
                rel = self.db.related_reports(target, limit=lim)
                neighbors = [
                    {
                        "id": int(r["id"]),
                        "title": r["title"],
                        "program": r["program"],
                        "severity": r["severity"],
                        "bounty_usd": r["bounty"] or None,
                        "votes": int(r["votes"] or 0),
                        "similarity": None,
                        "url": f"https://hackerone.com/reports/{r['id']}",
                    }
                    for r in rel
                ]
            else:
                hydrated = self._hydrate_scope(
                    "reports", cand_ids, program=None, topic=None, min_severity=None, status=None
                )
                for h in hydrated:
                    h.pop("_raw_id", None)
                    h["similarity"] = None
                    neighbors.append(h)

        dup_cluster: List[Dict[str, Any]] = []
        if target.get("original_report"):
            dup_cluster.append({"relation": "original", **target["original_report"]})
        for d in target.get("duplicates") or []:
            dup_cluster.append({"relation": "duplicate", **d})

        bypass_links: List[Dict[str, Any]] = []
        for b in target.get("bypasses_earlier") or []:
            bypass_links.append({"relation": "bypasses_earlier", **b})
        for b in target.get("later_bypassed_by") or []:
            bypass_links.append({"relation": "later_bypassed_by", **b})

        return {
            "report_id": int(report_id),
            "title": target["title"],
            "program": target.get("program_name") or target.get("program"),
            "found": True,
            "method": method,
            "neighbors": neighbors,
            "duplicate_cluster": dup_cluster,
            "bypass_links": bypass_links,
        }

    def _semantic_map_sig(self) -> Tuple[Any, ...]:
        em = self.db.fetchone(
            "SELECT COALESCE(MAX(created_at), '') AS em_ts, COUNT(*) AS em_n FROM embedding_meta"
        )
        da = self.db.fetchone("SELECT COALESCE((SELECT v FROM meta WHERE k = 'data_at'), '') AS da")
        return (
            str(da["da"]) if da else "",
            str(em["em_ts"]) if em else "",
            int(em["em_n"]) if em else 0,
            self._scope_version_sig("reports"),
            self._scope_version_sig("techniques"),
            self._scope_version_sig("cves"),
        )

    @staticmethod
    def _project_coords(
        vecs: np.ndarray,
        mean: np.ndarray,
        comps: np.ndarray,
        cx: float,
        sx: float,
        cy: float,
        sy: float,
    ) -> np.ndarray:
        raw = (vecs - mean) @ comps
        xs = np.tanh((raw[:, 0] - cx) / (sx * 2.2))
        ys = np.tanh((raw[:, 1] - cy) / (sy * 2.2))
        return np.column_stack((xs, ys))

    def _ensure_semantic_map_base(self) -> Dict[str, Any]:
        sig = self._semantic_map_sig()
        with self._smap_lock:
            if self._smap_cache is not None and self._smap_cache[0] == sig:
                return self._smap_cache[1]

        t0 = time.perf_counter()
        rep_sm = self._load_scope("reports")
        tech_sm = self._load_scope("techniques")
        cve_sm = self._load_scope("cves")

        cls_to_idx = {cid: i for i, cid in enumerate(CLASS_ORDER)}
        classes_lookup = [[cid, CLASS_BY_ID[cid].name] for cid in CLASS_ORDER]
        severities_lookup = list(SEVERITIES)

        # Build canonical sources lookup: 0=HackerOne, 1=CISA-KEV, 2..=lateral sources
        tech_src_rows = self.db.fetchall(
            "SELECT source, COUNT(*) AS n FROM techniques GROUP BY source ORDER BY n DESC, source ASC"
        )
        lateral_sources = [str(r["source"]) for r in tech_src_rows]
        sources_lookup = ["HackerOne", "CISA-KEV"] + lateral_sources
        src_to_idx = {s: i for i, s in enumerate(sources_lookup)}

        dim_in = rep_sm.dim if rep_sm is not None else self.embedder.dim
        variance_explained = [0.0, 0.0]
        mean = np.zeros((dim_in,), dtype=np.float32)
        comps = np.zeros((dim_in, 2), dtype=np.float32)
        if dim_in >= 2:
            comps[0, 0] = 1.0
            comps[1, 1] = 1.0
        cx, sx, cy, sy = 0.0, 1.0, 0.0, 1.0

        report_points: List[List[Any]] = []
        report_coords: Dict[int, Tuple[float, float]] = {}

        # Per-class stats and 384d centroid accumulators
        cls_counts = [0] * len(CLASS_ORDER)
        cls_bounties = [0.0] * len(CLASS_ORDER)
        cls_xs: List[List[float]] = [[] for _ in CLASS_ORDER]
        cls_ys: List[List[float]] = [[] for _ in CLASS_ORDER]
        cls_cwes: List[Dict[str, int]] = [{} for _ in CLASS_ORDER]
        cls_vec_sum = np.zeros((len(CLASS_ORDER), dim_in), dtype=np.float64)

        if rep_sm is not None and rep_sm.matrix.shape[0] > 0:
            X = rep_sm.matrix.astype(np.float32) * rep_sm.scales[:, None]
            mean = X.mean(axis=0, dtype=np.float64).astype(np.float32)
            Xc = X - mean
            n_rep = Xc.shape[0]
            if n_rep >= 2 and dim_in >= 2:
                cov = (Xc.T @ Xc) / float(n_rep)
                eigvals, eigvecs = np.linalg.eigh(cov.astype(np.float64))
                order = np.argsort(eigvals)[::-1]
                eigvals = np.maximum(eigvals[order], 0.0)
                comps = eigvecs[:, order[:2]].astype(np.float32)
                # Deterministic sign canonicalization anchored with seed=42
                rng = np.random.default_rng(42)
                anchor = rng.standard_normal(dim_in).astype(np.float32)
                for k in range(2):
                    if float(np.dot(comps[:, k], anchor)) < 0.0:
                        comps[:, k] *= -1.0
                total_var = float(eigvals.sum())
                if total_var > 1e-12:
                    variance_explained = [
                        round(float(eigvals[0] / total_var), 4),
                        round(float(eigvals[1] / total_var), 4),
                    ]
                raw_proj = Xc @ comps
                q25_x, med_x, q75_x = np.percentile(raw_proj[:, 0], [25.0, 50.0, 75.0])
                q25_y, med_y, q75_y = np.percentile(raw_proj[:, 1], [25.0, 50.0, 75.0])
                cx = float(med_x)
                cy = float(med_y)
                iqr_x = float(q75_x - q25_x) / 1.3489795
                iqr_y = float(q75_y - q25_y) / 1.3489795
                sx = max(iqr_x if iqr_x > 1e-6 else float(np.std(raw_proj[:, 0])), 1e-6)
                sy = max(iqr_y if iqr_y > 1e-6 else float(np.std(raw_proj[:, 1])), 1e-6)
                coords = np.column_stack(
                    (
                        np.tanh((raw_proj[:, 0] - cx) / (sx * 2.2)),
                        np.tanh((raw_proj[:, 1] - cy) / (sy * 2.2)),
                    )
                )
            else:
                coords = np.zeros((n_rep, 2), dtype=np.float32)

            rep_meta_rows = self.db.fetchall(
                "SELECT id, title, COALESCE(program_name, program) AS prog, "
                "COALESCE(weakness, NULLIF(weakness_guess, '')) AS eff_weak, "
                "severity, bounty, votes, cwe_id FROM reports"
            )
            rep_meta = {int(r["id"]): r for r in rep_meta_rows}
            h1_src_idx = src_to_idx["HackerOne"]
            weak_to_cidx: Dict[Optional[str], int] = {}
            coords_rounded = np.round(coords.astype(np.float64), 4).tolist()
            matched_rows: List[int] = []
            matched_cidx: List[int] = []

            for row_i, raw_id in enumerate(rep_sm.ids):
                rid = int(raw_id)
                r = rep_meta.get(rid)
                if r is None:
                    continue
                x_val, y_val = coords_rounded[row_i]
                report_coords[rid] = (x_val, y_val)

                ew = r["eff_weak"]
                c_idx = weak_to_cidx.get(ew)
                if c_idx is None:
                    c_idx = cls_to_idx.get(class_of(ew).id, len(CLASS_ORDER) - 1)
                    weak_to_cidx[ew] = c_idx
                s_idx = sev_index(r["severity"])
                bounty_f = float(r["bounty"] or 0.0)
                bounty_val = int(round(bounty_f))
                votes_val = int(r["votes"] or 0)
                prog_str = (r["prog"] or "")[:36]
                title_raw = (r["title"] or "").strip()
                title_short = (title_raw[:70] + "...") if len(title_raw) > 72 else title_raw

                cls_counts[c_idx] += 1
                cls_bounties[c_idx] += bounty_f
                cls_xs[c_idx].append(x_val)
                cls_ys[c_idx].append(y_val)
                matched_rows.append(row_i)
                matched_cidx.append(c_idx)
                cwe = r["cwe_id"]
                if cwe:
                    cls_cwes[c_idx][cwe] = cls_cwes[c_idx].get(cwe, 0) + 1

                report_points.append(
                    [rid, x_val, y_val, c_idx, s_idx, bounty_val, votes_val, 0, prog_str, title_short, h1_src_idx]
                )

            if matched_rows:
                m_rows_arr = np.asarray(matched_rows, dtype=np.int64)
                m_cidx_arr = np.asarray(matched_cidx, dtype=np.int64)
                X_matched = X[m_rows_arr]
                for ci in range(len(CLASS_ORDER)):
                    mask = m_cidx_arr == ci
                    if mask.any():
                        cls_vec_sum[ci] = X_matched[mask].sum(axis=0, dtype=np.float64)

        # Precompute L2-normalized class centroid matrix (18, dim) once
        centroids = np.zeros((len(CLASS_ORDER), dim_in), dtype=np.float32)
        for ci in range(len(CLASS_ORDER)):
            v = cls_vec_sum[ci]
            norm = float(np.linalg.norm(v))
            if norm > 1e-12:
                centroids[ci] = (v / norm).astype(np.float32)
        has_centroids = bool(np.any(centroids[: len(CLASS_ORDER) - 1]))

        # Load technique metadata once for both lateral overlay & class lateral_links
        tech_meta_rows = self.db.fetchall(
            "SELECT id, source, topic, class_id, path, url FROM techniques ORDER BY source, COALESCE(class_id, 'ZZZ'), topic, id"
        )
        tech_meta_by_id = {int(r["id"]): r for r in tech_meta_rows}

        # Precompute red-to-blue lateral_links per class using 384d centroid cosine similarity
        lateral_by_class: List[Dict[str, List[Dict[str, Any]]]] = [
            {"attack": [], "owasp": [], "sigma": []} for _ in CLASS_ORDER
        ]
        target_link_sources = (
            ("attack", "MITRE-ATTACK"),
            ("owasp", "OWASP-CheatSheets"),
            ("sigma", "SigmaHQ"),
        )
        src_rows_map: Dict[str, List[int]] = {}
        if tech_sm is not None and tech_sm.matrix.shape[0] > 0:
            # Partition technique row indices by source
            tech_class_ids: List[Optional[str]] = []
            for idx_t, tid_raw in enumerate(tech_sm.ids):
                tm = tech_meta_by_id.get(int(tid_raw))
                if tm is None:
                    tech_class_ids.append(None)
                    continue
                src_name = str(tm["source"])
                src_rows_map.setdefault(src_name, []).append(idx_t)
                tech_class_ids.append(tm["class_id"])

            for link_key, src_name in target_link_sources:
                row_indices = src_rows_map.get(src_name, [])
                if not row_indices:
                    continue
                r_arr = np.asarray(row_indices, dtype=np.int64)
                sub_mat = tech_sm.matrix[r_arr].astype(np.float32) * tech_sm.scales[r_arr, None]
                # Score all 18 classes at once: (18, M)
                sim_mat = centroids @ sub_mat.T
                for ci, cid in enumerate(CLASS_ORDER):
                    scores_c = sim_mat[ci].copy()
                    # Small class_id alignment boost when metadata matches explicitly
                    for j_pos, orig_row in enumerate(row_indices):
                        if tech_class_ids[orig_row] == cid:
                            scores_c[j_pos] += 0.08
                    k_top = min(3, len(row_indices))
                    top_j = np.argpartition(scores_c, -k_top)[-k_top:] if k_top < len(row_indices) else np.arange(len(row_indices))
                    top_j = top_j[np.argsort(scores_c[top_j])[::-1]]
                    items: List[Dict[str, Any]] = []
                    for j_pos in top_j:
                        tid = int(tech_sm.ids[row_indices[int(j_pos)]])
                        tm = tech_meta_by_id[tid]
                        items.append(
                            {
                                "id": tid,
                                "source": src_name,
                                "topic": tm["topic"],
                                "title": tm["path"],
                                "url": tm["url"],
                                "score": round(float(sim_mat[ci, int(j_pos)]), 3),
                            }
                        )
                    lateral_by_class[ci][link_key] = items

        # Build 18 cluster beacons
        clusters: List[Dict[str, Any]] = []
        for ci, cid in enumerate(CLASS_ORDER):
            cdef = CLASS_BY_ID[cid]
            cx_med = round(float(np.median(cls_xs[ci])), 4) if cls_xs[ci] else 0.0
            cy_med = round(float(np.median(cls_ys[ci])), 4) if cls_ys[ci] else 0.0
            top_cwe = None
            if cls_cwes[ci]:
                top_cwe = max(cls_cwes[ci].items(), key=lambda kv: (kv[1], kv[0]))[0]
            clusters.append(
                {
                    "id": cid,
                    "name": cdef.name,
                    "count": cls_counts[ci],
                    "bounty": round(cls_bounties[ci], 2),
                    "x": cx_med,
                    "y": cy_med,
                    "top_cwe": top_cwe,
                    "lateral_links": lateral_by_class[ci],
                }
            )

        # Build balanced lateral overlay points (~1,800 max across all 11 sources)
        lateral_points: List[List[Any]] = []
        if tech_sm is not None and tech_sm.matrix.shape[0] > 0 and lateral_sources:
            per_source = max(1, 1800 // len(lateral_sources))
            by_src: Dict[str, List[Any]] = {}
            for r in tech_meta_rows:
                tid = int(r["id"])
                if tid in tech_sm.id_to_row:
                    by_src.setdefault(str(r["source"]), []).append(r)

            sampled_rows: List[Any] = []
            sampled_mat_idx: List[int] = []
            for sname in lateral_sources:
                group = by_src.get(sname, [])
                if not group:
                    continue
                if len(group) <= per_source:
                    chosen = group
                else:
                    picks = np.linspace(0, len(group) - 1, per_source, dtype=int)
                    chosen = [group[int(p)] for p in picks]
                for r in chosen:
                    sampled_rows.append(r)
                    sampled_mat_idx.append(tech_sm.id_to_row[int(r["id"])])

            if sampled_mat_idx:
                idx_arr = np.asarray(sampled_mat_idx, dtype=np.int64)
                t_vecs = tech_sm.matrix[idx_arr].astype(np.float32) * tech_sm.scales[idx_arr, None]
                t_coords = np.round(
                    self._project_coords(t_vecs, mean, comps, cx, sx, cy, sy).astype(np.float64), 4
                ).tolist()
                t_nearest_cls = (
                    np.argmax(t_vecs @ centroids[: len(CLASS_ORDER) - 1].T, axis=1).tolist()
                    if has_centroids
                    else [len(CLASS_ORDER) - 1] * len(sampled_rows)
                )
                sigma_sev_rx = re.compile(r"^\[(critical|high|medium|low)\]", re.I)
                for i, r in enumerate(sampled_rows):
                    tid = int(r["id"])
                    cid = r["class_id"]
                    c_idx = cls_to_idx[cid] if (cid and cid in cls_to_idx) else int(t_nearest_cls[i])
                    path_str = (r["path"] or "").strip()
                    sm_sev = sigma_sev_rx.match(path_str)
                    s_idx = sev_index(sm_sev.group(1)) if sm_sev else 0
                    topic_short = (r["topic"] or "")[:36]
                    title_short = (path_str[:70] + "...") if len(path_str) > 72 else path_str
                    src_i = src_to_idx.get(str(r["source"]), 0)
                    tx, ty = t_coords[i]
                    lateral_points.append(
                        [tid, tx, ty, c_idx, s_idx, 0, 0, 1, topic_short, title_short, src_i]
                    )

        # Build KEV CVE overlay points (all embedded KEV CVEs, ~1,863)
        kev_points: List[List[Any]] = []
        if cve_sm is not None and cve_sm.matrix.shape[0] > 0:
            kev_rows = self.db.fetchall(
                "SELECT id, name, severity, vendor, product, cwe FROM cves WHERE kev = 1 ORDER BY epss DESC NULLS LAST, id DESC"
            )
            kev_chosen: List[Any] = []
            kev_idx: List[int] = []
            for r in kev_rows:
                row_i = cve_sm.id_to_row.get(str(r["id"]))
                if row_i is not None:
                    kev_chosen.append(r)
                    kev_idx.append(row_i)
            if kev_idx:
                k_arr = np.asarray(kev_idx, dtype=np.int64)
                k_vecs = cve_sm.matrix[k_arr].astype(np.float32) * cve_sm.scales[k_arr, None]
                k_coords = np.round(
                    self._project_coords(k_vecs, mean, comps, cx, sx, cy, sy).astype(np.float64), 4
                ).tolist()
                k_nearest_cls = (
                    np.argmax(k_vecs @ centroids[: len(CLASS_ORDER) - 1].T, axis=1).tolist()
                    if has_centroids
                    else [len(CLASS_ORDER) - 1] * len(kev_chosen)
                )
                kev_src_idx = src_to_idx["CISA-KEV"]
                for i, r in enumerate(kev_chosen):
                    cid_str = str(r["id"])
                    name_raw = (r["name"] or cid_str).strip()
                    c_idx = int(k_nearest_cls[i])
                    s_idx = sev_index(r["severity"])
                    prod_str = (" / ".join(p for p in (r["vendor"], r["product"]) if p) or "")[:36]
                    title_short = (name_raw[:70] + "...") if len(name_raw) > 72 else name_raw
                    kx, ky = k_coords[i]
                    kev_points.append(
                        [cid_str, kx, ky, c_idx, s_idx, 0, 0, 2, prod_str, title_short, kev_src_idx]
                    )

        computed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        base = {
            "sig": sig,
            "computed_ms": computed_ms,
            "dim_in": dim_in,
            "variance_explained": variance_explained,
            "pca": (mean, comps, cx, sx, cy, sy),
            "classes": classes_lookup,
            "sources": sources_lookup,
            "severities": severities_lookup,
            "clusters": clusters,
            "report_points": report_points,
            "lateral_points": lateral_points,
            "kev_points": kev_points,
            "report_coords": report_coords,
            "tech_src_rows": {k: np.asarray(v, dtype=np.int64) for k, v in src_rows_map.items()},
        }
        with self._smap_lock:
            self._smap_cache = (sig, base)
            self._smap_payload_cache.clear()
            self._smap_bytes_cache.clear()
        return base

    def _build_semantic_map_payload(
        self,
        base: Dict[str, Any],
        *,
        include_lateral: bool,
        include_kev: bool,
    ) -> Dict[str, Any]:
        cache_key = (base["sig"], bool(include_lateral), bool(include_kev))
        with self._smap_lock:
            cached_payload = self._smap_payload_cache.get(cache_key)
        if cached_payload is not None:
            return cached_payload

        pts: List[List[Any]] = list(base["report_points"])
        n_lat = 0
        n_kev = 0
        if include_lateral:
            pts.extend(base["lateral_points"])
            n_lat = len(base["lateral_points"])
        if include_kev:
            pts.extend(base["kev_points"])
            n_kev = len(base["kev_points"])

        payload: Dict[str, Any] = {
            "meta": {
                "total_reports": len(base["report_points"]),
                "total_lateral": n_lat,
                "total_kev": n_kev,
                "projection": "pca-2d-int8",
                "dim_in": base["dim_in"],
                "variance_explained": base["variance_explained"],
                "computed_ms": base["computed_ms"],
            },
            "fields": ["id", "x", "y", "cls_idx", "sev_idx", "bounty", "votes", "kind", "prog", "title_short", "src"],
            "kinds": ["h1_report", "lateral_technique", "kev_cve"],
            "classes": base["classes"],
            "sources": base["sources"],
            "severities": base["severities"],
            "clusters": base["clusters"],
            "points": pts,
        }
        with self._smap_lock:
            self._smap_payload_cache[cache_key] = payload
        return payload

    def semantic_map(
        self,
        *,
        include_lateral: bool = True,
        include_kev: bool = True,
    ) -> Dict[str, Any]:
        """Return deterministic 2D PCA semantic vector map payload (cached in RAM)."""
        base = self._ensure_semantic_map_base()
        return self._build_semantic_map_payload(
            base, include_lateral=include_lateral, include_kev=include_kev
        )

    def semantic_map_json_bytes(
        self,
        *,
        include_lateral: bool = True,
        include_kev: bool = True,
    ) -> bytes:
        """Return pre-serialized compact UTF-8 JSON bytes for <5ms warm HTTP delivery."""
        base = self._ensure_semantic_map_base()
        cache_key = (base["sig"], bool(include_lateral), bool(include_kev))
        with self._smap_lock:
            raw = self._smap_bytes_cache.get(cache_key)
        if raw is not None:
            return raw
        payload = self._build_semantic_map_payload(
            base, include_lateral=include_lateral, include_kev=include_kev
        )
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        with self._smap_lock:
            self._smap_bytes_cache[cache_key] = raw
        return raw

    def semantic_neighbors(self, report_id: int, limit: int = 10) -> Dict[str, Any]:
        """Return semantic H1 report neighbors with 2D (x, y) coords + 6 cross-domain lateral matches."""
        lim = min(max(int(limit) if limit is not None else 10, 1), 30)
        sim = self.similar_reports(int(report_id), limit=lim)
        if not sim.get("found"):
            return {"report_id": int(report_id), "found": False}

        target = self.db.get_report(int(report_id))
        assert target is not None
        base = self._ensure_semantic_map_base()
        rcoords: Dict[int, Tuple[float, float]] = base["report_coords"]
        mean, comps, cx, sx, cy, sy = base["pca"]

        src_x, src_y = rcoords.get(int(report_id), (0.0, 0.0))
        eff_weak = target.get("weakness") or target.get("weakness_guess")
        cdef = class_of(eff_weak)
        source_info = {
            "id": int(target["id"]),
            "title": target["title"],
            "program": target.get("program_name") or target.get("program"),
            "weakness": eff_weak,
            "class_id": cdef.id,
            "class_name": cdef.name,
            "severity": target.get("severity") if target.get("severity") != "none" else None,
            "sev_idx": sev_index(target.get("severity")),
            "bounty_usd": target.get("bounty") or None,
            "votes": int(target.get("votes") or 0),
            "cvss_score": target.get("cvss_score"),
            "cwe_id": target.get("cwe_id"),
            "summary": (target.get("summary") or (target.get("body") or "")[:360]).strip(),
            "x": src_x,
            "y": src_y,
            "url": f"https://hackerone.com/reports/{target['id']}",
        }

        neighbors_out: List[Dict[str, Any]] = []
        for n in sim.get("neighbors", []):
            nid = int(n["id"])
            nx, ny = rcoords.get(nid, (0.0, 0.0))
            neighbors_out.append(
                {
                    **n,
                    "sev_idx": sev_index(n.get("severity")),
                    "x": nx,
                    "y": ny,
                }
            )

        # Top 6 cross-domain lateral matches (1 best match from each key lateral corpus)
        cross_sources = (
            "MITRE-ATTACK",
            "OWASP-CheatSheets",
            "SigmaHQ",
            "HackTricks",
            "Exploit-DB",
            "PayloadsAllTheThings",
        )
        lateral_matches: List[Dict[str, Any]] = []
        rep_sm = self._load_scope("reports")
        tech_sm = self._load_scope("techniques")
        q_vec: Optional[np.ndarray] = None
        if rep_sm is not None:
            q_vec = rep_sm.vector_for_id(int(report_id))
        if q_vec is None and self.embedder.available:
            try:
                q_vec = self.embedder.encode([f"{target['title']} {eff_weak or ''}"], is_query=False)[0]
            except Exception:
                q_vec = None

        if q_vec is not None and tech_sm is not None and tech_sm.matrix.shape[0] > 0:
            all_scores = tech_sm.score_query(q_vec)
            tech_src_rows: Dict[str, np.ndarray] = base.get("tech_src_rows", {})
            chosen_rows: List[int] = []
            chosen_ids: List[int] = []
            chosen_scores: Dict[int, float] = {}
            chosen_row_by_id: Dict[int, int] = {}

            for s_name in cross_sources:
                r_arr = tech_src_rows.get(s_name)
                if r_arr is None or r_arr.size == 0:
                    continue
                sub_scores = all_scores[r_arr]
                best_pos = int(np.argmax(sub_scores))
                best_row = int(r_arr[best_pos])
                tid = int(tech_sm.ids[best_row])
                chosen_rows.append(best_row)
                chosen_ids.append(tid)
                chosen_scores[tid] = float(sub_scores[best_pos])
                chosen_row_by_id[tid] = best_row

            if chosen_ids:
                ph = ",".join("?" for _ in chosen_ids)
                meta_map = {
                    int(r["id"]): r
                    for r in self.db.fetchall(
                        f"SELECT id, source, topic, class_id, path, substr(text, 1, 280) AS snippet, url "
                        f"FROM techniques WHERE id IN ({ph})",
                        tuple(chosen_ids),
                    )
                }
                row_arr = np.asarray(chosen_rows, dtype=np.int64)
                l_vecs = tech_sm.matrix[row_arr].astype(np.float32) * tech_sm.scales[row_arr, None]
                l_coords = self._project_coords(l_vecs, mean, comps, cx, sx, cy, sy)
                for i, tid in enumerate(chosen_ids):
                    r = meta_map.get(tid)
                    if r is None:
                        continue
                    lateral_matches.append(
                        {
                            "id": tid,
                            "source": r["source"],
                            "topic": r["topic"],
                            "title": r["path"],
                            "class_id": r["class_id"],
                            "similarity": round(chosen_scores[tid], 4),
                            "snippet": (r["snippet"] or "").strip(),
                            "url": r["url"],
                            "x": round(float(l_coords[i, 0]), 4),
                            "y": round(float(l_coords[i, 1]), 4),
                        }
                    )

        return {
            "report_id": int(report_id),
            "found": True,
            "method": sim.get("method", "lexical_fallback"),
            "source": source_info,
            "neighbors": neighbors_out,
            "lateral_matches": lateral_matches,
            "duplicate_cluster": sim.get("duplicate_cluster", []),
            "bypass_links": sim.get("bypass_links", []),
        }

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            loaded_scopes = {
                sc: {
                    "rows": int(sm.matrix.shape[0]),
                    "dim": sm.dim,
                    "dtype": sm.dtype,
                    "ram_bytes": sm.nbytes,
                    "model_id": sm.model_id,
                }
                for sc, sm in self._matrices.items()
            }
        return {
            "embedder_name": self.embedder.name,
            "model_id": self.embedder.model_id,
            "dim": self.embedder.dim,
            "pooling": self.embedder.pooling,
            "available": self.embedder.available,
            "loaded": self.embedder.loaded,
            "onnx_path": str(self.embedder.onnx_path),
            "loaded_scopes": loaded_scopes,
            "total_vector_ram_bytes": sum(v["ram_bytes"] for v in loaded_scopes.values()),
        }


def _clean_words(text: str) -> List[str]:
    import re

    stop = {
        "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "how",
        "in", "into", "is", "it", "of", "on", "or", "that", "the", "this", "to",
        "was", "with", "via", "using", "can",
    }
    words = [w for w in re.findall(r"\w+", (text or "").lower()) if len(w) > 1]
    filtered = [w for w in words if w not in stop]
    return (filtered or words)[:12]


def _matches_topic(weakness: Optional[str], topic: str) -> bool:
    t = topic.lower().strip()
    if not t:
        return True
    c = class_of(weakness)
    if c.id.lower() == t or t in c.name.lower():
        return True
    if weakness and t in weakness.lower():
        return True
    return False


def _matches_topic_by_class(class_id: str, tech_topic: str, query_topic: str) -> bool:
    t = query_topic.lower().strip()
    return t == class_id.lower() or t in tech_topic.lower()


def _passes_sev_status(
    severity: Optional[str],
    substate: Optional[str],
    min_severity: Optional[str],
    status: Optional[str],
) -> bool:
    if min_severity:
        ms = min_severity.lower().strip()
        if ms in SEVERITIES:
            s_idx = SEVERITIES.index((severity or "none").lower()) if (severity or "none").lower() in SEVERITIES else 0
            if s_idx < SEVERITIES.index(ms):
                return False
    if status:
        sub = next((x[2] for x in STATUSES if x[0] == status.lower() or x[2] == status.lower()), None)
        if sub and substate != sub:
            return False
    return True
