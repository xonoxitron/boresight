"""100% offline ONNX INT8 embeddings + lazy in-RAM Int8 vector matrix + tunable RRF hybrid search."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Tuple

import numpy as np

from ..config import BoresightSettings, EMBEDDER_PRESETS, get_settings
from ..core.cves import find_cves
from ..core.custom_docs import search_custom_docs_fts
from ..core.taxonomy import SEVERITIES, STATUSES, class_of, status_label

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
        q = (query or "").strip()
        lim = min(max(int(limit or 10), 1), 50)
        k_val = max(1, int(rrf_k if rrf_k is not None else self.settings.rrf_k))
        a_val = max(0.0, min(1.0, float(alpha if alpha is not None else self.settings.rrf_alpha)))
        req_mode = (mode or "hybrid").strip().lower()
        if req_mode not in ("hybrid", "semantic", "lexical"):
            req_mode = "hybrid"
        src_filter = source.strip() if (source and source.strip()) else None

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
