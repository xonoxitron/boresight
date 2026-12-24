"""100% offline ONNX INT8 embeddings + lazy in-RAM Int8 vector matrix + tunable RRF hybrid search."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import time
import weakref
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Tuple

import numpy as np

from .. import native as simd_native
from ..config import BoresightSettings, EMBEDDER_PRESETS, get_settings
from ..core.cves import find_cves, get_cve
from ..core.custom_docs import search_custom_docs_fts
from ..core.taxonomy import CLASS_BY_ID, CLASS_ORDER, OTHER, SEVERITIES, STATUSES, class_of, guess_weakness, sev_index, status_label

if TYPE_CHECKING:
    from ..core.db import Database

# Lightweight security acronym expansion for dense query encoding (improves short-acronym semantic recall)
_SECURITY_ACRONYMS: Dict[str, str] = {
    "imds": "AWS EC2 instance metadata service 169.254.169.254 SSRF",
    "imdsv1": "AWS EC2 instance metadata service v1 169.254.169.254 SSRF",
    "imdsv2": "AWS EC2 instance metadata service v2 169.254.169.254 SSRF",
    "idor": "insecure direct object reference broken access control authorization",
    "ssti": "server side template injection Jinja2 Twig",
    "xxe": "XML external entity injection DTD file disclosure",
    "lfi": "local file inclusion path directory traversal",
    "rfi": "remote file inclusion",
    "ato": "account takeover authentication bypass session hijack",
    "sqli": "SQL injection database query",
    "rce": "remote code execution OS command injection",
    "csrf": "cross site request forgery",
    "ssrf": "server side request forgery internal metadata",
    "xss": "cross site scripting JavaScript injection",
    "jwt": "JSON web token signature alg none authentication",
    "cors": "cross origin resource sharing Access-Control-Allow-Origin",
    "crlf": "CRLF header injection HTTP response splitting",
    "bola": "broken object level authorization IDOR API",
    "bfla": "broken function level authorization privilege escalation API",
    "saml": "SAML XML signature wrapping authentication bypass",
    "oauth": "OAuth redirect_uri authorization code token leak",
    "k8s": "Kubernetes cluster container privilege escalation",
}

_ANALYZER_ID_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("cve", re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)),
    ("cwe", re.compile(r"\bCWE-\d{1,5}\b", re.I)),
    ("attack", re.compile(r"\bT\d{4}(?:\.\d{3})?\b")),
    ("capec", re.compile(r"\bCAPEC-\d{1,4}\b", re.I)),
    ("wstg", re.compile(r"\bWSTG-[A-Z]{4}-\d{2}\b", re.I)),
    ("edb", re.compile(r"\bEDB-\d{3,7}\b", re.I)),
    ("ghsa", re.compile(r"\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b", re.I)),
)
_ANALYZER_TECH_VER_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9_+.-]{1,28})\s+v?(\d+\.\d+(?:\.\d+)*)\b"
)
_ANALYZER_BLUE_RE = re.compile(
    r"\b(?:sigma|sigmahq|siem|detection|detect|hunting|hunt|yara|auditd|sysmon|blue\s*team|logsource)\b",
    re.I,
)
_ANALYZER_CLASS_HINTS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("SSRF", re.compile(r"\bssrf\b|server[- ]side request forgery|\bimds", re.I)),
    ("XSS", re.compile(r"\bxss\b|cross[- ]site scripting", re.I)),
    ("SQLI", re.compile(r"\bsqli\b|sql injection", re.I)),
    ("IDOR", re.compile(r"\bidor\b|\bbola\b|insecure direct object", re.I)),
    ("CSRF", re.compile(r"\bcsrf\b|\bxsrf\b|cross[- ]site request forgery", re.I)),
    ("RCE", re.compile(r"\brce\b|remote code execution|command injection|\bssti\b", re.I)),
    ("TRAV", re.compile(r"\blfi\b|path traversal|directory traversal", re.I)),
    ("AUTH", re.compile(r"\bato\b|account takeover|authentication bypass|\bjwt\b|\boauth\b|\bsaml\b|2fa", re.I)),
    ("ACL", re.compile(r"\bbfla\b|privilege escalation|broken access control|authorization bypass", re.I)),
    ("INJ", re.compile(r"\bxxe\b|\bcrlf\b|request smuggling", re.I)),
)


def expand_security_query(query: str, *, max_acronyms: int = 3) -> str:
    """Expand up to `max_acronyms` offensive-security acronyms inline regardless of query length."""
    text = (query or "").strip()
    if not text:
        return ""
    tokens = re.findall(r"[a-zA-Z0-9_.-]+", text)
    expansions: List[str] = []
    seen: set[str] = set()
    for tok in tokens:
        low = tok.lower()
        canonical = "imds" if low in ("imdsv1", "imdsv2") else low
        exp = _SECURITY_ACRONYMS.get(low)
        if exp and canonical not in seen:
            seen.add(canonical)
            expansions.append(exp)
            if len(expansions) >= max_acronyms:
                break
    if not expansions:
        return text
    return f"{text} ({'; '.join(expansions)})"


def analyze_security_query(query: str) -> Dict[str, Any]:
    """Deterministic <1 ms query analyzer decomposing security IDs, acronyms, tech versions, and classes."""
    text = (query or "").strip()
    if not text:
        return {
            "security_ids": [],
            "acronyms": [],
            "tech_versions": [],
            "vuln_classes": [],
            "prefer_blue_team": False,
        }
    sec_ids: List[Tuple[str, str]] = []
    seen_ids: set[Tuple[str, str]] = set()
    for kind, rx in _ANALYZER_ID_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(0).upper()
            k = (kind, val)
            if k not in seen_ids:
                seen_ids.add(k)
                sec_ids.append(k)
                if len(sec_ids) >= 6:
                    break
        if len(sec_ids) >= 6:
            break

    acronyms: List[str] = []
    seen_acr: set[str] = set()
    for tok in re.findall(r"[a-zA-Z0-9_.-]+", text):
        low = tok.lower()
        canon = "imds" if low in ("imdsv1", "imdsv2") else low
        if low in _SECURITY_ACRONYMS and canon not in seen_acr:
            seen_acr.add(canon)
            acronyms.append(canon)
            if len(acronyms) >= 3:
                break

    tech_versions: List[Tuple[str, str]] = []
    seen_tv: set[Tuple[str, str]] = set()
    for m in _ANALYZER_TECH_VER_RE.finditer(text):
        name = m.group(1)
        if name.lower() in ("cve", "cwe", "capec", "wstg", "edb", "http", "tls", "ssl", "rfc", "iso"):
            continue
        pair = (name, m.group(2))
        if pair not in seen_tv:
            seen_tv.add(pair)
            tech_versions.append(pair)
            if len(tech_versions) >= 4:
                break

    vuln_classes: List[str] = []
    for cid, rx in _ANALYZER_CLASS_HINTS:
        if rx.search(text):
            vuln_classes.append(cid)

    return {
        "security_ids": sec_ids,
        "acronyms": acronyms,
        "tech_versions": tech_versions,
        "vuln_classes": vuln_classes,
        "prefer_blue_team": bool(_ANALYZER_BLUE_RE.search(text)),
    }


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
        self._raw_tokenizer: Any = None
        self._input_names: List[str] = []
        self.last_load_duration_ns: int = 0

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
            t0 = time.perf_counter_ns()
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
            raw_tok = Tokenizer.from_file(str(self.tokenizer_path))
            raw_tok.no_truncation()
            raw_tok.no_padding()
            self._input_names = [i.name for i in sess.get_inputs()]
            self._tokenizer = tok
            self._raw_tokenizer = raw_tok
            self._session = sess
            self.last_load_duration_ns = time.perf_counter_ns() - t0

    def encode_with_counts(
        self,
        texts: Sequence[str],
        *,
        is_query: bool = False,
        truncate: bool = True,
    ) -> Tuple[np.ndarray, List[int]]:
        """Return `(vectors_f32, wordpiece_token_counts)` releasing `_lock` between mini-batches.

        When `truncate=False`, raises `ValueError` if any input exceeds `self.max_length` tokens.
        """
        if not texts:
            return np.zeros((0, self.dim), dtype=np.float32), []
        self._ensure_loaded()
        prepped = [
            (self.query_prefix + (t or "") if (is_query and self.query_prefix) else (t or ""))
            for t in texts
        ]
        tok = self._tokenizer
        raw_tok = self._raw_tokenizer
        sess = self._session
        in_names = self._input_names

        if not truncate and raw_tok is not None:
            raw_encs = raw_tok.encode_batch(prepped)
            for idx, re_item in enumerate(raw_encs):
                n_toks = len(re_item.ids)
                if n_toks > self.max_length:
                    raise ValueError(
                        f"Input at index {idx} has {n_toks} tokens, exceeding max_length={self.max_length} (truncate=False)"
                    )

        batch_size = 32
        chunks: List[np.ndarray] = []
        counts: List[int] = []
        for i in range(0, len(prepped), batch_size):
            batch = prepped[i : i + batch_size]
            # Release lock between mini-batches so short search queries are not starved by large batch calls.
            with self._lock:
                encs = tok.encode_batch(batch)
                input_ids = np.asarray([e.ids for e in encs], dtype=np.int64)
                attn_mask = np.asarray([e.attention_mask for e in encs], dtype=np.int64)
                counts.extend(int(sum(e.attention_mask)) for e in encs)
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
        return np.vstack(chunks), counts

    def encode(self, texts: Sequence[str], *, is_query: bool = False) -> np.ndarray:
        """Return L2-normalized FP32 vectors of shape (len(texts), dim)."""
        vecs, _ = self.encode_with_counts(texts, is_query=is_query, truncate=True)
        return vecs


class OnnxCrossEncoder:
    """Optional 100% offline ONNX INT8 cross-encoder reranker (zero network calls, graceful no-op when absent)."""

    def __init__(self, reranker_dir: Optional[Path | str], *, threads: int = 4, max_length: int = 512) -> None:
        self.reranker_dir = Path(reranker_dir).expanduser().resolve() if reranker_dir else None
        self.max_length = max(64, int(max_length))
        self.threads = max(1, min(6, int(threads)))
        self.onnx_path: Optional[Path] = None
        self.tokenizer_path: Optional[Path] = None
        if self.reranker_dir is not None:
            for fname in ("model_int8.onnx", "model_quantized.onnx", "model.onnx"):
                cand = self.reranker_dir / fname
                if cand.is_file():
                    self.onnx_path = cand
                    break
            if self.onnx_path is None:
                self.onnx_path = self.reranker_dir / "model_int8.onnx"
            self.tokenizer_path = self.reranker_dir / "tokenizer.json"

        self._lock = threading.Lock()
        self._session: Any = None
        self._tokenizer: Any = None
        self._input_names: List[str] = []

    @property
    def available(self) -> bool:
        return (
            self.onnx_path is not None
            and self.tokenizer_path is not None
            and self.onnx_path.is_file()
            and self.tokenizer_path.is_file()
        )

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
                    f"Offline cross-encoder reranker missing under {self.reranker_dir}"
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

    def score_pairs(self, query: str, passages: Sequence[str]) -> List[float]:
        """Return sigmoid-normalized relevance scores in [0.0, 1.0] for `(query, passage)` pairs."""
        if not passages or not self.available:
            return []
        self._ensure_loaded()
        pairs = [(query or "", (p or "")[:1200]) for p in passages]
        batch_size = 16
        scores: List[float] = []
        tok = self._tokenizer
        sess = self._session
        in_names = self._input_names
        for i in range(0, len(pairs), batch_size):
            batch = pairs[i : i + batch_size]
            with self._lock:
                encs = tok.encode_batch(batch)
                input_ids = np.asarray([e.ids for e in encs], dtype=np.int64)
                attn_mask = np.asarray([e.attention_mask for e in encs], dtype=np.int64)
                feeds: Dict[str, Any] = {}
                if "input_ids" in in_names:
                    feeds["input_ids"] = input_ids
                if "attention_mask" in in_names:
                    feeds["attention_mask"] = attn_mask
                if "token_type_ids" in in_names:
                    feeds["token_type_ids"] = np.asarray([e.type_ids for e in encs], dtype=np.int64)
                outputs = sess.run(None, feeds)
            logits = np.asarray(outputs[0], dtype=np.float32)
            if logits.ndim == 2 and logits.shape[1] >= 2:
                vals = logits[:, 1] - logits[:, 0]
            else:
                vals = logits.reshape(-1)
            probs = 1.0 / (1.0 + np.exp(-np.clip(vals, -30.0, 30.0)))
            scores.extend(float(x) for x in probs)
        return scores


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
    version_sig: Tuple[str, str]
    loaded_at: float
    norms: Optional[np.ndarray] = None  # optional (N,) float32 Int8 L2 norms
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    @property
    def nbytes(self) -> int:
        total = int(self.matrix.nbytes + self.scales.nbytes)
        if self.norms is not None:
            total += int(self.norms.nbytes)
        return total

    def score_query(self, q_f32: np.ndarray) -> np.ndarray:
        """Score all rows directly against Int8 matrix via native C99 SIMD (zero FP32 matrix allocation)."""
        n = self.matrix.shape[0]
        q = np.asarray(q_f32, dtype=np.float32).reshape(-1)
        if int(q.shape[0]) != self.dim:
            raise ValueError(
                f"Query vector dim {q.shape[0]} does not match scope '{self.scope}' dim {self.dim}"
            )
        if n == 0:
            return np.zeros((0,), dtype=np.float32)
        if self.dtype == "int8":
            return simd_native.dot_i8_all(self.matrix, self.scales, q, norms=self.norms)
        if self.dtype == "fp32":
            return (self.matrix @ q) * self.scales
        # Chunked fp16 fallback to avoid full FP32 allocation
        out = np.empty((n,), dtype=np.float32)
        for start in range(0, n, 4096):
            end = min(n, start + 4096)
            out[start:end] = (self.matrix[start:end].astype(np.float32) @ q) * self.scales[start:end]
        return out

    def score_topk(self, q_f32: np.ndarray, top_k: int) -> Tuple[np.ndarray, np.ndarray]:
        """Return `(row_indices, scores)` for top-K hits via native SIMD min-heap kernel."""
        n = self.matrix.shape[0]
        q = np.asarray(q_f32, dtype=np.float32).reshape(-1)
        if int(q.shape[0]) != self.dim:
            raise ValueError(
                f"Query vector dim {q.shape[0]} does not match scope '{self.scope}' dim {self.dim}"
            )
        k = min(max(int(top_k), 0), n)
        if k == 0:
            return np.zeros((0,), dtype=np.uint32), np.zeros((0,), dtype=np.float32)
        if self.dtype == "int8":
            return simd_native.dot_i8_topk(self.matrix, self.scales, q, k, norms=self.norms)
        scores = self.score_query(q)
        if k < n:
            idx = np.argpartition(scores, -k)[-k:]
            idx = idx[np.argsort(scores[idx])[::-1]]
        else:
            idx = np.argsort(scores)[::-1]
        return idx.astype(np.uint32), scores[idx].astype(np.float32)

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


def _shutdown_executor_quietly(pool: ThreadPoolExecutor) -> None:
    try:
        pool.shutdown(wait=False, cancel_futures=True)
    except Exception:
        pass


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

        rerank_dir_env = (os.environ.get("BORESIGHT_RERANKER_DIR") or "").strip()
        rerank_dir = (
            Path(rerank_dir_env)
            if rerank_dir_env
            else (self.settings.models_dir / "rerankers" / "ms-marco-MiniLM-L-6-v2")
        )
        self.reranker = OnnxCrossEncoder(rerank_dir, threads=min(6, self.settings.threads))
        self._reranker_enabled_default = (
            os.environ.get("BORESIGHT_RERANKER", "").strip().lower() in ("1", "true", "yes", "on")
            or bool(getattr(self.settings, "reranker_enabled", False))
        )

        self._lock = threading.Lock()
        self._scope_locks: Dict[str, threading.Lock] = {sc: threading.Lock() for sc in _SCOPE_TABLES}
        self._matrices: Dict[str, _ScopeMatrix] = {}
        self._smap_lock = threading.Lock()
        self._smap_build_lock = threading.Lock()
        self._smap_cache: Optional[Tuple[Tuple[Any, ...], Dict[str, Any]]] = None
        self._smap_payload_cache: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        self._smap_bytes_cache: Dict[Tuple[Any, ...], bytes] = {}
        self._entity_links_present_cache: Optional[Tuple[str, bool]] = None
        self._custom_docs_nonempty_cache: Optional[Tuple[str, bool]] = None
        self._pool_lock = threading.Lock()
        self._search_pool: Optional[ThreadPoolExecutor] = None
        self._pool_finalizer: Optional[weakref.finalize] = None

    def _get_search_pool(self) -> ThreadPoolExecutor:
        pool = self._search_pool
        if pool is not None:
            return pool
        with self._pool_lock:
            pool = self._search_pool
            if pool is None:
                pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="bs-search")
                self._search_pool = pool
                self._pool_finalizer = weakref.finalize(self, _shutdown_executor_quietly, pool)
            return pool

    def close(self) -> None:
        with self._pool_lock:
            pool = self._search_pool
            self._search_pool = None
            fin = self._pool_finalizer
            self._pool_finalizer = None
        if fin is not None:
            fin.detach()
        if pool is not None:
            _shutdown_executor_quietly(pool)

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

    def _scope_version_sig(self, scope: str) -> Tuple[str, str]:
        if scope == "custom_docs":
            return (scope, self.db.data_version())
        return (scope, self.db.corpus_version())

    def _load_scope(self, scope: str) -> Optional[_ScopeMatrix]:
        if scope not in _SCOPE_TABLES:
            return None
        sig = self._scope_version_sig(scope)
        with self._lock:
            cached = self._matrices.get(scope)
            if cached is not None and cached.version_sig == sig:
                return cached

        # Single-flight lock per scope prevents N-way concurrent cold-load stampedes.
        with self._scope_locks[scope]:
            sig = self._scope_version_sig(scope)
            with self._lock:
                cached = self._matrices.get(scope)
                if cached is not None and cached.version_sig == sig:
                    return cached

            table, id_col, parent_col = _SCOPE_TABLES[scope]
            has_any = self.db.fetchone(f"SELECT 1 FROM {table} LIMIT 1")
            if has_any is None:
                with self._lock:
                    self._matrices.pop(scope, None)
                return None

            model_id = self._active_model_id(table)
            if not model_id:
                return None

            meta_row = self.db.fetchone(
                f"SELECT COUNT(*) AS n, MIN(dim) AS dim, MIN(dtype) AS dtype "
                f"FROM {table} WHERE model_id = ?",
                (model_id,),
            )
            n_est = int(meta_row["n"] or 0) if meta_row else 0
            if n_est <= 0 or meta_row["dim"] is None:
                return None
            dim = int(meta_row["dim"])
            dtype = str(meta_row["dtype"] or "int8")
            np_dtype = np.int8 if dtype == "int8" else (np.float16 if dtype == "fp16" else np.float32)
            expected_bytes = dim * np.dtype(np_dtype).itemsize

            # Pre-allocate contiguous arrays and copy directly from streaming SQLite cursor
            # (eliminates fetchall() + b"".join() 3x peak RSS spike and honors DB `norm`).
            mat = np.empty((n_est, dim), dtype=np_dtype)
            scales = np.empty((n_est,), dtype=np.float32)
            norms: Optional[np.ndarray] = np.empty((n_est,), dtype=np.float32) if dtype == "int8" else None
            ids: List[Any] = []
            parent_ids: Optional[List[int]] = [] if parent_col else None
            id_to_row: Dict[Any, int] = {}

            sel_cols = (
                f"{id_col}, {parent_col}, vector, scale, norm"
                if parent_col
                else f"{id_col}, vector, scale, norm"
            )
            cur = self.db.conn().cursor()
            cur.row_factory = None
            idx = 0
            try:
                # Static table/column identifiers exclusively from `_SCOPE_TABLES`.
                cur.execute(
                    f"SELECT {sel_cols} FROM {table} WHERE model_id = ? ORDER BY {id_col}",  # nosec B608
                    (model_id,),
                )
                for row in cur:
                    if idx >= n_est:
                        break
                    if parent_col:
                        item_id, p_id, blob_raw, sc_raw, nm_raw = row
                    else:
                        item_id, blob_raw, sc_raw, nm_raw = row
                        p_id = None
                    if blob_raw is None:
                        continue
                    mv = memoryview(blob_raw)
                    if mv.nbytes != expected_bytes:
                        continue
                    row_vec = np.frombuffer(mv, dtype=np_dtype)
                    mat[idx] = row_vec
                    sc_val = float(sc_raw) if sc_raw is not None else 1.0
                    scales[idx] = sc_val
                    if norms is not None:
                        nm_val = float(nm_raw) if nm_raw is not None else 0.0
                        if (
                            not math.isfinite(nm_val)
                            or nm_val <= 1e-12
                            or (abs(nm_val - 1.0) < 1e-6 and sc_val < 0.1)
                        ):
                            nm_val = float(np.linalg.norm(row_vec.astype(np.float32)))
                        norms[idx] = nm_val
                    ids.append(item_id)
                    if parent_ids is not None and p_id is not None:
                        parent_ids.append(int(p_id))
                    id_to_row[item_id] = idx
                    idx += 1
            finally:
                cur.close()

            if idx == 0:
                return None
            if idx < n_est:
                mat = np.ascontiguousarray(mat[:idx])
                scales = np.ascontiguousarray(scales[:idx])
                if norms is not None:
                    norms = np.ascontiguousarray(norms[:idx])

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
                norms=norms,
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
            self.db.bump_meta_stamp("custom_docs_at", conn=conn)
        self.invalidate("custom_docs")
        return True

    def _semantic_candidates(
        self, scope: str, q_vec: np.ndarray, top_k: int
    ) -> Tuple[List[Tuple[Any, float]], bool]:
        sm = self._load_scope(scope)
        if sm is None or sm.matrix.shape[0] == 0:
            return [], False
        k = min(top_k, sm.matrix.shape[0])
        if k <= 0:
            return [], True
        idx, top_scores = sm.score_topk(q_vec, k)
        return [(sm.ids[int(i)], float(sc)) for i, sc in zip(idx, top_scores)], True

    def _exact_id_hits(
        self,
        query: str,
        scopes: Sequence[str],
        *,
        program: Optional[str],
        topic: Optional[str],
        min_severity: Optional[str],
        status: Optional[str],
        source: Optional[str],
    ) -> List[Dict[str, Any]]:
        """Resolve canonical security identifiers (CVE, CWE, ATT&CK, CAPEC, WSTG, EDB, #report_id) to rank #1."""
        from ..core.db import escape_like, parse_exact_security_id

        parsed = parse_exact_security_id(query)
        if parsed is None:
            return []
        ekind, eid = parsed
        scope_set = set(scopes)
        out: List[Dict[str, Any]] = []
        seen: set[Tuple[str, Any]] = set()

        def _add_items(items: List[Dict[str, Any]], score_val: float, alias_tag: Optional[str] = None) -> None:
            for idx, item in enumerate(items):
                raw_id = item.pop("_raw_id", item.get("id"))
                key = (item["scope"], raw_id)
                if key in seen:
                    continue
                seen.add(key)
                if alias_tag and alias_tag not in (item.get("title") or ""):
                    item["title"] = f"[{alias_tag}] {item['title']}"
                item["exact_id_match"] = eid
                item["rrf_score"] = round(score_val - idx * 0.001, 6)
                item["semantic_score"] = None
                item["bm25_score"] = None
                out.append(item)

        if ekind == "report" and "reports" in scope_set:
            rid = int(eid)
            row = self.db.fetchone("SELECT id FROM reports WHERE id = ?", (rid,))
            if row:
                hyd = self._hydrate_scope(
                    "reports",
                    [rid],
                    program=program,
                    topic=topic,
                    min_severity=min_severity,
                    status=status,
                    source=source,
                )
                _add_items(hyd, 1.05)

        elif ekind == "cve":
            if "cves" in scope_set:
                c = get_cve(self.db, eid)
                if c:
                    hyd = self._hydrate_scope(
                        "cves",
                        [eid],
                        program=program,
                        topic=topic,
                        min_severity=min_severity,
                        status=status,
                        source=source,
                    )
                    _add_items(hyd, 1.05)
            if "reports" in scope_set:
                rep_ids = [
                    int(r["id"])
                    for r in self.db.fetchall(
                        "SELECT id FROM reports WHERE cve_ids LIKE ? ESCAPE '\\' ORDER BY votes DESC LIMIT 5",
                        (escape_like(eid),),
                    )
                ]
                if rep_ids:
                    hyd = self._hydrate_scope(
                        "reports",
                        rep_ids,
                        program=program,
                        topic=topic,
                        min_severity=min_severity,
                        status=status,
                        source=source,
                    )
                    _add_items(hyd, 0.95)

        elif ekind == "cwe":
            if "techniques" in scope_set:
                trows = self.db.exact_technique_rows("cwe", eid, limit=4)
                if trows:
                    hyd = self._hydrate_scope(
                        "techniques",
                        [int(r["id"]) for r in trows],
                        program=program,
                        topic=topic,
                        min_severity=min_severity,
                        status=status,
                        source=source,
                    )
                    _add_items(hyd, 1.05)
            if "reports" in scope_set:
                rep_ids = [
                    int(r["id"])
                    for r in self.db.fetchall(
                        "SELECT id FROM reports WHERE upper(cwe_id) = ? ORDER BY votes DESC LIMIT 5",
                        (eid,),
                    )
                ]
                if rep_ids:
                    hyd = self._hydrate_scope(
                        "reports",
                        rep_ids,
                        program=program,
                        topic=topic,
                        min_severity=min_severity,
                        status=status,
                        source=source,
                    )
                    _add_items(hyd, 0.92)

        elif ekind in ("attack", "capec", "wstg", "edb") and "techniques" in scope_set:
            trows = self.db.exact_technique_rows(ekind, eid, limit=5)
            if trows:
                alias_tag = eid if any(r.get("_exact_alias_id") for r in trows) else None
                hyd = self._hydrate_scope(
                    "techniques",
                    [int(r["id"]) for r in trows],
                    program=program,
                    topic=topic,
                    min_severity=min_severity,
                    status=status,
                    source=source,
                )
                _add_items(hyd, 1.05, alias_tag=alias_tag)

        return out

    def _embedded_id_hits(
        self,
        query: str,
        scopes: Sequence[str],
        *,
        program: Optional[str],
        topic: Optional[str],
        min_severity: Optional[str],
        status: Optional[str],
        source: Optional[str],
        q_terms: Optional[Sequence[str]] = None,
        soft_boosts_out: Optional[Dict[Tuple[str, Any], Tuple[float, str]]] = None,
    ) -> List[Dict[str, Any]]:
        """Extract explicit security IDs embedded inside longer natural-language queries.

        Reserves `0.96` fast-path pinning for specific instance IDs (`CVE-*`, `T1xxx`,
        `CAPEC-*`, `WSTG-*`, `EDB-*`, `#report_id`) OR short CWE queries (`len(q_terms) <= 5`).
        For longer multi-clause symptom/product queries containing `(CWE-NNN)`, populates
        `soft_boosts_out` with a soft `+0.004` additive RRF boost instead of hijacking Rank #1.
        """
        found_ids: List[Tuple[str, str]] = []
        seen_ids: set[Tuple[str, str]] = set()
        patterns = (
            ("cve", re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)),
            ("cwe", re.compile(r"\b(CWE-\d{1,5})\b", re.IGNORECASE)),
            ("attack", re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")),
            ("capec", re.compile(r"\b(CAPEC-\d{1,4})\b", re.IGNORECASE)),
            ("wstg", re.compile(r"\b(WSTG-[A-Z]{4}-\d{2})\b", re.IGNORECASE)),
            ("edb", re.compile(r"\b(EDB-\d{3,7})\b", re.IGNORECASE)),
            ("report", re.compile(r"(?:^|\s)#(\d{4,8})\b")),
        )
        for kind, rx in patterns:
            for m in rx.finditer(query or ""):
                val = m.group(1).upper()
                key = (kind, val)
                if key not in seen_ids:
                    seen_ids.add(key)
                    found_ids.append(key)
                    if len(found_ids) >= 3:
                        break
            if len(found_ids) >= 3:
                break

        if not found_ids:
            return []

        terms_count = len(q_terms) if q_terms is not None else len(_clean_words(query))
        scope_set = set(scopes)
        out: List[Dict[str, Any]] = []
        seen_out: set[Tuple[str, Any]] = set()

        def _push(items: Sequence[Dict[str, Any]], score: float) -> None:
            for it in items:
                raw_id = it.pop("_raw_id")
                k = (it["scope"], raw_id)
                if k in seen_out:
                    continue
                seen_out.add(k)
                it["rrf_score"] = round(score, 6)
                it["semantic_score"] = None
                it["bm25_score"] = round(score * 25.0, 4)
                it["exact_id_match"] = True
                it["_exact_key"] = k
                out.append(it)

        for ekind, eid in found_ids:
            if ekind == "report" and "reports" in scope_set:
                rid = int(eid)
                row = self.db.fetchone("SELECT id FROM reports WHERE id = ?", (rid,))
                if row:
                    hyd = self._hydrate_scope(
                        "reports",
                        [rid],
                        program=program,
                        topic=topic,
                        min_severity=min_severity,
                        status=status,
                        source=source,
                    )
                    _push(hyd, 0.96)
            elif ekind == "cve" and "cves" in scope_set:
                row = self.db.fetchone("SELECT id FROM cves WHERE id = ?", (eid,))
                if row:
                    hyd = self._hydrate_scope(
                        "cves",
                        [str(row["id"])],
                        program=program,
                        topic=topic,
                        min_severity=min_severity,
                        status=status,
                        source=source,
                    )
                    _push(hyd, 0.96)
            elif ekind == "cwe" and "techniques" in scope_set:
                trows = self.db.exact_technique_rows("cwe", eid, limit=3)
                if trows:
                    if terms_count <= 5:
                        hyd = self._hydrate_scope(
                            "techniques",
                            [int(r["id"]) for r in trows],
                            program=program,
                            topic=topic,
                            min_severity=min_severity,
                            status=status,
                            source=source,
                        )
                        _push(hyd, 0.96)
                    elif soft_boosts_out is not None:
                        for r in trows:
                            k = ("techniques", int(r["id"]))
                            prev = soft_boosts_out.get(k)
                            if prev is None or 0.004 > prev[0]:
                                soft_boosts_out[k] = (0.004, eid)
            elif ekind in ("attack", "capec", "wstg", "edb") and "techniques" in scope_set:
                trows = self.db.exact_technique_rows(ekind, eid, limit=3)
                if trows:
                    hyd = self._hydrate_scope(
                        "techniques",
                        [int(r["id"]) for r in trows],
                        program=program,
                        topic=topic,
                        min_severity=min_severity,
                        status=status,
                        source=source,
                    )
                    _push(hyd, 0.96)
        return out

    def _has_entity_links(self) -> bool:
        ver = self.db.corpus_version()
        cached = self._entity_links_present_cache
        if cached is not None and cached[0] == ver:
            return cached[1]
        present = False
        try:
            tbl = self.db.fetchone(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='entity_links'"
            )
            if tbl is not None:
                row = self.db.fetchone("SELECT 1 FROM entity_links LIMIT 1")
                present = row is not None
        except Exception:
            present = False
        self._entity_links_present_cache = (ver, present)
        return present

    def _has_custom_docs(self) -> bool:
        ver = self.db.data_version()
        cached = self._custom_docs_nonempty_cache
        if cached is not None and cached[0] == ver:
            return cached[1]
        present = False
        try:
            row = self.db.fetchone("SELECT 1 FROM custom_docs LIMIT 1")
            present = row is not None
        except Exception:
            present = False
        self._custom_docs_nonempty_cache = (ver, present)
        return present

    def _entity_links_boost_map(
        self,
        analysis: Dict[str, Any],
        scopes: Sequence[str],
    ) -> Dict[Tuple[str, Any], Tuple[float, str]]:
        """1-hop deterministic graph boost over `entity_links` using exact composite B-tree seeks.

        Applies `ORDER BY weight DESC` with a per-target-type quota (max 20 per type) so huge
        hubs (e.g. `CWE-79`) never starve rare cross-framework hops (`capec`, `attack`, `sigma`,
        `exploitdb`), and activates all `sigma` and `exploitdb` edges.
        """
        if not self._has_entity_links():
            return {}
        sec_ids: List[Tuple[str, str]] = analysis.get("security_ids") or []
        if not sec_ids:
            return {}
        scope_set = set(scopes)
        boosts: Dict[Tuple[str, Any], Tuple[float, str]] = {}

        # Canonicalize seed types for exact composite index lookup (map 'edb' -> 'exploitdb' too)
        seed_pairs: List[Tuple[str, str]] = []
        seen_seeds: set[Tuple[str, str]] = set()
        for kind, ident in sec_ids[:4]:
            k_low = kind.lower()
            ident_up = ident.upper()
            for q_kind in (("exploitdb", "edb") if k_low == "edb" else (k_low,)):
                pair = (q_kind, ident_up)
                if pair not in seen_seeds:
                    seen_seeds.add(pair)
                    seed_pairs.append(pair)

        rows: List[Any] = []
        try:
            q_out = (
                "SELECT src_type, src_id, rel, dst_type, dst_id, weight FROM ("
                "  SELECT src_type, src_id, rel, dst_type, dst_id, weight, "
                "         ROW_NUMBER() OVER (PARTITION BY dst_type ORDER BY weight DESC, dst_id ASC) AS rn "
                "  FROM entity_links WHERE src_type = ? AND src_id = ?"
                ") WHERE rn <= 20"
            )
            q_in = (
                "SELECT src_type, src_id, rel, dst_type, dst_id, weight FROM ("
                "  SELECT src_type, src_id, rel, dst_type, dst_id, weight, "
                "         ROW_NUMBER() OVER (PARTITION BY src_type ORDER BY weight DESC, src_id ASC) AS rn "
                "  FROM entity_links WHERE dst_type = ? AND dst_id = ?"
                ") WHERE rn <= 20"
            )
            for s_type, s_id in seed_pairs:
                rows.extend(self.db.fetchall(q_out, (s_type, s_id)))
                rows.extend(self.db.fetchall(q_in, (s_type, s_id)))
        except Exception:
            return {}
        if not rows:
            return {}

        # Sort merged multi-seed edges descending by weight and enforce max-20 quota per target type
        rows.sort(key=lambda r: float(r["weight"] or 1.0), reverse=True)
        seed_set = set(seed_pairs)
        per_type_counts: Dict[str, int] = {}
        tech_lookups: List[Tuple[str, str, float, str]] = []

        for r in rows:
            st, sid = str(r["src_type"]), str(r["src_id"])
            dt, did = str(r["dst_type"]), str(r["dst_id"])
            w = min(2.0, float(r["weight"] or 1.0))
            rel = str(r["rel"] or "linked")
            if (st, sid) in seed_set:
                target_type, target_id, origin = dt, did, f"{sid}->{rel}"
            else:
                target_type, target_id, origin = st, sid, f"{did}<-{rel}"

            cnt = per_type_counts.get(target_type, 0)
            if cnt >= 20:
                continue
            per_type_counts[target_type] = cnt + 1

            if target_type == "report" and "reports" in scope_set:
                try:
                    key = ("reports", int(target_id))
                    prev = boosts.get(key)
                    if prev is None or w > prev[0]:
                        boosts[key] = (w, origin)
                except ValueError:
                    pass
            elif target_type == "cve" and "cves" in scope_set:
                key = ("cves", target_id.upper())
                prev = boosts.get(key)
                if prev is None or w > prev[0]:
                    boosts[key] = (w, origin)
            elif target_type == "technique" and "techniques" in scope_set:
                try:
                    key = ("techniques", int(target_id))
                    prev = boosts.get(key)
                    if prev is None or w > prev[0]:
                        boosts[key] = (w, origin)
                except ValueError:
                    pass
            elif target_type == "sigma" and "techniques" in scope_set:
                if target_id.isdigit():
                    key = ("techniques", int(target_id))
                    prev = boosts.get(key)
                    if prev is None or w > prev[0]:
                        boosts[key] = (w, origin)
                else:
                    tech_lookups.append(("sigma", target_id, w, origin))
            elif target_type == "exploitdb" and "techniques" in scope_set:
                tech_lookups.append(("edb", target_id.upper(), w, origin))
            elif target_type in ("cwe", "capec", "attack", "wstg", "edb") and "techniques" in scope_set:
                tech_lookups.append((target_type, target_id.upper(), w, origin))

        for tkind, tid_str, w, origin in tech_lookups[:40]:
            for tr in self.db.exact_technique_rows(tkind, tid_str, limit=2):
                key = ("techniques", int(tr["id"]))
                prev = boosts.get(key)
                if prev is None or w > prev[0]:
                    boosts[key] = (w, origin)
        return boosts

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
        skip_or_fallback: bool = False,
        or_trigger_min: int = 8,
        precomputed_words: Optional[Sequence[str]] = None,
        precomputed_focus: Optional[Sequence[str]] = None,
    ) -> List[Tuple[Any, float, bool]]:
        """Pure-inner FTS5 retrieval: strict AND -> focused high-signal AND -> capped top-3 OR."""
        from ..core.db import PROGRAM_SQL, WEAK_SQL, escape_like

        has_report_filter = bool(program or topic or min_severity or status)
        words_shared = list(precomputed_words) if precomputed_words is not None else _clean_words(query)

        if scope == "reports":
            words_rep = words_shared
            if not words_rep:
                return []

            where_base: List[str] = []
            args_base: List[Any] = []
            if program:
                where_base.append(f"({PROGRAM_SQL} LIKE ? ESCAPE '\\' OR r.program LIKE ? ESCAPE '\\')")
                pat = escape_like(program)
                args_base.extend([pat, pat])
            if min_severity and min_severity.lower() in SEVERITIES:
                idx = SEVERITIES.index(min_severity.lower())
                allowed = SEVERITIES[idx:]
                where_base.append(f"r.severity IN ({','.join('?' for _ in allowed)})")
                args_base.extend(allowed)
            if status:
                sub = next((x[2] for x in STATUSES if x[0] == status.lower() or x[2] == status.lower()), None)
                if sub:
                    where_base.append("r.substate = ?")
                    args_base.append(sub)

            def _run_rep(expr: Optional[str], lim_n: int) -> List[Tuple[int, float]]:
                if not expr:
                    return []
                try:
                    if not has_report_filter:
                        # Pure inner FTS5 scan: ZERO pre-LIMIT JOINs (2.3x-3x faster!)
                        rows = self.db.fetchall(
                            "SELECT rowid AS id, -bm25(reports_fts, 10.0, 4.0, 4.0, 2.0, 1.0) AS score "
                            "FROM reports_fts WHERE reports_fts MATCH ? "
                            "ORDER BY bm25(reports_fts, 10.0, 4.0, 4.0, 2.0, 1.0) LIMIT ?",
                            (expr, lim_n),
                        )
                        return [(int(r["id"]), float(r["score"])) for r in rows]
                    wh = ["reports_fts MATCH ?"] + where_base
                    rows = self.db.fetchall(
                        "SELECT r.id, -bm25(reports_fts, 10.0, 4.0, 4.0, 2.0, 1.0) AS score, "
                        f"{WEAK_SQL.replace('weakness', 'r.weakness')} AS eff_weak "
                        "FROM reports_fts JOIN reports r ON r.id = reports_fts.rowid "
                        f"WHERE {' AND '.join(wh)} ORDER BY bm25(reports_fts, 10.0, 4.0, 4.0, 2.0, 1.0) LIMIT ?",
                        tuple([expr] + args_base + [lim_n]),
                    )
                except Exception:
                    return []
                res_list: List[Tuple[int, float]] = []
                for r in rows:
                    if topic and not _matches_topic(r["eff_weak"], topic):
                        continue
                    res_list.append((int(r["id"]), float(r["score"])))
                return res_list

            return _run_tiered_fts(
                query,
                words_rep,
                limit,
                _run_rep,
                skip_or_fallback=skip_or_fallback,
                or_trigger_min=or_trigger_min,
                focus_terms=precomputed_focus,
            )

        if scope == "sections":
            words = words_shared
            if not words:
                return []

            def _run_sec(expr: Optional[str], lim_n: int) -> List[Tuple[int, float]]:
                if not expr:
                    return []
                try:
                    if not has_report_filter:
                        # Pure inner FTS5 scan: eliminates 56.6 ms pre-LIMIT 2-table JOIN!
                        rows = self.db.fetchall(
                            "SELECT rowid AS id, -bm25(sections_fts, 2.0, 1.0) AS score "
                            "FROM sections_fts WHERE sections_fts MATCH ? "
                            "ORDER BY bm25(sections_fts, 2.0, 1.0) LIMIT ?",
                            (expr, lim_n),
                        )
                        return [(int(r["id"]), float(r["score"])) for r in rows]
                    rows = self.db.fetchall(
                        "SELECT s.id, s.report_id, -bm25(sections_fts, 2.0, 1.0) AS score, "
                        "COALESCE(r.program_name, r.program) AS prog, r.severity, r.substate, "
                        "COALESCE(r.weakness, NULLIF(r.weakness_guess, '')) AS eff_weak "
                        "FROM sections_fts JOIN sections s ON s.id = sections_fts.rowid "
                        "JOIN reports r ON r.id = s.report_id "
                        "WHERE sections_fts MATCH ? ORDER BY bm25(sections_fts, 2.0, 1.0) LIMIT ?",
                        (expr, lim_n * 2),
                    )
                except Exception:
                    return []
                res_list: List[Tuple[int, float]] = []
                for r in rows:
                    if program and program.lower() not in (r["prog"] or "").lower():
                        continue
                    if topic and not _matches_topic(r["eff_weak"], topic):
                        continue
                    if not _passes_sev_status(r["severity"], r["substate"], min_severity, status):
                        continue
                    res_list.append((int(r["id"]), float(r["score"])))
                    if len(res_list) >= lim_n:
                        break
                return res_list

            return _run_tiered_fts(
                query,
                words,
                limit,
                _run_sec,
                skip_or_fallback=skip_or_fallback,
                or_trigger_min=or_trigger_min,
                focus_terms=precomputed_focus,
            )

        if scope == "techniques":
            words = words_shared
            if not words:
                return []
            has_src = bool(source and source.strip())

            def _run_tech(expr: Optional[str], lim_n: int) -> List[Tuple[int, float]]:
                if not expr:
                    return []
                try:
                    if not has_src:
                        rows = self.db.fetchall(
                            "SELECT rowid AS id, -bm25(techniques_fts, 3.0, 6.0, 1.0) AS score "
                            "FROM techniques_fts WHERE techniques_fts MATCH ? "
                            "ORDER BY bm25(techniques_fts, 3.0, 6.0, 1.0) LIMIT ?",
                            (expr, lim_n),
                        )
                        return [(int(r["id"]), float(r["score"])) for r in rows]
                    rows = self.db.fetchall(
                        "SELECT t.id, -bm25(techniques_fts, 3.0, 6.0, 1.0) AS score "
                        "FROM techniques_fts JOIN techniques t ON t.id = techniques_fts.rowid "
                        "WHERE techniques_fts MATCH ? AND lower(t.source) = lower(?) "
                        "ORDER BY bm25(techniques_fts, 3.0, 6.0, 1.0) LIMIT ?",
                        (expr, source.strip(), lim_n),
                    )
                    return [(int(r["id"]), float(r["score"])) for r in rows]
                except Exception:
                    return []

            return _run_tiered_fts(
                query,
                words,
                limit,
                _run_tech,
                skip_or_fallback=skip_or_fallback,
                or_trigger_min=or_trigger_min,
                focus_terms=precomputed_focus,
            )

        if scope == "cves":
            words = words_shared
            if not words:
                return []

            def _run_cve(expr: Optional[str], lim_n: int) -> List[Tuple[str, float]]:
                if not expr:
                    return []
                try:
                    # Pure inner FTS5 LIMIT before joining cves rowid -> id
                    rows = self.db.fetchall(
                        "SELECT c.id, m.score FROM ("
                        "  SELECT rowid AS rid, -bm25(cves_fts) AS score "
                        "  FROM cves_fts WHERE cves_fts MATCH ? "
                        "  ORDER BY bm25(cves_fts) LIMIT ?"
                        ") m JOIN cves c ON c.rowid = m.rid",
                        (expr, lim_n),
                    )
                    return [(str(r["id"]), float(r["score"])) for r in rows]
                except Exception:
                    return []

            out_c = _run_tiered_fts(
                query,
                words,
                limit,
                _run_cve,
                skip_or_fallback=skip_or_fallback,
                or_trigger_min=or_trigger_min,
                focus_terms=precomputed_focus,
            )
            if out_c:
                return out_c
            hits = find_cves(self.db, query, limit=limit)
            return [(str(h["id"]), float(limit - i), False) for i, h in enumerate(hits)]

        if scope == "custom_docs":
            if not self._has_custom_docs():
                return []
            rows = search_custom_docs_fts(self.db, query, program=program, limit=limit)
            return [(int(r["id"]), float(r.get("bm25_score") or 0.0), True) for r in rows]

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
        rerank: Optional[bool] = None,
        query_vec: Optional[np.ndarray] = None,
    ) -> Dict[str, Any]:
        """Search across one or all scopes with exact-ID fast-path, SIMD Int8 dense scoring, and Retrieval v3 fusion."""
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
                "reranker_used": False,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "total_candidates": 0,
                "results": [],
            }

        if src_filter and scope == "all":
            scopes = ["techniques"]
        elif scope == "all":
            scopes = ["reports", "sections", "techniques", "cves"]
            if self._has_custom_docs():
                scopes.append("custom_docs")
        else:
            scopes = [scope] if scope in _SCOPE_TABLES else ["reports"]

        # 0. Deterministic <1 ms query analysis (security IDs, acronyms, tech versions, classes)
        analysis = analyze_security_query(q)
        q_terms = _clean_words(q)

        # 1. Exact security identifier fast-path (standalone OR embedded in NL query)
        exact_items: List[Dict[str, Any]] = []
        exact_keys: set[Tuple[str, Any]] = set()
        soft_cwe_boosts: Dict[Tuple[str, Any], Tuple[float, str]] = {}
        if req_mode in ("hybrid", "lexical"):
            exact_items = self._exact_id_hits(
                q,
                scopes,
                program=program,
                topic=topic,
                min_severity=min_severity,
                status=status,
                source=src_filter,
            )
            if not exact_items:
                exact_items = self._embedded_id_hits(
                    q,
                    scopes,
                    program=program,
                    topic=topic,
                    min_severity=min_severity,
                    status=status,
                    source=src_filter,
                    q_terms=q_terms,
                    soft_boosts_out=soft_cwe_boosts,
                )
            for item in exact_items:
                ek = item.pop("_exact_key", None)
                exact_keys.add(ek if ek is not None else (item["scope"], item["id"]))

        # 2. Dense query encoding with unrestricted security acronym expansion (up to 3 acronyms)
        q_vec: Optional[np.ndarray] = None
        if req_mode in ("hybrid", "semantic") and q:
            if query_vec is not None:
                try:
                    q_vec = np.asarray(query_vec, dtype=np.float32).reshape(-1)
                except Exception:
                    q_vec = None
            elif self.embedder.available:
                try:
                    sem_q = expand_security_query(q, max_acronyms=3)
                    q_vec = self.embedder.encode([sem_q], is_query=True)[0]
                except Exception:
                    q_vec = None

        # 3. Collect candidates concurrently in GIL-free C (AVX2/NEON SIMD + SQLite WAL FTS5),
        #    then hydrate viable candidates sequentially on the main thread (avoids 3x Python GIL thrashing!).
        candidate_depth = max(lim * 8, 80)
        focus_terms = _discriminative_terms(q, q_terms, max_terms=4)
        n_q_terms = max(1, len(q_terms))
        multi_scope = len(scopes) > 1
        has_post_filter = bool(program or topic or min_severity or status or src_filter)

        def _score_one_scope(
            sc: str,
        ) -> Tuple[str, bool, List[Tuple[Any, float]], List[Tuple[Any, float, bool]]]:
            vec_hits: List[Tuple[Any, float]] = []
            has_vecs = False
            sm: Optional[_ScopeMatrix] = None
            if q_vec is not None and req_mode in ("hybrid", "semantic"):
                sm = self._load_scope(sc)
                if sm is not None and sm.matrix.shape[0] > 0:
                    has_vecs = True
                    sem_depth = max(candidate_depth, 1000) if (sc == "techniques" and src_filter) else candidate_depth
                    k = min(sem_depth, sm.matrix.shape[0])
                    if k > 0:
                        idx, top_scores = sm.score_topk(q_vec, k)
                        vec_hits = [(sm.ids[int(i)], float(s)) for i, s in zip(idx, top_scores)]

            lex_hits: List[Tuple[Any, float, bool]] = []
            if req_mode in ("hybrid", "lexical") or (req_mode == "semantic" and not has_vecs):
                # In hybrid multi-scope mode, skip expensive sections OR-fallback when dense sections
                # already returned strong hits (AND + focused-AND still run in <1 ms).
                skip_sec_or = bool(
                    multi_scope
                    and sc == "sections"
                    and req_mode == "hybrid"
                    and has_vecs
                    and len(vec_hits) >= 20
                )
                or_min = 3 if (req_mode == "hybrid" and has_vecs) else 8
                lex_hits = self._lexical_candidates(
                    sc,
                    q,
                    candidate_depth,
                    program=program,
                    topic=topic,
                    min_severity=min_severity,
                    status=status,
                    source=src_filter,
                    skip_or_fallback=skip_sec_or,
                    or_trigger_min=or_min,
                    precomputed_words=q_terms,
                    precomputed_focus=focus_terms[:3],
                )

            # Exact dense rescoring of semantically relevant lexical-only candidates (~0.01 ms):
            # eliminates top-K cutoff cliffs while gating out low-cosine lexical noise (< 0.35).
            if req_mode == "hybrid" and q_vec is not None and sm is not None and lex_hits:
                seen_vec = {iid for iid, _ in vec_hits}
                miss_rows: List[int] = []
                miss_ids: List[Any] = []
                for iid, _, _ in lex_hits:
                    if iid not in seen_vec:
                        row_i = sm.id_to_row.get(iid)
                        if row_i is not None:
                            seen_vec.add(iid)
                            miss_rows.append(row_i)
                            miss_ids.append(iid)
                if miss_rows:
                    r_arr = np.asarray(miss_rows, dtype=np.int64)
                    sub_vecs = sm.matrix[r_arr].astype(np.float32)
                    sub_dots = (sub_vecs @ q_vec) * sm.scales[r_arr]
                    for iid, sc_val in zip(miss_ids, sub_dots.tolist()):
                        if sc_val >= 0.35:
                            vec_hits.append((iid, float(sc_val)))

            return sc, has_vecs, vec_hits, lex_hits

        if multi_scope:
            pool = self._get_search_pool()
            futures = [pool.submit(_score_one_scope, sc) for sc in scopes]
            raw_scope_results = [f.result() for f in futures]
        else:
            raw_scope_results = [_score_one_scope(scopes[0])]

        any_vec_used = False
        raw_vec_scores: Dict[Tuple[str, Any], float] = {}
        raw_lex_by_scope: Dict[str, List[Tuple[Any, float, bool]]] = {}
        raw_vec_by_scope: Dict[str, List[Tuple[Any, float]]] = {}

        for sc, has_vecs, vec_hits, lex_hits in raw_scope_results:
            if has_vecs:
                any_vec_used = True
            raw_vec_by_scope[sc] = vec_hits
            raw_lex_by_scope[sc] = lex_hits
            for iid, cos_val in vec_hits:
                key = (sc, iid)
                if key not in exact_keys:
                    raw_vec_scores[key] = cos_val

        # Pre-prune hopeless semantic-only tail rows before SQLite blob hydration when unfiltered
        # (retains ALL lexical matches + ALL top global semantic hits for zero recall loss at 3x lower SQL IO!)
        top_sem_keep: Optional[set[Tuple[str, Any]]] = None
        if not has_post_filter and raw_vec_scores:
            keep_n = max(lim * 3, 32) if req_mode == "semantic" else max(lim * 4, 48)
            if len(raw_vec_scores) > keep_n:
                sorted_keys = sorted(raw_vec_scores.items(), key=lambda kv: kv[1], reverse=True)
                top_sem_keep = {k for k, _ in sorted_keys[:keep_n]}

        hydrated_by_key: Dict[Tuple[str, Any], Dict[str, Any]] = {}
        vec_scores: Dict[Tuple[str, Any], float] = {}
        lex_meta: Dict[Tuple[str, Any], Tuple[float, bool, int]] = {}  # (bm25, is_and, scope_rank)

        for sc in scopes:
            vec_hits = raw_vec_by_scope.get(sc, [])
            lex_hits = raw_lex_by_scope.get(sc, [])
            lex_id_set = {iid for iid, _, _ in lex_hits}
            if top_sem_keep is not None:
                kept_vec_ids = [iid for iid, _ in vec_hits if (sc, iid) in top_sem_keep or iid in lex_id_set]
            else:
                kept_vec_ids = [iid for iid, _ in vec_hits]
            all_ids = list(dict.fromkeys(kept_vec_ids + [iid for iid, _, _ in lex_hits]))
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
            kept_ids = {item["_raw_id"] for item in hydrated}
            for item in hydrated:
                raw_id = item.pop("_raw_id")
                key = (sc, raw_id)
                if key not in exact_keys:
                    hydrated_by_key[key] = item

            for iid, cos_val in vec_hits:
                key = (sc, iid)
                if iid in kept_ids and key not in exact_keys:
                    vec_scores[key] = cos_val

            l_rank = 0
            for iid, bm25_val, is_and in lex_hits:
                key = (sc, iid)
                if iid in kept_ids and key not in exact_keys:
                    l_rank += 1
                    lex_meta[key] = (bm25_val, is_and, l_rank)

        # Optional 1-hop entity_links graph boost + soft long-query CWE boosts
        graph_boosts = self._entity_links_boost_map(analysis, scopes)
        extra_boost_keys = list(graph_boosts.keys()) + list(soft_cwe_boosts.keys())
        if extra_boost_keys:
            missing_by_scope: Dict[str, List[Any]] = {}
            for sc_g, iid_g in extra_boost_keys:
                if (sc_g, iid_g) not in hydrated_by_key and (sc_g, iid_g) not in exact_keys:
                    missing_by_scope.setdefault(sc_g, []).append(iid_g)
            for sc_g, miss_ids in missing_by_scope.items():
                dedup_ids = list(dict.fromkeys(miss_ids))[:12]
                for item in self._hydrate_scope(
                    sc_g,
                    dedup_ids,
                    program=program,
                    topic=topic,
                    min_severity=min_severity,
                    status=status,
                    source=src_filter,
                ):
                    raw_id = item.pop("_raw_id")
                    key = (sc_g, raw_id)
                    if key not in exact_keys:
                        hydrated_by_key[key] = item

        # 4. Compute GLOBAL calibrated rankings across all scopes
        global_vec_order = sorted(vec_scores.items(), key=lambda kv: kv[1], reverse=True)
        global_vec_rank: Dict[Tuple[str, Any], Tuple[int, float]] = {
            k: (idx + 1, sc_val) for idx, (k, sc_val) in enumerate(global_vec_order)
        }

        _SCOPE_TIE = {"reports": 0.08, "cves": 0.07, "techniques": 0.06, "custom_docs": 0.05, "sections": 0.0}
        max_bm25 = max([max(0.0, v[0]) for v in lex_meta.values()], default=1.0)
        max_bm25 = max(max_bm25, 5.0)
        rare_q_terms = focus_terms
        n_rare = max(1, len(rare_q_terms))

        lex_strengths: List[Tuple[Tuple[str, Any], float, float, float, float, float]] = []
        q_low_norm = " ".join(q.lower().split())
        q_term_set = set(q_terms)
        for key, (bm25_val, is_and, sc_rank) in lex_meta.items():
            item = hydrated_by_key.get(key)
            if item is None:
                continue
            title_low = (item.get("title") or "").lower()
            snip_low = (item.get("snippet") or "").lower()
            prog_low = (item.get("program") or item.get("product") or "").lower()
            src_low = (item.get("source") or "").lower()
            head_low = f"{title_low} {prog_low} {src_low}"
            body_low = f"{head_low} {snip_low}"
            title_cov = sum(1 for w in q_terms if _term_in_text(w, head_low)) / n_q_terms
            body_cov = sum(1 for w in q_terms if _term_in_text(w, body_low)) / n_q_terms
            rare_head_cov = sum(1 for w in rare_q_terms if _term_in_text(w, head_low)) / n_rare

            # Title precision: fraction of the candidate's own title tokens matched by the query
            title_core = title_low.rsplit(">", 1)[-1].strip() if ">" in title_low else title_low.strip()
            t_toks = [w for w in _WORD_TOKEN_RE.findall(title_core) if len(w) >= 2 and w not in _STOP_WORDS]
            if t_toks:
                t_prec = sum(1 for tw in t_toks if tw in q_term_set or tw in q_low_norm) / len(t_toks)
            else:
                t_prec = 0.0
            exact_title_hit = 1.0 if (len(title_core) >= 6 and title_core in q_low_norm) else 0.0

            bm25_pos = max(0.0, bm25_val)
            bm25_sat = bm25_pos / (bm25_pos + 10.0)
            bm25_rel = bm25_pos / max_bm25
            if multi_scope:
                strength = (
                    (2.4 if is_and else 0.0)
                    + 1.6 * title_cov
                    + 1.4 * rare_head_cov
                    + 1.1 * t_prec
                    + 1.0 * exact_title_hit
                    + 0.7 * body_cov
                    + 1.1 * bm25_rel
                    + 0.5 * bm25_sat
                    + _SCOPE_TIE.get(key[0], 0.0)
                    - 0.002 * sc_rank
                )
            else:
                strength = (
                    (2.5 if is_and else 0.0)
                    + 1.0 * title_cov
                    + 0.9 * rare_head_cov
                    + 1.0 * t_prec
                    + 1.0 * exact_title_hit
                    + bm25_sat
                    + 0.5 * bm25_rel
                    - 0.004 * sc_rank
                )
            lex_strengths.append((key, strength, title_cov, body_cov, bm25_rel, max(t_prec, exact_title_hit)))

        lex_strengths.sort(key=lambda x: x[1], reverse=True)
        global_lex_rank: Dict[Tuple[str, Any], Tuple[int, float, bool, float, float, float, float]] = {}
        for idx, (k, _strength, t_cov, b_cov, b_rel, t_prec_eff) in enumerate(lex_strengths):
            bm25_val, is_and, _sc_rank = lex_meta[k]
            global_lex_rank[k] = (idx + 1, bm25_val, is_and, t_cov, b_cov, b_rel, t_prec_eff)

        any_and_hit = any(v[2] for v in global_lex_rank.values())

        # 5. Retrieval v3 score-calibrated fusion (unpenalized strong semantic hits + section max-pooling)
        fused_by_key: Dict[Tuple[str, Any], Dict[str, Any]] = {}
        for key, item in hydrated_by_key.items():
            vr = global_vec_rank.get(key)
            lr = global_lex_rank.get(key)
            is_and_flag = bool(lr and lr[2])
            if req_mode == "semantic" and any_vec_used:
                rrf = (1.0 / (k_val + vr[0])) if vr else 0.0
            elif req_mode == "lexical" or not any_vec_used:
                rrf = (1.0 / (k_val + lr[0])) if lr else 0.0
            else:
                v_part = 0.0
                if vr:
                    v_rank_i, cos_v = vr
                    if lr is not None:
                        v_wt = a_val
                    elif v_rank_i <= 5 or cos_v >= 0.55:
                        # Retrieval v3: NEVER penalize strong semantic hits below OR-only lexical hits!
                        v_wt = a_val
                    else:
                        conf = min(1.0, max(0.45, (cos_v - 0.12) / 0.58))
                        v_wt = a_val * conf
                    v_part = v_wt / (k_val + v_rank_i)
                    if lr is None and v_rank_i <= 3 and cos_v >= 0.55 and not any_and_hit:
                        v_part += 0.0014 * min(1.0, (cos_v - 0.50) / 0.35)

                l_part = 0.0
                if lr:
                    l_rank_i, _bm25_v, is_and_v, t_cov, b_cov, b_rel, t_prec_eff = lr
                    if is_and_v:
                        l_part = (1.0 - a_val) / (k_val + l_rank_i)
                        rank_decay = 1.0 / (1.0 + 0.35 * (l_rank_i - 1))
                        l_part += (
                            0.0026 * (0.45 + 0.55 * b_rel)
                            + 0.0020 * t_cov
                            + 0.0020 * t_prec_eff
                        ) * rank_decay
                    else:
                        # OR-only lexical hits are coverage-scaled so single-word OR noise
                        # never outranks strong dense hits.
                        or_scale = 0.55 + 0.45 * min(1.0, b_cov)
                        l_part = ((1.0 - a_val) * or_scale) / (k_val + l_rank_i)
                        if l_rank_i <= 3 and b_rel >= 0.80 and t_cov >= 0.45:
                            l_part += 0.0012 * t_cov * b_rel
                rrf = v_part + l_part

            # Apply 1-hop entity_links graph boost when present
            gb = graph_boosts.get(key)
            if gb is not None:
                rrf += 0.0025 * gb[0]
                item["graph_linked_from"] = gb[1]

            # Apply soft additive RRF boost (+0.004) for CWE IDs inside long multi-clause queries
            scb = soft_cwe_boosts.get(key)
            if scb is not None:
                rrf += scb[0]
                item["cwe_soft_boost"] = scb[1]

            # Mild blue-team preference when query explicitly asks for Sigma/SIEM detection rules
            if analysis["prefer_blue_team"] and (item.get("source") or "").lower() == "sigmahq":
                rrf += 0.0012

            item["rrf_score"] = round(rrf, 6)
            item["semantic_score"] = round(vr[1], 4) if vr else None
            item["bm25_score"] = round(lr[1], 4) if lr else None
            item["_tie_both"] = 1 if (vr is not None and lr is not None) else 0
            item["_tie_and"] = 1 if is_and_flag else 0
            fused_by_key[key] = item

        # 5b. Section-to-report max-pooling (0.85 damping) in multi-scope searches containing both scopes
        if multi_scope and "reports" in scopes and "sections" in scopes:
            best_sec_by_report: Dict[int, Tuple[float, Dict[str, Any]]] = {}
            section_keys: List[Tuple[str, Any]] = []
            for key, item in list(fused_by_key.items()):
                if key[0] != "sections":
                    continue
                section_keys.append(key)
                rid = item.get("report_id")
                if rid is None:
                    continue
                rid_i = int(rid)
                damped = round(float(item["rrf_score"]) * 0.85, 6)
                item["rrf_score"] = damped
                prev = best_sec_by_report.get(rid_i)
                if prev is None or damped > prev[0]:
                    best_sec_by_report[rid_i] = (damped, item)

            # Propagate damped section signal into parent reports and deduplicate same-report sections
            for rid_i, (damped_sc, sec_item) in best_sec_by_report.items():
                parent_key = ("reports", rid_i)
                parent = fused_by_key.get(parent_key)
                if parent is not None:
                    boosted = max(float(parent["rrf_score"]), damped_sc) + 0.0006 * min(1.0, damped_sc / 0.015)
                    parent["rrf_score"] = round(boosted, 6)
                    if sec_item.get("heading") and not parent.get("matched_heading"):
                        parent["matched_heading"] = sec_item["heading"]
            # Drop duplicate sections whose parent report is already present in the candidate pool
            for skey in section_keys:
                sitem = fused_by_key.get(skey)
                if sitem is None:
                    continue
                rid = sitem.get("report_id")
                if rid is not None and (("reports", int(rid)) in fused_by_key or ("reports", int(rid)) in exact_keys):
                    fused_by_key.pop(skey, None)

        fused_items: List[Dict[str, Any]] = list(exact_items) + list(fused_by_key.values())
        fused_items.sort(
            key=lambda x: (
                x["rrf_score"],
                x.get("_tie_both", 1 if x.get("exact_id_match") else 0),
                x.get("_tie_and", 1 if x.get("exact_id_match") else 0),
                x["bm25_score"] if x["bm25_score"] is not None else -1.0,
                x["semantic_score"] if x["semantic_score"] is not None else -1.0,
            ),
            reverse=True,
        )

        # 5c. Optional offline ONNX INT8 cross-encoder reranking of top-20 non-exact candidates
        reranker_used = False
        want_rerank = self._reranker_enabled_default if rerank is None else bool(rerank)
        if want_rerank and req_mode == "hybrid" and self.reranker.available:
            non_exact = [it for it in fused_items if not it.get("exact_id_match")][:20]
            if len(non_exact) >= 2:
                try:
                    passages = [
                        f"{it.get('title') or ''}. {it.get('program') or it.get('product') or ''} {it.get('snippet') or ''}"
                        for it in non_exact
                    ]
                    ce_scores = self.reranker.score_pairs(q, passages)
                    if len(ce_scores) == len(non_exact):
                        max_rrf = max((float(it["rrf_score"]) for it in non_exact), default=1.0) or 1.0
                        for it, ce_sc in zip(non_exact, ce_scores):
                            norm_rrf = float(it["rrf_score"]) / max_rrf
                            it["rerank_score"] = round(ce_sc, 4)
                            it["rrf_score"] = round(0.70 * ce_sc + 0.30 * norm_rrf, 6)
                        fused_items.sort(
                            key=lambda x: (
                                1 if x.get("exact_id_match") else 0,
                                x["rrf_score"],
                                x.get("rerank_score") or 0.0,
                            ),
                            reverse=True,
                        )
                        reranker_used = True
                except Exception:
                    reranker_used = False

        for it in fused_items:
            it.pop("_tie_both", None)
            it.pop("_tie_and", None)
        results = fused_items[:lim]
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        effective_mode = req_mode
        degraded = False
        if req_mode in ("hybrid", "semantic") and not any_vec_used and not exact_items:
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
            "reranker_used": reranker_used,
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
            k = min(lim + 2, sm.matrix.shape[0])
            idx, top_scores = sm.score_topk(q_vec, k)
            cand_ids = []
            score_map: Dict[int, float] = {}
            for i, sc_val in zip(idx, top_scores):
                cid = int(sm.ids[int(i)])
                if cid == int(report_id):
                    continue
                cand_ids.append(cid)
                score_map[cid] = float(sc_val)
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
            cand_ids = [int(i) for i, _, _ in lex if int(i) != int(report_id)][:lim]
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
        return (self.db.corpus_version(), self.embedder.model_id)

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

        # Single-flight lock eliminates N-way cold PCA stampedes.
        with self._smap_build_lock:
            sig = self._semantic_map_sig()
            with self._smap_lock:
                if self._smap_cache is not None and self._smap_cache[0] == sig:
                    return self._smap_cache[1]
            return self._build_semantic_map_base_unlocked(sig)

    def _build_semantic_map_base_unlocked(self, sig: Tuple[Any, ...]) -> Dict[str, Any]:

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
            n_rep = int(rep_sm.matrix.shape[0])
            pca_chunk = 2048
            # Pass 1: streaming mean in 2,048-row chunks (avoids 23.5 MB monolithic FP32 copy)
            mean_acc = np.zeros((dim_in,), dtype=np.float64)
            for start in range(0, n_rep, pca_chunk):
                end = min(n_rep, start + pca_chunk)
                x_blk = rep_sm.matrix[start:end].astype(np.float32) * rep_sm.scales[start:end, None]
                mean_acc += x_blk.sum(axis=0, dtype=np.float64)
            mean = (mean_acc / float(n_rep)).astype(np.float32)

            if n_rep >= 2 and dim_in >= 2:
                # Pass 2: streaming covariance Xc^T Xc in 2,048-row chunks (<3.2 MB transient RAM)
                cov = np.zeros((dim_in, dim_in), dtype=np.float64)
                for start in range(0, n_rep, pca_chunk):
                    end = min(n_rep, start + pca_chunk)
                    xc_blk = (
                        rep_sm.matrix[start:end].astype(np.float32) * rep_sm.scales[start:end, None]
                    ) - mean
                    cov += xc_blk.T @ xc_blk
                cov /= float(n_rep)

                eigvals, eigvecs = np.linalg.eigh(cov)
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
                raw_proj = np.empty((n_rep, 2), dtype=np.float32)
                for start in range(0, n_rep, pca_chunk):
                    end = min(n_rep, start + pca_chunk)
                    xc_blk = (
                        rep_sm.matrix[start:end].astype(np.float32) * rep_sm.scales[start:end, None]
                    ) - mean
                    raw_proj[start:end] = xc_blk @ comps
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
            row_cidx_arr = np.full((n_rep,), -1, dtype=np.int32)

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
                row_cidx_arr[row_i] = c_idx
                cwe = r["cwe_id"]
                if cwe:
                    cls_cwes[c_idx][cwe] = cls_cwes[c_idx].get(cwe, 0) + 1

                report_points.append(
                    [rid, x_val, y_val, c_idx, s_idx, bounty_val, votes_val, 0, prog_str, title_short, h1_src_idx]
                )

            # Accumulate per-class 384d centroids in 2,048-row streaming chunks
            for start in range(0, n_rep, pca_chunk):
                end = min(n_rep, start + pca_chunk)
                c_blk = row_cidx_arr[start:end]
                if not np.any(c_blk >= 0):
                    continue
                x_blk = rep_sm.matrix[start:end].astype(np.float32) * rep_sm.scales[start:end, None]
                for ci in range(len(CLASS_ORDER)):
                    mask = c_blk == ci
                    if mask.any():
                        cls_vec_sum[ci] += x_blk[mask].sum(axis=0, dtype=np.float64)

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
            "simd_available": simd_native.simd_available(),
            "simd_isa": simd_native.simd_isa(),
            "reranker_available": self.reranker.available,
            "reranker_enabled": self._reranker_enabled_default,
            "loaded_scopes": loaded_scopes,
            "total_vector_ram_bytes": sum(v["ram_bytes"] for v in loaded_scopes.values()),
        }


_STOP_WORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "can", "could",
    "do", "does", "for", "from", "has", "have", "how", "if", "in", "into",
    "is", "it", "its", "may", "my", "no", "not", "of", "on", "or", "our",
    "should", "that", "the", "their", "them", "there", "these", "this", "to",
    "use", "using", "via", "was", "we", "were", "what", "when", "where",
    "which", "who", "will", "with", "would", "you", "your",
})
_KEEP_SHORT_SEC = frozenset({
    "xss", "rce", "lfi", "rfi", "xxe", "ato", "jwt", "waf", "csp", "dos",
    "sql", "api", "dns", "ssh", "smb", "ftp", "rdp", "acl", "iam", "aws",
    "gcp", "ssl", "tls", "cve", "cwe", "2fa", "mfa", "otp", "sso", "uri",
    "url", "xml", "php", "pdf", "svg", "zip", "tar", "git", "ip", "pg",
    "pax", "su", "dd", "vi", "nc", "ss", "id", "js", "go", "s3", "ad",
    "db", "os", "vm", "jq", "awk", "sed", "env", "cat", "sh", "zsh",
})
# High-DF generic security boilerplate words deprioritized during focused-AND / OR term selection
_GENERIC_SEC_BOILERPLATE = frozenset({
    "vulnerability", "vulnerabilities", "security", "generic", "improper",
    "control", "access", "cross", "site", "scripting", "injection", "bypass",
    "protection", "living", "off", "land", "binary", "binaries", "post",
    "exploitation", "abuse", "defense", "defence", "secure", "coding",
    "remediation", "guidance", "medium", "high", "low", "critical", "none",
    "information", "disclosure", "report", "reports", "finding", "issue",
    "attack", "technique", "cheat", "sheet", "cheatsheet", "testing", "guide",
    "file", "read", "write", "execute", "shell", "command", "web", "server",
    "application", "system", "data", "user", "request", "response", "code",
})

_ADVISORY_CODE_RE = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,7}|CWE-\d{1,5}|CAPEC-\d{1,4}|WSTG-[A-Z]{4}-\d{2}|"
    r"EDB-\d{3,7}|GHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}|"
    r"[A-Za-z][A-Za-z0-9]{0,5}-\d{2,6})\b",
    re.I,
)
_FILENAME_RE = re.compile(
    r"\b[A-Za-z0-9_][A-Za-z0-9_.-]{0,48}\."
    r"(?:exe|dll|ps1|sh|py|php|jsp|asp|aspx|js|rb|pl|cgi|xml|json|yaml|yml|"
    r"conf|cfg|ini|log|bin|so|jar|war|apk|ipa|pdf|svg|bat|cmd|msi|vbs|hta)\b",
    re.I,
)
_CAMEL_RE = re.compile(r"[a-z][A-Z]|[A-Z]{2,}[a-z]")
_WORD_TOKEN_RE = re.compile(r"\w+", re.UNICODE)


def _term_in_text(term: str, text_low: str) -> bool:
    if term in text_low:
        return True
    if "-" in term or "." in term:
        parts = [p for p in re.split(r"[-.]", term) if p]
        return bool(parts) and all(p in text_low for p in parts)
    return False


def _camel_case_tokens(orig_text: str) -> set[str]:
    out: set[str] = set()
    for tok in _WORD_TOKEN_RE.findall(orig_text or ""):
        if _CAMEL_RE.search(tok) or (len(tok) >= 4 and tok[0].isupper() and not tok.isupper()):
            out.add(tok.lower())
    return out


def _tail_slice(orig_text: str) -> str:
    """Return the entity clause following the earliest structural delimiter (` for `, ` / `, `:`)."""
    low = (orig_text or "").lower()
    earliest = -1
    for sep in (" for ", " / ", ":"):
        idx_s = low.find(sep)
        if idx_s >= 0:
            end_i = idx_s + len(sep)
            if earliest < 0 or end_i < earliest:
                earliest = end_i
    return low[earliest:] if earliest >= 0 else ""


_TRAILING_CLASS_TAG_RE = re.compile(r"\(([A-Z]{2,6})\)\s*$")


def _term_signal_score(
    term: str,
    tail_low: str,
    camel_set: set[str],
    pos_idx: int,
    trailing_tag: str = "",
) -> Tuple[int, int, int, int]:
    """Return a deterministic specificity priority tuple for entity/IDF-aware term selection."""
    is_advisory = 1 if ("-" in term and any(ch.isdigit() for ch in term)) else 0
    is_filename = 1 if ("." in term and any(ch.isalpha() for ch in term)) else 0
    if is_advisory or is_filename:
        return (5, 1, len(term), pos_idx)

    if trailing_tag and term == trailing_tag:
        return (0, 0, len(term), pos_idx)

    in_tail = 1 if (tail_low and term in tail_low) else 0
    has_camel = 1 if term in camel_set else 0
    has_digit = 1 if any(ch.isdigit() for ch in term) else 0
    is_boilerplate = 1 if term in _GENERIC_SEC_BOILERPLATE else 0

    if not is_boilerplate:
        tier = 4 if (has_digit or has_camel or in_tail) else 3
    else:
        tier = 2 if in_tail else 1
    return (tier, in_tail, len(term) if not is_boilerplate else 0, pos_idx)


def _clean_words(text: str, max_terms: int = 16) -> List[str]:
    """Entity/IDF-aware tokenizer preserving advisory codes, filenames, CamelCase & short tech IDs up to 16 terms."""
    raw = (text or "").replace("\x00", " ").strip()
    if not raw:
        return []

    # 1. Extract compound technical identifiers first (hyphenated advisories + filenames)
    compounds: List[str] = []
    compound_parts: set[str] = set()
    seen: set[str] = set()

    for rx in (_ADVISORY_CODE_RE, _FILENAME_RE):
        for m in rx.finditer(raw):
            tok = m.group(0).lower().replace('"', "").strip()
            if tok and tok not in seen:
                seen.add(tok)
                compounds.append(tok)
                for p in re.split(r"[-.]", tok):
                    if p:
                        compound_parts.add(p)

    # 2. Extract Unicode word tokens (preserving Cyrillic/international text + 2-char tech IDs like ip, pg, su)
    words: List[str] = []
    for w in _WORD_TOKEN_RE.findall(raw.lower()):
        w_clean = w.strip("_")
        if len(w_clean) < 2:
            continue
        if w_clean in _STOP_WORDS:
            continue
        if w_clean in seen or w_clean in compound_parts:
            continue
        seen.add(w_clean)
        words.append(w_clean)

    all_terms = compounds + words
    if not all_terms:
        # Fallback if query consisted entirely of stop words
        for w in _WORD_TOKEN_RE.findall(raw.lower()):
            if len(w) >= 2 and w not in seen:
                seen.add(w)
                all_terms.append(w)

    if len(all_terms) <= max_terms:
        return all_terms

    # Select top `max_terms` by entity/specificity score while preserving original order
    tail_low = _tail_slice(raw)
    camel_set = _camel_case_tokens(raw)
    tm = _TRAILING_CLASS_TAG_RE.search(raw)
    trailing_tag = tm.group(1).lower() if tm else ""
    scored = [
        (_term_signal_score(t, tail_low, camel_set, idx, trailing_tag), idx, t)
        for idx, t in enumerate(all_terms)
    ]
    scored.sort(key=lambda x: x[0], reverse=True)
    chosen = sorted(scored[:max_terms], key=lambda x: x[1])
    return [t for _, _, t in chosen]


def _discriminative_terms(orig_query: str, words: Sequence[str], max_terms: int = 3) -> List[str]:
    """Pick the top `max_terms` rarest/highest-signal terms for focused-AND and capped OR fallback."""
    if len(words) <= max_terms:
        return list(words)
    tail_low = _tail_slice(orig_query)
    camel_set = _camel_case_tokens(orig_query)
    tm = _TRAILING_CLASS_TAG_RE.search(orig_query or "")
    trailing_tag = tm.group(1).lower() if tm else ""
    scored = [
        (_term_signal_score(w, tail_low, camel_set, idx, trailing_tag), idx, w)
        for idx, w in enumerate(words)
    ]
    scored.sort(key=lambda x: x[0], reverse=True)
    return [w for _, _, w in scored[:max_terms]]


def _or_fallback_words(words: Sequence[str], max_terms: int = 3, orig_query: str = "") -> List[str]:
    """Select the top-3 highest-signal tokens for FTS5 OR fallback to prevent corpus-wide scans."""
    return _discriminative_terms(orig_query or " ".join(words), words, max_terms=max_terms)


def _fts_quote(term: str) -> str:
    clean = term.replace('"', "").strip()
    return f'"{clean}"' if clean else ""


def _run_tiered_fts(
    orig_query: str,
    words: Sequence[str],
    limit: int,
    runner: Any,
    *,
    skip_or_fallback: bool = False,
    or_trigger_min: int = 8,
    focus_terms: Optional[Sequence[str]] = None,
) -> List[Tuple[Any, float, bool]]:
    """Run strict AND -> focused high-signal AND -> capped top-3 OR fallback."""
    if not words:
        return []
    out: List[Tuple[Any, float, bool]] = []
    seen: set[Any] = set()

    # Tier 1: Strict AND over all extracted terms (up to 16)
    and_parts = [_fts_quote(w) for w in words if _fts_quote(w)]
    and_expr = " ".join(and_parts)
    for iid, sc_val in runner(and_expr, limit):
        if iid not in seen:
            seen.add(iid)
            out.append((iid, sc_val, True))

    focus3 = list(focus_terms) if focus_terms is not None else _discriminative_terms(orig_query, words, max_terms=3)

    # Tier 2: Focused-AND over top-3 (and if 0 hits, top-2) rarest/entity terms (<1 ms FTS5 intersection)
    if len(out) < min(5, limit) and len(words) > 3:
        f3_expr = " ".join(_fts_quote(w) for w in focus3[:3] if _fts_quote(w))
        if f3_expr and f3_expr != and_expr:
            for iid, sc_val in runner(f3_expr, min(limit, 30)):
                if iid not in seen:
                    seen.add(iid)
                    out.append((iid, sc_val, True))
        if len(out) < 3 and len(focus3) >= 2:
            f2_expr = " ".join(_fts_quote(w) for w in focus3[:2] if _fts_quote(w))
            if f2_expr and f2_expr != and_expr:
                for iid, sc_val in runner(f2_expr, min(limit, 24)):
                    if iid not in seen:
                        seen.add(iid)
                        out.append((iid, sc_val, True))

    # Tier 3: Capped top-3 rarest-term OR fallback (eliminates wide 5-term corpus scans)
    if not skip_or_fallback and len(out) < min(or_trigger_min, limit):
        or_parts = [_fts_quote(w) for w in focus3[:3] if _fts_quote(w)]
        if len(or_parts) > 1:
            or_expr = " OR ".join(or_parts)
            if or_expr != and_expr:
                for iid, sc_val in runner(or_expr, min(limit, 24)):
                    if iid not in seen:
                        seen.add(iid)
                        out.append((iid, sc_val, False))
                    if len(out) >= limit:
                        break
    return out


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
