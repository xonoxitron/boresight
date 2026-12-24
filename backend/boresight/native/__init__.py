"""Native C99 AVX2/NEON Int8 vector search kernel with seamless NumPy fallback.

STRICT OFFLINE INVARIANT: Zero network requests.
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
from pathlib import Path
from typing import Optional, Tuple

import numpy as np

_LOCK = threading.Lock()
_LOADED = False
_LIB: Optional[ctypes.CDLL] = None
_LIB_PATH: Optional[Path] = None
_ISA: str = "numpy-fallback"


def _candidate_lib_paths(explicit: Optional[Path | str] = None) -> list[Path]:
    out: list[Path] = []
    if explicit is not None:
        out.append(Path(explicit).expanduser().resolve())
    env_path = os.environ.get("BORESIGHT_SIMD_LIB")
    if env_path and env_path.strip():
        out.append(Path(env_path).expanduser().resolve())

    if sys.platform.startswith("win"):
        names = ("boresight_simd.dll", "libboresight_simd.dll")
    elif sys.platform == "darwin":
        names = ("libboresight_simd.dylib", "libboresight_simd.so")
    else:
        names = ("libboresight_simd.so", "libboresight_simd.dylib")

    here = Path(__file__).resolve().parent
    for name in names:
        out.append(here / name)
        out.append(here / "build" / name)
    return out


def _configure_cdll(lib: ctypes.CDLL) -> str:
    lib.boresight_simd_isa.argtypes = []
    lib.boresight_simd_isa.restype = ctypes.c_char_p

    lib.boresight_dot_i8_all.argtypes = [
        ctypes.c_void_p,   # q_mat (int8*)
        ctypes.c_void_p,   # scales (float*)
        ctypes.c_void_p,   # norms (float* or NULL)
        ctypes.c_size_t,   # n
        ctypes.c_uint32,   # dim
        ctypes.c_void_p,   # q_vec (int8*)
        ctypes.c_float,    # q_scale
        ctypes.c_float,    # q_norm
        ctypes.c_void_p,   # out_scores (float*)
    ]
    lib.boresight_dot_i8_all.restype = ctypes.c_int

    lib.boresight_dot_i8_topk.argtypes = [
        ctypes.c_void_p,   # q_mat (int8*)
        ctypes.c_void_p,   # scales (float*)
        ctypes.c_void_p,   # norms (float* or NULL)
        ctypes.c_size_t,   # n
        ctypes.c_uint32,   # dim
        ctypes.c_void_p,   # q_vec (int8*)
        ctypes.c_float,    # q_scale
        ctypes.c_float,    # q_norm
        ctypes.c_uint32,   # top_k
        ctypes.c_void_p,   # out_idx (uint32*)
        ctypes.c_void_p,   # out_scores (float*)
    ]
    lib.boresight_dot_i8_topk.restype = ctypes.c_int

    raw_isa = lib.boresight_simd_isa()
    return raw_isa.decode("utf-8", errors="replace") if raw_isa else "native"


def _ensure_loaded() -> Optional[ctypes.CDLL]:
    global _LOADED, _LIB, _LIB_PATH, _ISA
    if _LOADED:
        return _LIB
    with _LOCK:
        if _LOADED:
            return _LIB
        _LOADED = True
        if os.environ.get("BORESIGHT_DISABLE_SIMD", "").strip().lower() in ("1", "true", "yes"):
            _LIB = None
            _ISA = "numpy-fallback"
            return None
        for cand in _candidate_lib_paths():
            if not cand.is_file():
                continue
            try:
                lib = ctypes.CDLL(str(cand))
                _ISA = _configure_cdll(lib)
                _LIB = lib
                _LIB_PATH = cand
                return _LIB
            except OSError:
                continue
        _LIB = None
        _LIB_PATH = None
        _ISA = "numpy-fallback"
        return None


def reload_simd_lib(path: Optional[Path | str] = None) -> Optional[str]:
    """Force reload of the native SIMD shared library (e.g. after compiling)."""
    global _LOADED, _LIB, _LIB_PATH, _ISA
    with _LOCK:
        _LOADED = False
        _LIB = None
        _LIB_PATH = None
        _ISA = "numpy-fallback"
        if path is not None:
            cand = Path(path).expanduser().resolve()
            if cand.is_file():
                lib = ctypes.CDLL(str(cand))
                _ISA = _configure_cdll(lib)
                _LIB = lib
                _LIB_PATH = cand
                _LOADED = True
                return _ISA
    _ensure_loaded()
    return _ISA if _LIB is not None else None


def simd_available() -> bool:
    return _ensure_loaded() is not None


def simd_isa() -> str:
    _ensure_loaded()
    return _ISA


def simd_lib_path() -> Optional[Path]:
    _ensure_loaded()
    return _LIB_PATH


def quantize_query_int8(q_f32: np.ndarray) -> Tuple[np.ndarray, float, float]:
    """Symmetric Int8 quantization of a 1D FP32 query vector."""
    v = np.ascontiguousarray(q_f32, dtype=np.float32).reshape(-1)
    max_abs = float(np.max(np.abs(v))) if v.size else 0.0
    scale = (max_abs / 127.0) if max_abs > 1e-12 else 1.0
    q = np.clip(np.round(v / scale), -127, 127).astype(np.int8)
    q = np.ascontiguousarray(q, dtype=np.int8)
    norm = float(np.linalg.norm(q.astype(np.float32)))
    return q, float(scale), norm


def dot_i8_all(
    q_mat: np.ndarray,
    scales: Optional[np.ndarray],
    q_f32: np.ndarray,
    *,
    norms: Optional[np.ndarray] = None,
) -> np.ndarray:
    """Compute all dot-product / cosine scores over contiguous Int8 matrix `q_mat` (N, dim)."""
    n = int(q_mat.shape[0])
    if n == 0:
        return np.zeros((0,), dtype=np.float32)
    dim = int(q_mat.shape[1])

    lib = _ensure_loaded()
    if lib is not None and q_mat.dtype == np.int8:
        mat_c = np.ascontiguousarray(q_mat, dtype=np.int8)
        sc_c = np.ascontiguousarray(scales, dtype=np.float32) if scales is not None else None
        nm_c = np.ascontiguousarray(norms, dtype=np.float32) if norms is not None else None
        q_i8, q_scale, q_norm = quantize_query_int8(q_f32)
        out_scores = np.empty((n,), dtype=np.float32)
        rc = lib.boresight_dot_i8_all(
            mat_c.ctypes.data,
            sc_c.ctypes.data if sc_c is not None else 0,
            nm_c.ctypes.data if nm_c is not None else 0,
            n,
            dim,
            q_i8.ctypes.data,
            ctypes.c_float(q_scale),
            ctypes.c_float(q_norm),
            out_scores.ctypes.data,
        )
        if rc == 0:
            return out_scores

    # Chunked zero-cache NumPy fallback (avoids allocating full 115 MB FP32 matrix!)
    q = np.asarray(q_f32, dtype=np.float32).reshape(-1)
    out = np.empty((n,), dtype=np.float32)
    chunk = 4096
    for start in range(0, n, chunk):
        end = min(n, start + chunk)
        block = q_mat[start:end].astype(np.float32)
        dots = block @ q
        if scales is not None:
            dots *= scales[start:end]
        out[start:end] = dots
    return out


def dot_i8_topk(
    q_mat: np.ndarray,
    scales: Optional[np.ndarray],
    q_f32: np.ndarray,
    top_k: int,
    *,
    norms: Optional[np.ndarray] = None,
) -> Tuple[np.ndarray, np.ndarray]:
    """Return `(indices_u32, scores_f32)` for top-K highest scoring rows of Int8 `q_mat`."""
    n = int(q_mat.shape[0])
    k = min(max(int(top_k), 0), n)
    if k == 0:
        return np.zeros((0,), dtype=np.uint32), np.zeros((0,), dtype=np.float32)
    dim = int(q_mat.shape[1])

    lib = _ensure_loaded()
    if lib is not None and q_mat.dtype == np.int8:
        mat_c = np.ascontiguousarray(q_mat, dtype=np.int8)
        sc_c = np.ascontiguousarray(scales, dtype=np.float32) if scales is not None else None
        nm_c = np.ascontiguousarray(norms, dtype=np.float32) if norms is not None else None
        q_i8, q_scale, q_norm = quantize_query_int8(q_f32)
        out_idx = np.empty((k,), dtype=np.uint32)
        out_scores = np.empty((k,), dtype=np.float32)
        got = lib.boresight_dot_i8_topk(
            mat_c.ctypes.data,
            sc_c.ctypes.data if sc_c is not None else 0,
            nm_c.ctypes.data if nm_c is not None else 0,
            n,
            dim,
            q_i8.ctypes.data,
            ctypes.c_float(q_scale),
            ctypes.c_float(q_norm),
            k,
            out_idx.ctypes.data,
            out_scores.ctypes.data,
        )
        if got >= 0:
            return out_idx[:got], out_scores[:got]

    scores = dot_i8_all(q_mat, scales, q_f32, norms=norms)
    if k < n:
        idx = np.argpartition(scores, -k)[-k:]
        idx = idx[np.argsort(scores[idx])[::-1]]
    else:
        idx = np.argsort(scores)[::-1]
    return idx.astype(np.uint32), scores[idx].astype(np.float32)
