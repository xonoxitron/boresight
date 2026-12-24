"""Native C99 AVX-512 VNNI / AVX2 / NEON Int8 vector search kernel with seamless NumPy fallback.

STRICT OFFLINE INVARIANT: Zero network requests.
"""

from __future__ import annotations

import ctypes
import ctypes.util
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
    seen: set[str] = set()

    def _add(p: Path) -> None:
        key = str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)

    if explicit is not None:
        _add(Path(explicit).expanduser().resolve())
    env_path = os.environ.get("BORESIGHT_SIMD_LIB")
    if env_path and env_path.strip():
        _add(Path(env_path).expanduser().resolve())

    if sys.platform.startswith("win"):
        names = ("boresight_simd.dll", "libboresight_simd.dll")
    elif sys.platform == "darwin":
        names = ("libboresight_simd.dylib", "libboresight_simd.so")
    else:
        names = ("libboresight_simd.so", "libboresight_simd.dylib")

    here = Path(__file__).resolve().parent
    prefix_lib = Path(sys.prefix) / "lib"
    search_dirs = [
        here,
        here / "build",
        prefix_lib,
        Path("/usr/local/lib"),
        Path("/opt/homebrew/lib"),
    ]
    for base_dir in search_dirs:
        for name in names:
            _add(base_dir / name)

    found = ctypes.util.find_library("boresight_simd")
    if found:
        cand = Path(found)
        if cand.is_absolute():
            _add(cand)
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
        # Final fallback: system dynamic loader resolution via ctypes.util.find_library
        sys_found = ctypes.util.find_library("boresight_simd")
        if sys_found:
            try:
                lib = ctypes.CDLL(sys_found)
                _ISA = _configure_cdll(lib)
                _LIB = lib
                _LIB_PATH = Path(sys_found)
                return _LIB
            except OSError:
                pass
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
    """Symmetric Int8 quantization of a 1D FP32 query vector with NaN/Inf sanitization."""
    v = np.ascontiguousarray(q_f32, dtype=np.float32).reshape(-1)
    v = np.nan_to_num(v, nan=0.0, posinf=0.0, neginf=0.0)
    max_abs = float(np.max(np.abs(v))) if v.size else 0.0
    scale = (max_abs / 127.0) if max_abs > 1e-12 else 1.0
    q = np.clip(np.round(v / scale), -127, 127).astype(np.int8)
    q = np.ascontiguousarray(q, dtype=np.int8)
    norm = float(np.linalg.norm(q.astype(np.float32)))
    return q, float(scale), norm


def _validate_i8_inputs(
    q_mat: np.ndarray,
    scales: Optional[np.ndarray],
    q_f32: np.ndarray,
    norms: Optional[np.ndarray],
) -> Tuple[
    np.ndarray,
    Optional[np.ndarray],
    Optional[np.ndarray],
    np.ndarray,
    int,
    int,
]:
    """Strictly validate shapes, ndim, dtypes, and C-contiguity before FFI dispatch."""
    mat_arr = np.asarray(q_mat)
    if mat_arr.ndim != 2:
        raise ValueError(f"q_mat must be 2D (N, dim), got ndim={mat_arr.ndim} shape={mat_arr.shape}")
    if mat_arr.dtype != np.int8:
        raise ValueError(f"q_mat must have dtype int8, got {mat_arr.dtype}")
    n, dim = int(mat_arr.shape[0]), int(mat_arr.shape[1])
    if dim <= 0:
        raise ValueError(f"q_mat dim must be > 0, got {dim}")

    q_arr = np.asarray(q_f32, dtype=np.float32)
    if q_arr.ndim != 1:
        raise ValueError(f"q_f32 must be 1D (dim,), got ndim={q_arr.ndim} shape={q_arr.shape}")
    if int(q_arr.shape[0]) != dim:
        raise ValueError(f"q_f32 length {q_arr.shape[0]} does not match q_mat dim {dim}")

    sc_c: Optional[np.ndarray] = None
    if scales is not None:
        sc_arr = np.asarray(scales, dtype=np.float32)
        if sc_arr.ndim != 1 or int(sc_arr.shape[0]) != n:
            raise ValueError(f"scales must be 1D of length {n}, got shape={sc_arr.shape}")
        sc_c = np.ascontiguousarray(sc_arr, dtype=np.float32)

    nm_c: Optional[np.ndarray] = None
    if norms is not None:
        nm_arr = np.asarray(norms, dtype=np.float32)
        if nm_arr.ndim != 1 or int(nm_arr.shape[0]) != n:
            raise ValueError(f"norms must be 1D of length {n}, got shape={nm_arr.shape}")
        nm_c = np.ascontiguousarray(nm_arr, dtype=np.float32)

    mat_c = np.ascontiguousarray(mat_arr, dtype=np.int8)
    q_c = np.ascontiguousarray(q_arr, dtype=np.float32)
    return mat_c, sc_c, nm_c, q_c, n, dim


def dot_i8_all(
    q_mat: np.ndarray,
    scales: Optional[np.ndarray],
    q_f32: np.ndarray,
    *,
    norms: Optional[np.ndarray] = None,
) -> np.ndarray:
    """Compute all dot-product / cosine scores over contiguous Int8 matrix `q_mat` (N, dim)."""
    mat_c, sc_c, nm_c, q_c, n, dim = _validate_i8_inputs(q_mat, scales, q_f32, norms)
    if n == 0:
        return np.zeros((0,), dtype=np.float32)

    lib = _ensure_loaded()
    if lib is not None:
        q_i8, q_scale, q_norm = quantize_query_int8(q_c)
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

    # Chunked zero-cache NumPy fallback matching C kernel semantics (honoring norms when supplied!)
    q_clean = np.nan_to_num(q_c, nan=0.0, posinf=0.0, neginf=0.0)
    q_norm_f32 = float(np.linalg.norm(q_clean))
    use_norm = nm_c is not None and q_norm_f32 > 1e-12
    out = np.empty((n,), dtype=np.float32)
    chunk = 4096
    for start in range(0, n, chunk):
        end = min(n, start + chunk)
        block = mat_c[start:end].astype(np.float32)
        dots = block @ q_clean
        if use_norm and nm_c is not None:
            rn = nm_c[start:end]
            valid = np.isfinite(rn) & (rn > 1e-12)
            safe_rn = np.where(valid, rn, 1.0)
            out[start:end] = np.where(valid, (dots / q_norm_f32) / safe_rn, 0.0)
        elif nm_c is not None:
            # norms supplied with zero query norm -> zero scores (matches C kernel)
            out[start:end] = 0.0
        else:
            if sc_c is not None:
                dots *= sc_c[start:end]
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
    """Return `(indices_u32, scores_f32)` for top-K highest scoring finite rows of Int8 `q_mat`."""
    mat_c, sc_c, nm_c, q_c, n, dim = _validate_i8_inputs(q_mat, scales, q_f32, norms)
    k = min(max(int(top_k), 0), n)
    if k == 0:
        return np.zeros((0,), dtype=np.uint32), np.zeros((0,), dtype=np.float32)

    lib = _ensure_loaded()
    if lib is not None:
        q_i8, q_scale, q_norm = quantize_query_int8(q_c)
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

    scores = dot_i8_all(mat_c, sc_c, q_c, norms=nm_c)
    finite_mask = np.isfinite(scores)
    if not bool(np.all(finite_mask)):
        finite_idx = np.flatnonzero(finite_mask)
        if finite_idx.size == 0:
            return np.zeros((0,), dtype=np.uint32), np.zeros((0,), dtype=np.float32)
        f_scores = scores[finite_idx]
        kk = min(k, int(finite_idx.size))
        if kk < finite_idx.size:
            local = np.argpartition(f_scores, -kk)[-kk:]
            local = local[np.argsort(f_scores[local])[::-1]]
        else:
            local = np.argsort(f_scores)[::-1]
        idx = finite_idx[local]
        return idx.astype(np.uint32), scores[idx].astype(np.float32)

    if k < n:
        idx = np.argpartition(scores, -k)[-k:]
        idx = idx[np.argsort(scores[idx])[::-1]]
    else:
        idx = np.argsort(scores)[::-1]
    return idx.astype(np.uint32), scores[idx].astype(np.float32)
