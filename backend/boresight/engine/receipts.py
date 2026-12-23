"""Tamper-evident hash-chained HMAC-SHA256 tool execution receipts.

Uses ASMIE v0.4.0 `sha256_hex` / `hmac_sha256` when `libasmie.so` is loaded,
falling back seamlessly to identical stdlib `hashlib` / `hmac` (RFC 2104).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional

if TYPE_CHECKING:
    from ..core.db import Database

_KEY_LOCK = threading.Lock()
_CACHED_KEYS: Dict[str, bytes] = {}
_ASMIE_CRYPTO_CHECKED = False
_ASMIE_MOD: Any = None


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _try_asmie_module(settings: Any = None) -> Any:
    global _ASMIE_CRYPTO_CHECKED, _ASMIE_MOD
    if _ASMIE_CRYPTO_CHECKED:
        return _ASMIE_MOD
    _ASMIE_CRYPTO_CHECKED = True
    try:
        from ..config import get_settings

        cfg = settings or get_settings()
        if cfg.asmie_lib_path.exists() and cfg.asmie_py_dir.exists():
            os.environ.setdefault("ASMIE_LIB_PATH", str(cfg.asmie_lib_path))
            py_dir = str(cfg.asmie_py_dir)
            if py_dir not in sys.path:
                sys.path.insert(0, py_dir)
            import asmie  # type: ignore

            # Smoke test lib availability
            asmie.load_library(cfg.asmie_lib_path)
            _ASMIE_MOD = asmie
    except Exception:
        _ASMIE_MOD = None
    return _ASMIE_MOD


def sha256_hex(data: bytes, settings: Any = None) -> str:
    mod = _try_asmie_module(settings)
    if mod is not None:
        try:
            return str(mod.sha256_hex(data))
        except Exception:
            pass
    return hashlib.sha256(data).hexdigest()


def hmac_sha256_hex(key: bytes, data: bytes, settings: Any = None) -> str:
    mod = _try_asmie_module(settings)
    if mod is not None:
        try:
            raw = mod.hmac_sha256(key, data)
            if isinstance(raw, (bytes, bytearray)):
                return raw.hex()
            return str(raw)
        except Exception:
            pass
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def load_or_create_key(key_path: Path, *, readonly: bool = False) -> bytes:
    cache_id = str(key_path)
    with _KEY_LOCK:
        cached = _CACHED_KEYS.get(cache_id)
        if cached is not None:
            return cached
        if key_path.exists():
            raw = key_path.read_bytes()
            if len(raw) >= 32:
                key = raw[:32]
                _CACHED_KEYS[cache_id] = key
                return key
        if readonly:
            key = secrets.token_bytes(32)
            _CACHED_KEYS[cache_id] = key
            return key
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, key)
        finally:
            os.close(fd)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        _CACHED_KEYS[cache_id] = key
        return key


def _receipt_payload(
    receipt_id: str,
    session_id: Optional[str],
    tool_name: str,
    args_sha256: str,
    result_sha256: str,
    prev_receipt_hmac: Optional[str],
    created_at: str,
) -> bytes:
    return (
        f"{receipt_id}|{session_id or ''}|{tool_name}|{args_sha256}|"
        f"{result_sha256}|{prev_receipt_hmac or ''}|{created_at}"
    ).encode("utf-8")


def record_receipt(
    db: "Database",
    *,
    caller: str,
    tool_name: str,
    args: Any,
    result: Any,
    session_id: Optional[str] = None,
    message_id: Optional[int] = None,
    duration_ms: int = 0,
    is_error: bool = False,
    summary: Optional[str] = None,
) -> Dict[str, Any]:
    """Compute and persist a hash-chained HMAC-SHA256 tool execution receipt."""
    settings = db.settings
    key_path = settings.receipt_key_path or (db.db_path.parent / ".receipt_key")
    key = load_or_create_key(key_path, readonly=db.readonly)

    receipt_id = f"rcpt_{secrets.token_hex(12)}"
    created_at = _now_iso()
    args_json = canonical_json(args if args is not None else {})
    args_digest = sha256_hex(args_json.encode("utf-8"), settings)

    if isinstance(result, str):
        res_bytes = result.encode("utf-8", errors="replace")
        auto_summary = result[:512]
    else:
        res_str = canonical_json(result)
        res_bytes = res_str.encode("utf-8", errors="replace")
        auto_summary = res_str[:512]
    result_digest = sha256_hex(res_bytes, settings)
    result_summary = (summary if summary is not None else auto_summary)[:512]

    if db.readonly:
        payload = _receipt_payload(
            receipt_id, session_id, tool_name, args_digest, result_digest, None, created_at
        )
        mac = hmac_sha256_hex(key, payload, settings)
        return {
            "receipt_id": receipt_id,
            "session_id": session_id,
            "message_id": message_id,
            "caller": caller,
            "tool_name": tool_name,
            "args_sha256": args_digest,
            "result_sha256": result_digest,
            "result_summary": result_summary,
            "prev_receipt_hmac": None,
            "receipt_hmac": mac,
            "hmac_alg": "hmac-sha256",
            "duration_ms": int(duration_ms),
            "is_error": bool(is_error),
            "created_at": created_at,
            "persisted": False,
        }

    with db.write_tx() as conn:
        prev_hmac: Optional[str] = None
        if session_id:
            prev_row = conn.execute(
                "SELECT receipt_hmac FROM tool_receipts WHERE session_id = ? ORDER BY id DESC LIMIT 1",
                (session_id,),
            ).fetchone()
            if prev_row:
                prev_hmac = prev_row["receipt_hmac"]
        payload = _receipt_payload(
            receipt_id, session_id, tool_name, args_digest, result_digest, prev_hmac, created_at
        )
        mac = hmac_sha256_hex(key, payload, settings)
        conn.execute(
            """
            INSERT INTO tool_receipts (
                receipt_id, session_id, message_id, caller, tool_name,
                args_json, args_sha256, result_sha256, result_summary,
                prev_receipt_hmac, receipt_hmac, hmac_alg, duration_ms, is_error, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'hmac-sha256', ?, ?, ?)
            """,
            (
                receipt_id,
                session_id,
                message_id,
                caller,
                tool_name,
                args_json,
                args_digest,
                result_digest,
                result_summary,
                prev_hmac,
                mac,
                int(duration_ms),
                1 if is_error else 0,
                created_at,
            ),
        )
    return {
        "receipt_id": receipt_id,
        "session_id": session_id,
        "message_id": message_id,
        "caller": caller,
        "tool_name": tool_name,
        "args_sha256": args_digest,
        "result_sha256": result_digest,
        "result_summary": result_summary,
        "prev_receipt_hmac": prev_hmac,
        "receipt_hmac": mac,
        "hmac_alg": "hmac-sha256",
        "duration_ms": int(duration_ms),
        "is_error": bool(is_error),
        "created_at": created_at,
        "persisted": True,
    }


def verify_session_chain(db: "Database", session_id: str) -> Dict[str, Any]:
    """Verify hash-chain integrity and HMAC-SHA256 signatures for a session's receipts."""
    settings = db.settings
    key_path = settings.receipt_key_path or (db.db_path.parent / ".receipt_key")
    if not key_path.exists():
        return {"session_id": session_id, "count": 0, "chain_valid": False, "error": "receipt key missing", "broken": []}
    key = load_or_create_key(key_path, readonly=True)
    rows = db.fetchall(
        "SELECT receipt_id, session_id, tool_name, args_sha256, result_sha256, "
        "prev_receipt_hmac, receipt_hmac, created_at "
        "FROM tool_receipts WHERE session_id = ? ORDER BY id ASC",
        (session_id,),
    )
    expected_prev: Optional[str] = None
    broken: List[str] = []
    for r in rows:
        prev = r["prev_receipt_hmac"]
        if (prev or None) != expected_prev:
            broken.append(f"{r['receipt_id']}:prev_mismatch")
        payload = _receipt_payload(
            r["receipt_id"],
            r["session_id"],
            r["tool_name"],
            r["args_sha256"],
            r["result_sha256"],
            prev,
            r["created_at"],
        )
        expected_mac = hmac_sha256_hex(key, payload, settings)
        if not hmac.compare_digest(expected_mac, r["receipt_hmac"]):
            broken.append(f"{r['receipt_id']}:hmac_mismatch")
        expected_prev = r["receipt_hmac"]
    return {
        "session_id": session_id,
        "count": len(rows),
        "chain_valid": len(broken) == 0,
        "broken": broken,
    }


def list_receipts(
    db: "Database",
    *,
    session_id: Optional[str] = None,
    tool_name: Optional[str] = None,
    caller: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    lim = min(max(int(limit or 50), 1), 200)
    off = max(int(offset or 0), 0)
    where: List[str] = []
    args: List[Any] = []
    if session_id:
        where.append("session_id = ?")
        args.append(session_id)
    if tool_name:
        where.append("tool_name = ?")
        args.append(tool_name)
    if caller:
        where.append("caller = ?")
        args.append(caller)
    w_sql = ("WHERE " + " AND ".join(where)) if where else ""
    total = int(db.fetchone(f"SELECT COUNT(*) AS n FROM tool_receipts {w_sql}", tuple(args))["n"])
    rows = db.fetchall(
        f"SELECT id, receipt_id, session_id, message_id, caller, tool_name, args_json, "
        f"args_sha256, result_sha256, result_summary, prev_receipt_hmac, receipt_hmac, "
        f"hmac_alg, duration_ms, is_error, created_at "
        f"FROM tool_receipts {w_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(args + [lim, off]),
    )
    out = []
    for r in rows:
        d = dict(r)
        d["is_error"] = bool(d["is_error"])
        try:
            d["args"] = json.loads(d.pop("args_json") or "{}")
        except Exception:
            d["args"] = {}
        out.append(d)
    chain = verify_session_chain(db, session_id) if session_id else None
    return {"total": total, "receipts": out, "chain_verification": chain}
