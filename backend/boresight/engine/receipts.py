"""Tamper-evident hash-chained HMAC-SHA256 tool execution receipts with keyring rotation.

Uses ASMIE v0.4.0 `sha256_hex` / `hmac_sha256` when `libasmie.so` is loaded,
falling back seamlessly to identical stdlib `hashlib` / `hmac` (RFC 2104).

Security invariants (P1-09):
- Atomic key creation (`O_CREAT | O_EXCL` with retry-read on `FileExistsError`).
- Strict `readonly=True` discipline: never synthesizes ephemeral RAM signing keys;
  returns explicit `persisted=False, signed=False` when no persisted key exists.
- `.receipt_keys.json` `kid` keyring + zero-downtime `rotate_key()` preserving all
  historical keys for chain verification.
- Canonical JSON v2 payload binding `receipt_id`, `session_id`, `caller`,
  `tool_name`, `args_sha256`, `result_sha256`, `is_error`, `duration_ms`,
  `prev_receipt_hmac`, `global_prev_hmac`, `created_at` (with v1 verification compat).
- Global chain (`global_prev_hmac` + `__global__` stream for non-session calls) and
  full `verify_chain(db, session_id=None)` verification.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

if TYPE_CHECKING:
    from ..core.db import Database

GLOBAL_SESSION_SENTINEL = "__global__"

_KEY_LOCK = threading.Lock()
_CACHED_KEYRINGS: Dict[str, Tuple[Tuple[Optional[int], Optional[int]], str, Dict[str, bytes]]] = {}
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


def _key_path_for(db: "Database", key_path: Optional[Path] = None) -> Path:
    if key_path is not None:
        return Path(key_path).expanduser().resolve()
    settings = db.settings
    if settings.receipt_key_path is not None:
        return Path(settings.receipt_key_path).expanduser().resolve()
    base_dir = db.state_db_path.parent if db.has_state_db else db.db_path.parent
    return (base_dir / ".receipt_key").resolve()


def keyring_path_for(key_path: Path) -> Path:
    return key_path.with_name(".receipt_keys.json")


def _legacy_kid(key: bytes) -> str:
    return f"rk_{hashlib.sha256(key).hexdigest()[:12]}"


def _stat_sig(key_path: Path, kr_path: Path) -> Tuple[Optional[Tuple[int, int]], Optional[Tuple[int, int]]]:
    k_st = key_path.stat() if key_path.exists() else None
    kr_st = kr_path.stat() if kr_path.exists() else None
    return (
        (k_st.st_mtime_ns, k_st.st_size) if k_st is not None else None,
        (kr_st.st_mtime_ns, kr_st.st_size) if kr_st is not None else None,
    )


def _read_raw_key_with_retry(key_path: Path, retries: int = 8) -> Optional[bytes]:
    for attempt in range(retries):
        try:
            raw = key_path.read_bytes()
            if len(raw) >= 32:
                return raw[:32]
        except FileNotFoundError:
            return None
        except OSError:
            pass
        if attempt < retries - 1:
            time.sleep(0.005 * (attempt + 1))
    return None


_O_BINARY = getattr(os, "O_BINARY", 0)


def _atomic_create_key_file(key_path: Path) -> bytes:
    """Create a 32-byte key file atomically using `O_CREAT | O_EXCL` with retry-read on race."""
    key_path.parent.mkdir(parents=True, exist_ok=True)
    new_key = secrets.token_bytes(32)
    try:
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
    except FileExistsError:
        existing = _read_raw_key_with_retry(key_path)
        if existing is not None:
            return existing
        # Rare edge case: stale 0-byte file; replace atomically via tmp file
        tmp_path = key_path.with_name(f".{key_path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}")
        tfd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
        try:
            os.write(tfd, new_key)
            os.fsync(tfd)
        finally:
            os.close(tfd)
        os.replace(tmp_path, key_path)
        return new_key
    try:
        os.write(fd, new_key)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return new_key


def _atomic_write_json_0600(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _atomic_write_raw_0600(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_keyring(
    key_path: Path,
    *,
    readonly: bool = False,
    create_if_missing: bool = True,
) -> Tuple[Optional[str], Dict[str, bytes]]:
    """Load `(active_kid, {kid: secret_bytes})` from `.receipt_keys.json` and/or `.receipt_key`.

    In `readonly=True` mode (or `create_if_missing=False`), NEVER fabricates an
    ephemeral RAM key: returns `(None, {})` when no key exists on disk.
    """
    kp = Path(key_path).expanduser().resolve()
    kr_path = keyring_path_for(kp)
    cache_key = str(kp)

    with _KEY_LOCK:
        sig = _stat_sig(kp, kr_path)
        cached = _CACHED_KEYRINGS.get(cache_key)
        if cached is not None and cached[0] == sig:
            return cached[1], dict(cached[2])

        keys: Dict[str, bytes] = {}
        active_kid: Optional[str] = None

        if kr_path.exists():
            try:
                doc = json.loads(kr_path.read_text(encoding="utf-8"))
                raw_keys = doc.get("keys") if isinstance(doc, dict) else None
                if isinstance(raw_keys, dict):
                    for kid, entry in raw_keys.items():
                        sec_hex = entry.get("secret_hex") if isinstance(entry, dict) else entry
                        if isinstance(sec_hex, str) and len(sec_hex) >= 64:
                            keys[str(kid)] = bytes.fromhex(sec_hex)[:32]
                cand_active = doc.get("active_kid") if isinstance(doc, dict) else None
                if isinstance(cand_active, str) and cand_active in keys:
                    active_kid = cand_active
            except Exception:
                pass

        legacy_raw = _read_raw_key_with_retry(kp) if kp.exists() else None
        if legacy_raw is not None:
            lkid = _legacy_kid(legacy_raw)
            if lkid not in keys:
                keys[lkid] = legacy_raw
            if "legacy" not in keys:
                keys["legacy"] = legacy_raw
            if active_kid is None:
                active_kid = lkid

        if active_kid is None and keys:
            active_kid = next(iter(keys.keys()))

        if active_kid is None:
            if readonly or not create_if_missing:
                return None, {}
            created = _atomic_create_key_file(kp)
            lkid = _legacy_kid(created)
            keys[lkid] = created
            keys["legacy"] = created
            active_kid = lkid
            sig = _stat_sig(kp, kr_path)

        _CACHED_KEYRINGS[cache_key] = (sig, active_kid, dict(keys))
        return active_kid, dict(keys)


def load_or_create_key(key_path: Path, *, readonly: bool = False) -> Optional[bytes]:
    """Load active 32-byte HMAC key, creating atomically if writable; returns None in readonly without key."""
    active_kid, keys = load_keyring(key_path, readonly=readonly, create_if_missing=not readonly)
    if active_kid is None or active_kid not in keys:
        return None
    return keys[active_kid]


def rotate_key(
    key_path: Optional[Path] = None,
    *,
    db: Optional["Database"] = None,
    label: Optional[str] = None,
) -> Dict[str, Any]:
    """Rotate the active HMAC signing key in `.receipt_keys.json` while keeping all old keys for verification."""
    if key_path is None:
        if db is None:
            from ..config import get_settings

            settings = get_settings()
            kp = Path(settings.receipt_key_path or (settings.data_dir / ".receipt_key")).expanduser().resolve()
        else:
            if db.state_readonly:
                raise PermissionError("Cannot rotate receipt key in read-only mode")
            kp = _key_path_for(db)
    else:
        kp = Path(key_path).expanduser().resolve()

    kr_path = keyring_path_for(kp)
    now = _now_iso()

    with _KEY_LOCK:
        existing_doc: Dict[str, Any] = {"version": 1, "active_kid": None, "keys": {}}
        if kr_path.exists():
            try:
                loaded = json.loads(kr_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and isinstance(loaded.get("keys"), dict):
                    existing_doc = loaded
            except Exception:
                pass

        keys_meta: Dict[str, Dict[str, Any]] = dict(existing_doc.get("keys") or {})
        prev_active = existing_doc.get("active_kid")

        # Preserve any existing legacy `.receipt_key` before rotation so older receipts still verify!
        if kp.exists():
            legacy_raw = _read_raw_key_with_retry(kp)
            if legacy_raw is not None:
                lkid = _legacy_kid(legacy_raw)
                if lkid not in keys_meta:
                    keys_meta[lkid] = {
                        "secret_hex": legacy_raw.hex(),
                        "created_at": now,
                        "status": "retired",
                        "origin": "legacy_file",
                    }
                if prev_active is None:
                    prev_active = lkid

        for meta in keys_meta.values():
            if isinstance(meta, dict) and meta.get("status") == "active":
                meta["status"] = "retired"
                meta["retired_at"] = now

        new_secret = secrets.token_bytes(32)
        if label and label.strip():
            safe_lbl = "".join(ch for ch in label.strip().lower() if ch.isalnum() or ch in ("-", "_"))[:24]
            new_kid = f"rk_{safe_lbl}_{secrets.token_hex(4)}" if safe_lbl else f"rk_{secrets.token_hex(6)}"
        else:
            new_kid = f"rk_{secrets.token_hex(6)}"

        keys_meta[new_kid] = {
            "secret_hex": new_secret.hex(),
            "created_at": now,
            "status": "active",
        }

        new_doc = {
            "version": 1,
            "active_kid": new_kid,
            "rotated_at": now,
            "keys": keys_meta,
        }
        _atomic_write_json_0600(kr_path, new_doc)
        _atomic_write_raw_0600(kp, new_secret)
        _CACHED_KEYRINGS.pop(str(kp), None)

    return {
        "key_id": new_kid,
        "previous_key_id": prev_active,
        "keyring_path": str(kr_path),
        "key_count": len(keys_meta),
        "rotated_at": now,
    }


def _receipt_payload_v1(
    receipt_id: str,
    session_id: Optional[str],
    tool_name: str,
    args_sha256: str,
    result_sha256: str,
    prev_receipt_hmac: Optional[str],
    created_at: str,
) -> bytes:
    """Legacy v1 pipe-delimited payload retained strictly for backward verification."""
    return (
        f"{receipt_id}|{session_id or ''}|{tool_name}|{args_sha256}|"
        f"{result_sha256}|{prev_receipt_hmac or ''}|{created_at}"
    ).encode("utf-8")


def _receipt_payload_v2(
    *,
    receipt_id: str,
    session_id: Optional[str],
    caller: str,
    tool_name: str,
    args_sha256: str,
    result_sha256: str,
    is_error: bool,
    duration_ms: int,
    prev_receipt_hmac: Optional[str],
    global_prev_hmac: Optional[str],
    created_at: str,
    key_id: Optional[str] = None,
) -> bytes:
    """Canonical JSON v2 receipt payload binding all metadata and chain pointers."""
    body: Dict[str, Any] = {
        "v": 2,
        "receipt_id": receipt_id,
        "session_id": session_id or "",
        "caller": caller,
        "tool_name": tool_name,
        "args_sha256": args_sha256,
        "result_sha256": result_sha256,
        "is_error": bool(is_error),
        "duration_ms": int(duration_ms),
        "prev_receipt_hmac": prev_receipt_hmac or "",
        "global_prev_hmac": global_prev_hmac or "",
        "created_at": created_at,
    }
    if key_id:
        body["key_id"] = key_id
    return canonical_json(body).encode("utf-8")


def _receipt_table_columns(conn: Any) -> set[str]:
    return {str(r["name"]) for r in conn.execute("PRAGMA table_info(tool_receipts)").fetchall()}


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
    key_path = _key_path_for(db)
    is_ro = bool(getattr(db, "state_readonly", db.readonly))

    active_kid, keys = load_keyring(key_path, readonly=is_ro, create_if_missing=not is_ro)
    key = keys.get(active_kid) if active_kid else None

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

    if is_ro:
        if key is None:
            # Strict readonly without persisted key: refuse unverifiable ephemeral RAM signing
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
                "global_prev_hmac": None,
                "receipt_hmac": "",
                "hmac_alg": "unsigned",
                "key_id": None,
                "duration_ms": int(duration_ms),
                "is_error": bool(is_error),
                "created_at": created_at,
                "persisted": False,
                "signed": False,
            }
        payload = _receipt_payload_v2(
            receipt_id=receipt_id,
            session_id=session_id,
            caller=caller,
            tool_name=tool_name,
            args_sha256=args_digest,
            result_sha256=result_digest,
            is_error=bool(is_error),
            duration_ms=int(duration_ms),
            prev_receipt_hmac=None,
            global_prev_hmac=None,
            created_at=created_at,
            key_id=active_kid,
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
            "global_prev_hmac": None,
            "receipt_hmac": mac,
            "hmac_alg": "hmac-sha256-v2",
            "key_id": active_kid,
            "duration_ms": int(duration_ms),
            "is_error": bool(is_error),
            "created_at": created_at,
            "persisted": False,
            "signed": True,
        }

    assert key is not None and active_kid is not None
    with db.state_write_tx() as conn:
        prev_hmac: Optional[str] = None
        if session_id:
            prev_row = conn.execute(
                "SELECT receipt_hmac FROM tool_receipts WHERE session_id = ? ORDER BY id DESC LIMIT 1",
                (session_id,),
            ).fetchone()
            if prev_row:
                prev_hmac = prev_row["receipt_hmac"]
        else:
            prev_row = conn.execute(
                "SELECT receipt_hmac FROM tool_receipts WHERE session_id IS NULL ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if prev_row:
                prev_hmac = prev_row["receipt_hmac"]

        glob_row = conn.execute(
            "SELECT receipt_hmac FROM tool_receipts ORDER BY id DESC LIMIT 1"
        ).fetchone()
        global_prev_hmac: Optional[str] = glob_row["receipt_hmac"] if glob_row else None

        payload = _receipt_payload_v2(
            receipt_id=receipt_id,
            session_id=session_id,
            caller=caller,
            tool_name=tool_name,
            args_sha256=args_digest,
            result_sha256=result_digest,
            is_error=bool(is_error),
            duration_ms=int(duration_ms),
            prev_receipt_hmac=prev_hmac,
            global_prev_hmac=global_prev_hmac,
            created_at=created_at,
            key_id=active_kid,
        )
        mac = hmac_sha256_hex(key, payload, settings)
        cols = _receipt_table_columns(conn)
        if "key_id" in cols and "global_prev_hmac" in cols:
            conn.execute(
                """
                INSERT INTO tool_receipts (
                    receipt_id, session_id, message_id, caller, tool_name,
                    args_json, args_sha256, result_sha256, result_summary,
                    prev_receipt_hmac, receipt_hmac, hmac_alg, key_id, global_prev_hmac,
                    duration_ms, is_error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'hmac-sha256-v2', ?, ?, ?, ?, ?)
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
                    active_kid,
                    global_prev_hmac,
                    int(duration_ms),
                    1 if is_error else 0,
                    created_at,
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO tool_receipts (
                    receipt_id, session_id, message_id, caller, tool_name,
                    args_json, args_sha256, result_sha256, result_summary,
                    prev_receipt_hmac, receipt_hmac, hmac_alg, duration_ms, is_error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'hmac-sha256-v2', ?, ?, ?)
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
        "global_prev_hmac": global_prev_hmac,
        "receipt_hmac": mac,
        "hmac_alg": "hmac-sha256-v2",
        "key_id": active_kid,
        "duration_ms": int(duration_ms),
        "is_error": bool(is_error),
        "created_at": created_at,
        "persisted": True,
        "signed": True,
    }


def verify_chain(db: "Database", session_id: Optional[str] = None) -> Dict[str, Any]:
    """Verify hash-chain integrity and HMAC-SHA256 signatures across keyring keys.

    - `session_id=None`: verifies ALL persisted receipts (per-session chains,
      `__global__` non-session chain, and global chain linkage).
    - `session_id="__global__"`: verifies the non-session (`session_id IS NULL`) chain.
    - `session_id="<sid>"`: verifies that specific session's chain.
    """
    settings = db.settings
    key_path = _key_path_for(db)
    active_kid, keys = load_keyring(key_path, readonly=True, create_if_missing=False)
    scope = (
        "global_unscoped"
        if session_id == GLOBAL_SESSION_SENTINEL
        else ("session" if session_id else "all")
    )

    if not keys:
        return {
            "ok": False,
            "checked": 0,
            "broken_ids": [],
            "key_ids": [],
            "session_id": session_id,
            "scope": scope,
            "count": 0,
            "chain_valid": False,
            "error": "receipt key missing",
            "broken": [],
        }

    sconn = db.state_conn()
    cols = _receipt_table_columns(sconn)
    has_kid = "key_id" in cols
    has_gprev = "global_prev_hmac" in cols
    kid_sel = "key_id" if has_kid else "NULL AS key_id"
    gprev_sel = "global_prev_hmac" if has_gprev else "NULL AS global_prev_hmac"

    if session_id == GLOBAL_SESSION_SENTINEL:
        rows = db.state_fetchall(
            f"SELECT receipt_id, session_id, caller, tool_name, args_sha256, result_sha256, "
            f"prev_receipt_hmac, {gprev_sel}, receipt_hmac, hmac_alg, {kid_sel}, "
            f"duration_ms, is_error, created_at "
            f"FROM tool_receipts WHERE session_id IS NULL ORDER BY id ASC"
        )
    elif session_id:
        rows = db.state_fetchall(
            f"SELECT receipt_id, session_id, caller, tool_name, args_sha256, result_sha256, "
            f"prev_receipt_hmac, {gprev_sel}, receipt_hmac, hmac_alg, {kid_sel}, "
            f"duration_ms, is_error, created_at "
            f"FROM tool_receipts WHERE session_id = ? ORDER BY id ASC",
            (session_id,),
        )
    else:
        rows = db.state_fetchall(
            f"SELECT receipt_id, session_id, caller, tool_name, args_sha256, result_sha256, "
            f"prev_receipt_hmac, {gprev_sel}, receipt_hmac, hmac_alg, {kid_sel}, "
            f"duration_ms, is_error, created_at "
            f"FROM tool_receipts ORDER BY id ASC"
        )

    expected_stream_prev: Dict[str, Optional[str]] = {}
    expected_global_prev: Optional[str] = None
    broken: List[str] = []
    broken_ids: List[str] = []
    broken_id_set: set[str] = set()
    used_kids: set[str] = set()

    def _mark_broken(rid: str, reason: str) -> None:
        broken.append(f"{rid}:{reason}")
        if rid not in broken_id_set:
            broken_id_set.add(rid)
            broken_ids.append(rid)

    all_candidate_keys = list(keys.items())

    for r in rows:
        rid = str(r["receipt_id"])
        sid = r["session_id"]
        stream_key = sid if sid else GLOBAL_SESSION_SENTINEL
        alg = str(r["hmac_alg"] or "hmac-sha256")
        row_kid = r["key_id"]
        prev = r["prev_receipt_hmac"] or None
        gprev = r["global_prev_hmac"] or None

        # 1. Verify per-session (or __global__ non-session) chain continuity
        exp_prev = expected_stream_prev.get(stream_key)
        if prev != exp_prev:
            # Legacy v1 rows without session_id always had prev=None; tolerate only legacy v1 unscoped rows
            if not (alg == "hmac-sha256" and sid is None and prev is None):
                _mark_broken(rid, "prev_mismatch")

        # 2. Verify global chain continuity when inspecting the complete ledger
        if session_id is None and has_gprev and alg == "hmac-sha256-v2":
            if gprev != expected_global_prev:
                _mark_broken(rid, "global_prev_mismatch")

        # 3. Build payload according to alg version
        if alg == "hmac-sha256-v2":
            payload = _receipt_payload_v2(
                receipt_id=rid,
                session_id=sid,
                caller=str(r["caller"] or ""),
                tool_name=str(r["tool_name"] or ""),
                args_sha256=str(r["args_sha256"] or ""),
                result_sha256=str(r["result_sha256"] or ""),
                is_error=bool(r["is_error"]),
                duration_ms=int(r["duration_ms"] or 0),
                prev_receipt_hmac=prev,
                global_prev_hmac=gprev,
                created_at=str(r["created_at"] or ""),
                key_id=row_kid,
            )
        else:
            payload = _receipt_payload_v1(
                rid,
                sid,
                str(r["tool_name"] or ""),
                str(r["args_sha256"] or ""),
                str(r["result_sha256"] or ""),
                prev,
                str(r["created_at"] or ""),
            )

        # 4. Verify HMAC against specified kid (or any keyring key when legacy/missing kid)
        matched_kid: Optional[str] = None
        if row_kid:
            kbytes = keys.get(str(row_kid))
            if kbytes is not None:
                expected_mac = hmac_sha256_hex(kbytes, payload, settings)
                if hmac.compare_digest(expected_mac, str(r["receipt_hmac"] or "")):
                    matched_kid = str(row_kid)
            else:
                _mark_broken(rid, f"unknown_key_id:{row_kid}")
        else:
            for cand_kid, kbytes in all_candidate_keys:
                expected_mac = hmac_sha256_hex(kbytes, payload, settings)
                if hmac.compare_digest(expected_mac, str(r["receipt_hmac"] or "")):
                    matched_kid = cand_kid
                    break

        if matched_kid is None:
            if not (row_kid and str(row_kid) not in keys):
                _mark_broken(rid, "hmac_mismatch")
        else:
            used_kids.add(matched_kid)

        expected_stream_prev[stream_key] = r["receipt_hmac"]
        expected_global_prev = r["receipt_hmac"]

    ok = len(broken) == 0
    return {
        "ok": ok,
        "checked": len(rows),
        "broken_ids": broken_ids,
        "key_ids": sorted(used_kids),
        "active_key_id": active_kid,
        "session_id": session_id,
        "scope": scope,
        "count": len(rows),
        "chain_valid": ok,
        "broken": broken,
    }


def verify_session_chain(db: "Database", session_id: str) -> Dict[str, Any]:
    """Verify hash-chain integrity and HMAC-SHA256 signatures for a session's receipts."""
    return verify_chain(db, session_id=session_id)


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
    total = int(db.state_fetchone(f"SELECT COUNT(*) AS n FROM tool_receipts {w_sql}", tuple(args))["n"])
    sconn = db.state_conn()
    cols = _receipt_table_columns(sconn)
    kid_sel = "key_id" if "key_id" in cols else "NULL AS key_id"
    gprev_sel = "global_prev_hmac" if "global_prev_hmac" in cols else "NULL AS global_prev_hmac"
    rows = db.state_fetchall(
        f"SELECT id, receipt_id, session_id, message_id, caller, tool_name, args_json, "
        f"args_sha256, result_sha256, result_summary, prev_receipt_hmac, {gprev_sel}, "
        f"receipt_hmac, hmac_alg, {kid_sel}, duration_ms, is_error, created_at "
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


class ReceiptLedger:
    """Object-oriented convenience facade over Boresight's cryptographic receipt ledger."""

    def __init__(self, db: "Database") -> None:
        self.db = db

    def record(self, **kwargs: Any) -> Dict[str, Any]:
        return record_receipt(self.db, **kwargs)

    def verify_chain(self, session_id: Optional[str] = None) -> Dict[str, Any]:
        return verify_chain(self.db, session_id=session_id)

    def verify_session_chain(self, session_id: str) -> Dict[str, Any]:
        return verify_session_chain(self.db, session_id)

    def rotate_key(self, *, label: Optional[str] = None) -> Dict[str, Any]:
        return rotate_key(db=self.db, label=label)

    def list(self, **kwargs: Any) -> Dict[str, Any]:
        return list_receipts(self.db, **kwargs)
