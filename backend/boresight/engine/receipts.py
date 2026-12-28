"""Tamper-evident hash-chained HMAC-SHA256 tool execution receipts with keyring rotation.

Uses ASMIE v0.5.0 `sha256_hex` / `hmac_sha256` when `libasmie.so` is loaded,
falling back seamlessly to identical stdlib `hashlib` / `hmac` (RFC 2104).

Security invariants (P1-09 & SEC-P1-04):
- Cross-process file lock (`fcntl.flock` on POSIX / `msvcrt.locking` on Windows)
  on `.receipt_keys.lock` wrapping keyring creation and `rotate_key()`, with
  atomic `write -> fsync -> os.replace` (`0600` permissions).
- Strict `readonly=True` discipline: never synthesizes ephemeral RAM signing keys
  and never creates lock/key files on disk; returns explicit
  `persisted=False, signed=False` when no persisted key exists.
- `.receipt_keys.json` `kid` keyring + zero-downtime `rotate_key()` preserving all
  historical keys for chain verification.
- Canonical JSON v3 payload (`hmac-sha256-v3`) binding monotonic `seq_no`,
  `"GENESIS"` sentinel, `receipt_id`, `session_id`, `caller`, `tool_name`,
  `args_sha256`, `result_sha256`, `result_summary_sha256`, `is_error`,
  `duration_ms`, `prev_receipt_hmac`, `global_prev_hmac`, `created_at`, and
  `key_id` (preserving full backward verification for legacy `v1` and `v2` rows).
- `verify_chain()` verifies `sha256(args_json) == args_sha256` on every row and
  `sha256(result_summary) == result_summary_sha256` + monotonic `seq_no` on v3 rows.
- `write_checkpoint()` / `verify_checkpoint()` anchor signed external ledger
  checkpoints to detect head or tail truncation and rollback attacks.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, Iterator, List, Optional, Tuple

if os.name == "nt":
    import msvcrt  # type: ignore[import-not-found]
else:
    import fcntl

if TYPE_CHECKING:
    from ..core.db import Database

logger = logging.getLogger(__name__)

GLOBAL_SESSION_SENTINEL = "__global__"
GENESIS_HMAC = "GENESIS"
CURRENT_HMAC_ALG = "hmac-sha256-v3"

_KEY_LOCK = threading.RLock()
_CACHED_KEYRINGS: Dict[
    str,
    Tuple[Tuple[Optional[Tuple[int, int]], Optional[Tuple[int, int]]], str, Dict[str, bytes]],
] = {}
_ASMIE_CRYPTO_CHECKED = False
_ASMIE_MOD: Any = None
_O_BINARY = getattr(os, "O_BINARY", 0)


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
    except (ImportError, OSError, AttributeError, RuntimeError) as exc:
        logger.debug("ASMIE native crypto module unavailable; using stdlib hashlib/hmac: %s", exc)
        _ASMIE_MOD = None
    return _ASMIE_MOD


def sha256_hex(data: bytes, settings: Any = None) -> str:
    mod = _try_asmie_module(settings)
    if mod is not None:
        try:
            return str(mod.sha256_hex(data))
        except (OSError, AttributeError, TypeError, ValueError, RuntimeError) as exc:
            logger.debug("ASMIE sha256_hex fallback to stdlib hashlib: %s", exc)
    return hashlib.sha256(data).hexdigest()


def hmac_sha256_hex(key: bytes, data: bytes, settings: Any = None) -> str:
    mod = _try_asmie_module(settings)
    if mod is not None:
        try:
            raw = mod.hmac_sha256(key, data)
            if isinstance(raw, (bytes, bytearray)):
                return raw.hex()
            return str(raw)
        except (OSError, AttributeError, TypeError, ValueError, RuntimeError) as exc:
            logger.debug("ASMIE hmac_sha256 fallback to stdlib hmac: %s", exc)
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


def keyring_lock_path_for(key_path: Path) -> Path:
    return key_path.with_name(".receipt_keys.lock")


def checkpoint_path_for(key_path: Path) -> Path:
    return key_path.with_name(".receipt_checkpoint.json")


def _legacy_kid(key: bytes) -> str:
    return f"rk_{hashlib.sha256(key).hexdigest()[:12]}"


def _stat_sig(
    key_path: Path, kr_path: Path
) -> Tuple[Optional[Tuple[int, int]], Optional[Tuple[int, int]]]:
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


@contextmanager
def _keyring_file_lock(key_path: Path) -> Iterator[None]:
    """Cross-process exclusive lock on `.receipt_keys.lock` (`fcntl.flock` / `msvcrt.locking`)."""
    lock_path = keyring_lock_path_for(key_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with _KEY_LOCK:
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | _O_BINARY, 0o600)
        try:
            try:
                os.chmod(lock_path, 0o600)
            except OSError:
                pass
            if os.name == "nt":
                # Ensure lock byte exists before locking byte 0
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\x00")
                os.lseek(fd, 0, os.SEEK_SET)
                deadline = time.monotonic() + 30.0
                while True:
                    try:
                        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.01)
            else:
                fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                if os.name == "nt":
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
                else:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
        finally:
            os.close(fd)


def _atomic_write_bytes_0600(path: Path, data: bytes) -> None:
    """Atomically write `data` to `path` via `tmp -> fsync -> os.replace` with `0600` perms."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"Short write to {tmp}")
            written += n
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    os.close(fd)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _atomic_write_json_0600(path: Path, payload: Dict[str, Any]) -> None:
    data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_bytes_0600(path, data)


def _atomic_write_raw_0600(path: Path, data: bytes) -> None:
    _atomic_write_bytes_0600(path, data)


def _atomic_create_key_file(key_path: Path) -> bytes:
    """Create a 32-byte key file atomically under cross-process lock with `write -> fsync -> os.replace`."""
    with _keyring_file_lock(key_path):
        existing = _read_raw_key_with_retry(key_path, retries=2) if key_path.exists() else None
        if existing is not None:
            return existing
        new_key = secrets.token_bytes(32)
        _atomic_write_raw_0600(key_path, new_key)
        return new_key


def _read_keyring_from_disk(kp: Path, kr_path: Path) -> Tuple[Optional[str], Dict[str, bytes]]:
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
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            logger.warning("Failed to parse receipt keyring %s; falling back to legacy key: %s", kr_path, exc)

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
    return active_kid, keys


def load_keyring(
    key_path: Path,
    *,
    readonly: bool = False,
    create_if_missing: bool = True,
) -> Tuple[Optional[str], Dict[str, bytes]]:
    """Load `(active_kid, {kid: secret_bytes})` from `.receipt_keys.json` and/or `.receipt_key`.

    In `readonly=True` mode (or `create_if_missing=False`), NEVER fabricates an
    ephemeral RAM key and NEVER touches disk: returns `(None, {})` when no key exists.
    """
    kp = Path(key_path).expanduser().resolve()
    kr_path = keyring_path_for(kp)
    cache_key = str(kp)

    with _KEY_LOCK:
        sig = _stat_sig(kp, kr_path)
        cached = _CACHED_KEYRINGS.get(cache_key)
        if cached is not None and cached[0] == sig:
            return cached[1], dict(cached[2])

        active_kid, keys = _read_keyring_from_disk(kp, kr_path)
        if active_kid is not None:
            _CACHED_KEYRINGS[cache_key] = (sig, active_kid, dict(keys))
            return active_kid, dict(keys)

        if readonly or not create_if_missing:
            return None, {}

    # Slow path: missing key in writable mode; synchronize creation across processes.
    with _keyring_file_lock(kp):
        active_kid, keys = _read_keyring_from_disk(kp, kr_path)
        if active_kid is None:
            created = secrets.token_bytes(32)
            _atomic_write_raw_0600(kp, created)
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
    """Rotate the active HMAC signing key in `.receipt_keys.json` under cross-process lock.

    Preserves all historical keys so prior receipts continue to verify cleanly.
    """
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

    with _keyring_file_lock(kp):
        now = _now_iso()
        existing_doc: Dict[str, Any] = {"version": 1, "active_kid": None, "keys": {}}
        if kr_path.exists():
            try:
                loaded = json.loads(kr_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and isinstance(loaded.get("keys"), dict):
                    existing_doc = loaded
            except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
                logger.warning("Corrupt receipt keyring %s during rotation; re-initializing: %s", kr_path, exc)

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
        while new_kid in keys_meta:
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
    """Legacy canonical JSON v2 receipt payload retained for backward verification."""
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


def _receipt_payload_v3(
    *,
    seq_no: int,
    receipt_id: str,
    session_id: Optional[str],
    caller: str,
    tool_name: str,
    args_sha256: str,
    result_sha256: str,
    result_summary_sha256: str,
    is_error: bool,
    duration_ms: int,
    prev_receipt_hmac: Optional[str],
    global_prev_hmac: Optional[str],
    created_at: str,
    key_id: Optional[str] = None,
) -> bytes:
    """Canonical JSON v3 receipt payload binding `seq_no`, `GENESIS`, and `result_summary_sha256`."""
    body: Dict[str, Any] = {
        "v": 3,
        "seq_no": int(seq_no),
        "receipt_id": receipt_id,
        "session_id": session_id or "",
        "caller": caller,
        "tool_name": tool_name,
        "args_sha256": args_sha256,
        "result_sha256": result_sha256,
        "result_summary_sha256": result_summary_sha256,
        "is_error": bool(is_error),
        "duration_ms": int(duration_ms),
        "prev_receipt_hmac": prev_receipt_hmac if prev_receipt_hmac else GENESIS_HMAC,
        "global_prev_hmac": global_prev_hmac if global_prev_hmac else GENESIS_HMAC,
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
    """Compute and persist a hash-chained HMAC-SHA256-v3 tool execution receipt."""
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
    result_summary_digest = sha256_hex(result_summary.encode("utf-8"), settings)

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
                "result_summary_sha256": result_summary_digest,
                "prev_receipt_hmac": None,
                "global_prev_hmac": None,
                "seq_no": None,
                "receipt_hmac": "",
                "hmac_alg": "unsigned",
                "key_id": None,
                "duration_ms": int(duration_ms),
                "is_error": bool(is_error),
                "created_at": created_at,
                "persisted": False,
                "signed": False,
            }
        payload = _receipt_payload_v3(
            seq_no=0,
            receipt_id=receipt_id,
            session_id=session_id,
            caller=caller,
            tool_name=tool_name,
            args_sha256=args_digest,
            result_sha256=result_digest,
            result_summary_sha256=result_summary_digest,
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
            "result_summary_sha256": result_summary_digest,
            "prev_receipt_hmac": None,
            "global_prev_hmac": None,
            "seq_no": 0,
            "receipt_hmac": mac,
            "hmac_alg": CURRENT_HMAC_ALG,
            "key_id": active_kid,
            "duration_ms": int(duration_ms),
            "is_error": bool(is_error),
            "created_at": created_at,
            "persisted": False,
            "signed": True,
        }

    assert key is not None and active_kid is not None
    seq_no: Optional[int] = None
    used_alg = CURRENT_HMAC_ALG
    with db.state_write_tx() as conn:
        cols = _receipt_table_columns(conn)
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

        has_v3_cols = (
            "key_id" in cols
            and "global_prev_hmac" in cols
            and "seq_no" in cols
            and "result_summary_sha256" in cols
        )

        if has_v3_cols:
            glob_row = conn.execute(
                "SELECT receipt_hmac, seq_no FROM tool_receipts ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if glob_row is None:
                global_prev_hmac: Optional[str] = None
                seq_no = 1
            else:
                global_prev_hmac = glob_row["receipt_hmac"]
                if glob_row["seq_no"] is not None:
                    seq_no = int(glob_row["seq_no"]) + 1
                else:
                    cnt_row = conn.execute("SELECT COUNT(*) AS n FROM tool_receipts").fetchone()
                    seq_no = int(cnt_row["n"]) + 1

            payload = _receipt_payload_v3(
                seq_no=seq_no,
                receipt_id=receipt_id,
                session_id=session_id,
                caller=caller,
                tool_name=tool_name,
                args_sha256=args_digest,
                result_sha256=result_digest,
                result_summary_sha256=result_summary_digest,
                is_error=bool(is_error),
                duration_ms=int(duration_ms),
                prev_receipt_hmac=prev_hmac,
                global_prev_hmac=global_prev_hmac,
                created_at=created_at,
                key_id=active_kid,
            )
            mac = hmac_sha256_hex(key, payload, settings)
            used_alg = CURRENT_HMAC_ALG
            conn.execute(
                """
                INSERT INTO tool_receipts (
                    receipt_id, session_id, message_id, caller, tool_name,
                    args_json, args_sha256, result_sha256, result_summary,
                    result_summary_sha256, prev_receipt_hmac, receipt_hmac,
                    hmac_alg, key_id, global_prev_hmac, seq_no,
                    duration_ms, is_error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    result_summary_digest,
                    prev_hmac,
                    mac,
                    used_alg,
                    active_kid,
                    global_prev_hmac,
                    seq_no,
                    int(duration_ms),
                    1 if is_error else 0,
                    created_at,
                ),
            )
        else:
            glob_row = conn.execute(
                "SELECT receipt_hmac FROM tool_receipts ORDER BY id DESC LIMIT 1"
            ).fetchone()
            global_prev_hmac = glob_row["receipt_hmac"] if glob_row else None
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
            used_alg = "hmac-sha256-v2"
            if "key_id" in cols and "global_prev_hmac" in cols:
                conn.execute(
                    """
                    INSERT INTO tool_receipts (
                        receipt_id, session_id, message_id, caller, tool_name,
                        args_json, args_sha256, result_sha256, result_summary,
                        prev_receipt_hmac, receipt_hmac, hmac_alg, key_id, global_prev_hmac,
                        duration_ms, is_error, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                        used_alg,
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
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                        used_alg,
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
        "result_summary_sha256": result_summary_digest,
        "prev_receipt_hmac": prev_hmac,
        "global_prev_hmac": global_prev_hmac,
        "seq_no": seq_no,
        "receipt_hmac": mac,
        "hmac_alg": used_alg,
        "key_id": active_kid,
        "duration_ms": int(duration_ms),
        "is_error": bool(is_error),
        "created_at": created_at,
        "persisted": True,
        "signed": True,
    }


def verify_chain(db: "Database", session_id: Optional[str] = None) -> Dict[str, Any]:
    """Verify hash-chain integrity, `args_json` digests, `result_summary` digests,
    monotonic `seq_no`, and HMAC-SHA256 signatures across keyring keys.

    - `session_id=None`: verifies ALL persisted receipts (per-session chains,
      `__global__` non-session chain, global chain linkage, and global `seq_no`).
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
    has_seq = "seq_no" in cols
    has_sum_sha = "result_summary_sha256" in cols

    kid_sel = "key_id" if has_kid else "NULL AS key_id"
    gprev_sel = "global_prev_hmac" if has_gprev else "NULL AS global_prev_hmac"
    seq_sel = "seq_no" if has_seq else "NULL AS seq_no"
    sum_sha_sel = "result_summary_sha256" if has_sum_sha else "NULL AS result_summary_sha256"

    sel_cols = (
        f"receipt_id, session_id, caller, tool_name, args_json, args_sha256, "
        f"result_sha256, result_summary, {sum_sha_sel}, prev_receipt_hmac, {gprev_sel}, "
        f"receipt_hmac, hmac_alg, {kid_sel}, {seq_sel}, duration_ms, is_error, created_at"
    )
    if session_id == GLOBAL_SESSION_SENTINEL:
        rows = db.state_fetchall(
            f"SELECT {sel_cols} FROM tool_receipts WHERE session_id IS NULL ORDER BY id ASC"
        )
    elif session_id:
        rows = db.state_fetchall(
            f"SELECT {sel_cols} FROM tool_receipts WHERE session_id = ? ORDER BY id ASC",
            (session_id,),
        )
    else:
        rows = db.state_fetchall(
            f"SELECT {sel_cols} FROM tool_receipts ORDER BY id ASC"
        )

    expected_stream_prev: Dict[str, Optional[str]] = {}
    expected_global_prev: Optional[str] = None
    prev_seen_seq: Optional[int] = None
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

    for idx, r in enumerate(rows):
        rid = str(r["receipt_id"])
        sid = r["session_id"]
        stream_key = sid if sid else GLOBAL_SESSION_SENTINEL
        alg = str(r["hmac_alg"] or "hmac-sha256")
        row_kid = r["key_id"]
        prev = r["prev_receipt_hmac"] or None
        gprev = r["global_prev_hmac"] or None
        args_json_raw = str(r["args_json"] if r["args_json"] is not None else "")
        stored_args_sha = str(r["args_sha256"] or "")

        # 0. Always verify sha256(args_json) == args_sha256 (closes silent args_json tampering!)
        actual_args_sha = sha256_hex(args_json_raw.encode("utf-8"), settings)
        if not hmac.compare_digest(actual_args_sha, stored_args_sha):
            _mark_broken(rid, "args_json_mismatch")

        # 1. Verify per-session (or __global__ non-session) chain continuity
        exp_prev = expected_stream_prev.get(stream_key)
        if prev != exp_prev:
            # Legacy v1 rows without session_id always had prev=None; tolerate only legacy v1 unscoped rows
            if not (alg == "hmac-sha256" and sid is None and prev is None):
                _mark_broken(rid, "prev_mismatch")

        # 2. Verify global chain continuity when inspecting the complete ledger
        if session_id is None and has_gprev and alg in ("hmac-sha256-v2", "hmac-sha256-v3"):
            if gprev != expected_global_prev:
                _mark_broken(rid, "global_prev_mismatch")

        # 3. Build payload according to alg version (with v3 seq_no + result_summary verification)
        if alg == "hmac-sha256-v3":
            row_seq_raw = r["seq_no"]
            if row_seq_raw is None or int(row_seq_raw) < 1:
                _mark_broken(rid, "seq_no_missing")
                row_seq_val = 0
            else:
                row_seq_val = int(row_seq_raw)
                if session_id is None:
                    expected_seq = idx + 1
                    if row_seq_val != expected_seq:
                        _mark_broken(rid, f"seq_no_mismatch:{expected_seq}!={row_seq_val}")
                else:
                    if prev_seen_seq is not None and row_seq_val <= prev_seen_seq:
                        _mark_broken(rid, "seq_no_non_monotonic")
                prev_seen_seq = row_seq_val

            summary_text = str(r["result_summary"] if r["result_summary"] is not None else "")
            actual_summary_sha = sha256_hex(summary_text.encode("utf-8"), settings)
            stored_summary_sha = r["result_summary_sha256"]
            if stored_summary_sha is not None and not hmac.compare_digest(
                actual_summary_sha, str(stored_summary_sha)
            ):
                _mark_broken(rid, "result_summary_mismatch")

            payload = _receipt_payload_v3(
                seq_no=row_seq_val,
                receipt_id=rid,
                session_id=sid,
                caller=str(r["caller"] or ""),
                tool_name=str(r["tool_name"] or ""),
                args_sha256=stored_args_sha,
                result_sha256=str(r["result_sha256"] or ""),
                result_summary_sha256=actual_summary_sha,
                is_error=bool(r["is_error"]),
                duration_ms=int(r["duration_ms"] or 0),
                prev_receipt_hmac=prev,
                global_prev_hmac=gprev,
                created_at=str(r["created_at"] or ""),
                key_id=row_kid,
            )
        elif alg == "hmac-sha256-v2":
            payload = _receipt_payload_v2(
                receipt_id=rid,
                session_id=sid,
                caller=str(r["caller"] or ""),
                tool_name=str(r["tool_name"] or ""),
                args_sha256=stored_args_sha,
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
                stored_args_sha,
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


def write_checkpoint(
    db: "Database",
    checkpoint_path: Optional[Path | str] = None,
    *,
    key_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Write a signed external ledger checkpoint anchoring genesis & head for truncation detection."""
    settings = db.settings
    kp = _key_path_for(db, key_path=key_path)
    is_ro = bool(getattr(db, "state_readonly", db.readonly))
    active_kid, keys = load_keyring(kp, readonly=is_ro, create_if_missing=not is_ro)
    if active_kid is None or active_kid not in keys:
        raise PermissionError("Receipt signing key missing; cannot sign checkpoint")
    key = keys[active_kid]

    cp_path = (
        Path(checkpoint_path).expanduser().resolve()
        if checkpoint_path is not None
        else checkpoint_path_for(kp)
    )

    sconn = db.state_conn()
    cols = _receipt_table_columns(sconn)
    seq_sel = "seq_no" if "seq_no" in cols else "NULL AS seq_no"
    count = int(db.state_fetchone("SELECT COUNT(*) AS n FROM tool_receipts")["n"])
    first_row = db.state_fetchone(
        f"SELECT id, receipt_id, receipt_hmac, {seq_sel} FROM tool_receipts ORDER BY id ASC LIMIT 1"
    )
    last_row = db.state_fetchone(
        f"SELECT id, receipt_id, receipt_hmac, {seq_sel}, created_at FROM tool_receipts ORDER BY id DESC LIMIT 1"
    )

    now = _now_iso()
    body: Dict[str, Any] = {
        "version": 1,
        "count": count,
        "genesis_receipt_id": str(first_row["receipt_id"]) if first_row else None,
        "genesis_receipt_hmac": str(first_row["receipt_hmac"]) if first_row else None,
        "genesis_seq_no": int(first_row["seq_no"]) if (first_row and first_row["seq_no"] is not None) else None,
        "head_receipt_id": str(last_row["receipt_id"]) if last_row else None,
        "head_receipt_hmac": str(last_row["receipt_hmac"]) if last_row else None,
        "head_seq_no": int(last_row["seq_no"]) if (last_row and last_row["seq_no"] is not None) else None,
        "head_created_at": str(last_row["created_at"]) if last_row else None,
        "key_id": active_kid,
        "created_at": now,
    }
    cp_mac = hmac_sha256_hex(key, canonical_json(body).encode("utf-8"), settings)
    doc = {**body, "checkpoint_hmac": cp_mac}

    if is_ro and checkpoint_path is None:
        raise PermissionError("Cannot write default checkpoint inside read-only data directory")
    if is_ro:
        _atomic_write_json_0600(cp_path, doc)
    else:
        with _keyring_file_lock(kp):
            _atomic_write_json_0600(cp_path, doc)

    return {**doc, "checkpoint_path": str(cp_path)}


def verify_checkpoint(
    db: "Database",
    checkpoint_path: Optional[Path | str] = None,
    *,
    key_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Verify external signed checkpoint against the live receipt ledger to detect head/tail truncation."""
    settings = db.settings
    kp = _key_path_for(db, key_path=key_path)
    cp_path = (
        Path(checkpoint_path).expanduser().resolve()
        if checkpoint_path is not None
        else checkpoint_path_for(kp)
    )

    if not cp_path.is_file():
        return {
            "ok": False,
            "checkpoint_valid": False,
            "chain_valid": False,
            "truncation_detected": False,
            "checkpoint_path": str(cp_path),
            "reasons": ["checkpoint_missing"],
        }

    try:
        doc = json.loads(cp_path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            raise ValueError("checkpoint JSON must be an object")
    except Exception as exc:
        return {
            "ok": False,
            "checkpoint_valid": False,
            "chain_valid": False,
            "truncation_detected": False,
            "checkpoint_path": str(cp_path),
            "reasons": [f"checkpoint_parse_error:{exc}"],
        }

    _active_kid, keys = load_keyring(kp, readonly=True, create_if_missing=False)
    if not keys:
        return {
            "ok": False,
            "checkpoint_valid": False,
            "chain_valid": False,
            "truncation_detected": False,
            "checkpoint_path": str(cp_path),
            "reasons": ["receipt_key_missing"],
        }

    stored_mac = str(doc.get("checkpoint_hmac") or "")
    body = {k: v for k, v in doc.items() if k != "checkpoint_hmac"}
    body_bytes = canonical_json(body).encode("utf-8")

    cp_kid = doc.get("key_id")
    cp_sig_ok = False
    if isinstance(cp_kid, str) and cp_kid in keys:
        expected_mac = hmac_sha256_hex(keys[cp_kid], body_bytes, settings)
        cp_sig_ok = hmac.compare_digest(expected_mac, stored_mac)
    elif not cp_kid:
        for _k, kb in keys.items():
            if hmac.compare_digest(hmac_sha256_hex(kb, body_bytes, settings), stored_mac):
                cp_sig_ok = True
                break

    chain_res = verify_chain(db)
    chain_valid = bool(chain_res.get("chain_valid"))
    reasons: List[str] = []
    truncation_detected = False

    if not cp_sig_ok:
        reasons.append("checkpoint_hmac_mismatch")
    if not chain_valid:
        reasons.append("chain_invalid")

    cp_count = int(doc.get("count") or 0)
    cp_genesis_id = doc.get("genesis_receipt_id")
    cp_genesis_hmac = doc.get("genesis_receipt_hmac")
    cp_head_id = doc.get("head_receipt_id")
    cp_head_hmac = doc.get("head_receipt_hmac")
    cp_head_seq = doc.get("head_seq_no")

    sconn = db.state_conn()
    cols = _receipt_table_columns(sconn)
    seq_sel = "seq_no" if "seq_no" in cols else "NULL AS seq_no"
    current_count = int(db.state_fetchone("SELECT COUNT(*) AS n FROM tool_receipts")["n"])

    if current_count < cp_count:
        truncation_detected = True
        reasons.append(f"tail_truncation:current={current_count}<checkpoint={cp_count}")

    if cp_count > 0:
        first_row = db.state_fetchone(
            "SELECT receipt_id, receipt_hmac FROM tool_receipts ORDER BY id ASC LIMIT 1"
        )
        if first_row is None:
            truncation_detected = True
            reasons.append("ledger_wiped")
        else:
            if str(first_row["receipt_id"]) != str(cp_genesis_id) or not hmac.compare_digest(
                str(first_row["receipt_hmac"] or ""), str(cp_genesis_hmac or "")
            ):
                truncation_detected = True
                reasons.append("head_truncation_or_rewrite")

        head_row = db.state_fetchone(
            f"SELECT id, receipt_id, receipt_hmac, {seq_sel} FROM tool_receipts WHERE receipt_id = ?",
            (cp_head_id,),
        )
        if head_row is None:
            truncation_detected = True
            reasons.append("checkpoint_head_missing")
        else:
            if not hmac.compare_digest(
                str(head_row["receipt_hmac"] or ""), str(cp_head_hmac or "")
            ):
                truncation_detected = True
                reasons.append("checkpoint_head_hmac_mismatch")
            if cp_head_seq is not None and head_row["seq_no"] is not None:
                if int(head_row["seq_no"]) != int(cp_head_seq):
                    truncation_detected = True
                    reasons.append("checkpoint_head_seq_mismatch")
            prefix_count = int(
                db.state_fetchone(
                    "SELECT COUNT(*) AS n FROM tool_receipts WHERE id <= ?",
                    (int(head_row["id"]),),
                )["n"]
            )
            if prefix_count != cp_count:
                truncation_detected = True
                reasons.append(f"prefix_count_mismatch:got={prefix_count},expected={cp_count}")

    ok = cp_sig_ok and chain_valid and not truncation_detected and len(reasons) == 0
    return {
        "ok": ok,
        "checkpoint_valid": cp_sig_ok,
        "chain_valid": chain_valid,
        "truncation_detected": truncation_detected,
        "checkpoint_count": cp_count,
        "current_count": current_count,
        "appended_since_checkpoint": max(0, current_count - cp_count),
        "checkpoint_path": str(cp_path),
        "reasons": reasons,
        "chain": chain_res,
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
    total = int(db.state_fetchone(f"SELECT COUNT(*) AS n FROM tool_receipts {w_sql}", tuple(args))["n"])
    sconn = db.state_conn()
    cols = _receipt_table_columns(sconn)
    kid_sel = "key_id" if "key_id" in cols else "NULL AS key_id"
    gprev_sel = "global_prev_hmac" if "global_prev_hmac" in cols else "NULL AS global_prev_hmac"
    seq_sel = "seq_no" if "seq_no" in cols else "NULL AS seq_no"
    sum_sha_sel = "result_summary_sha256" if "result_summary_sha256" in cols else "NULL AS result_summary_sha256"
    rows = db.state_fetchall(
        f"SELECT id, receipt_id, session_id, message_id, caller, tool_name, args_json, "
        f"args_sha256, result_sha256, result_summary, {sum_sha_sel}, prev_receipt_hmac, {gprev_sel}, "
        f"receipt_hmac, hmac_alg, {kid_sel}, {seq_sel}, duration_ms, is_error, created_at "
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

    def write_checkpoint(self, checkpoint_path: Optional[Path | str] = None) -> Dict[str, Any]:
        return write_checkpoint(self.db, checkpoint_path=checkpoint_path)

    def verify_checkpoint(self, checkpoint_path: Optional[Path | str] = None) -> Dict[str, Any]:
        return verify_checkpoint(self.db, checkpoint_path=checkpoint_path)

    def list(self, **kwargs: Any) -> Dict[str, Any]:
        return list_receipts(self.db, **kwargs)
