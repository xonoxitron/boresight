"""FastAPI application factory, pure ASGI security/auth/body-limit/rate-limit/observability middleware,
protocol-scoped error handling, zero-CDN offline /api/docs, probes (/healthz, /readyz),
Prometheus /metrics, and offline SPA mount."""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import hmac
import json
import logging
import math
import os
import posixpath
import re
import secrets
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple

from fastapi import FastAPI, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import APP_NAME, TAGLINE, __version__
from .api.anthropic_compat import build_anthropic_router
from .api.atlas import build_atlas_router
from .api.mcp import build_mcp_router
from .api.ollama_compat import build_ollama_router
from .api.openai_compat import build_openai_router
from .api.v1 import build_v1_router
from .config import BoresightSettings, get_settings
from .core.db import Database
from .core.subdomains import SubdomainStore
from .core.tools import ToolRuntime
from .engine.asmie_runtime import AsmieRuntime
from .engine.embeddings import HybridSearchEngine

_OFFLINE_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

_SECURITY_HEADERS = (
    (b"content-security-policy", _OFFLINE_CSP.encode("ascii")),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
)

_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_REQUEST_ID_VAR: contextvars.ContextVar[str] = contextvars.ContextVar("boresight_request_id", default="")

_BODY_LIMIT_MCP = 64 * 1024  # 64 KiB
_BODY_LIMIT_ENRICH = 10 * 1024 * 1024  # 10 MiB
_BODY_LIMIT_DEFAULT = 1 * 1024 * 1024  # 1 MiB
_ALL_SCOPES: FrozenSet[str] = frozenset({"read", "write", "llm", "admin"})
_VALID_SCOPES: FrozenSet[str] = _ALL_SCOPES

_OLLAMA_PATHS: FrozenSet[str] = frozenset(
    {
        "/api/chat",
        "/api/generate",
        "/api/embed",
        "/api/embeddings",
        "/api/show",
        "/api/tags",
        "/api/ps",
        "/api/version",
    }
)

_LLM_PATHS: FrozenSet[str] = frozenset(
    {
        "/v1/chat/completions",
        "/v1/messages",
        "/v1/messages/count_tokens",
        "/api/chat",
        "/api/generate",
        "/api/v1/ask",
        "/api/v1/agent/run",
        "/api/v1/triage",
    }
)

_ADMIN_PATHS: FrozenSet[str] = frozenset(
    {
        "/api/v1/system/doctor",
        "/api/v1/system/verify-pack",
        "/api/v1/system/models",
    }
)

_HISTOGRAM_BUCKETS: Tuple[float, ...] = (
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
)


# ---------------------------------------------------------------------------
# Structured Logging (`BORESIGHT_LOG_FORMAT=json|text`) & Audit Helper
# ---------------------------------------------------------------------------


class _JsonLogFormatter(logging.Formatter):
    """Single-line stdlib JSON log formatter embedding active request_id."""

    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        rid = getattr(record, "request_id", None) or _REQUEST_ID_VAR.get("")
        if rid:
            payload["request_id"] = rid
        extra = getattr(record, "structured", None)
        if isinstance(extra, dict):
            for k, v in extra.items():
                if k not in payload and v is not None:
                    payload[k] = v
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


class _TextLogFormatter(logging.Formatter):
    """Compact key=value text formatter embedding active request_id."""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rid = getattr(record, "request_id", None) or _REQUEST_ID_VAR.get("")
        parts = [f"{ts} [{record.levelname}] {record.name}: {record.getMessage()}"]
        if rid:
            parts.append(f"request_id={rid}")
        extra = getattr(record, "structured", None)
        if isinstance(extra, dict):
            for k, v in extra.items():
                if v is not None:
                    parts.append(f"{k}={v}")
        return " ".join(parts)


def configure_logging(log_format: Optional[str] = None) -> logging.Logger:
    """Configure stdlib `boresight` logger in json or text format idempotently."""
    fmt_choice = (log_format or os.environ.get("BORESIGHT_LOG_FORMAT") or "text").strip().lower()
    logger = logging.getLogger("boresight")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(_JsonLogFormatter() if fmt_choice == "json" else _TextLogFormatter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    else:
        for h in logger.handlers:
            h.setFormatter(_JsonLogFormatter() if fmt_choice == "json" else _TextLogFormatter())
    return logger


def log_audit_event(event: str, *, level: int = logging.WARNING, **fields: Any) -> None:
    """Emit a structured security/audit log record."""
    audit_logger = logging.getLogger("boresight.audit")
    audit_logger.log(level, event, extra={"structured": {"event": event, **fields}})


# ---------------------------------------------------------------------------
# Path Normalization, Protocol Detection & Uniform Error Formatting
# ---------------------------------------------------------------------------


def normalize_request_path(raw_path: str) -> str:
    """Normalize HTTP path against traversal (`..`) and leading double-slash bypasses."""
    clean = (raw_path or "/").replace("\x00", "")
    norm = posixpath.normpath(clean)
    while norm.startswith("//"):
        norm = norm[1:]
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm


def detect_protocol(norm_path: str) -> str:
    if norm_path == "/v1/messages" or norm_path.startswith("/v1/messages/"):
        return "anthropic"
    if norm_path == "/v1" or norm_path.startswith("/v1/"):
        return "openai"
    if norm_path in _OLLAMA_PATHS:
        return "ollama"
    if norm_path == "/api/mcp" or norm_path.startswith("/api/mcp/"):
        return "mcp"
    return "rest"


def _path_group(norm_path: str) -> str:
    if norm_path in ("/healthz", "/readyz", "/metrics", "/api/docs", "/api/openapi.json", "/api/mcp"):
        return norm_path
    if norm_path.startswith("/v1/messages"):
        return "/v1/messages"
    if norm_path.startswith("/v1/"):
        parts = norm_path.split("/")
        return "/" + "/".join(parts[1:3])
    if norm_path.startswith("/api/v1/system/"):
        return norm_path
    if norm_path.startswith("/api/v1/"):
        parts = norm_path.split("/")
        return "/" + "/".join(parts[1:4])
    if norm_path.startswith("/api/"):
        parts = norm_path.split("/")
        return "/" + "/".join(parts[1:3])
    return "/spa"


def format_protocol_error(
    raw_path: str,
    status_code: int,
    message: str,
    *,
    detail: Any = None,
    error_type: Optional[str] = None,
    code: Optional[str] = None,
    param: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    is_validation: bool = False,
) -> JSONResponse:
    """Format an HTTP error response matching the target API protocol schema."""
    norm_path = normalize_request_path(raw_path)
    proto = detect_protocol(norm_path)
    hdrs = dict(headers) if headers else None

    if proto == "anthropic":
        eff_status = 400 if (is_validation or status_code == 422) else status_code
        anth_types = {
            400: "invalid_request_error",
            401: "authentication_error",
            403: "permission_error",
            404: "not_found_error",
            413: "request_too_large",
            429: "rate_limit_error",
            503: "overloaded_error",
        }
        err_t = error_type or anth_types.get(eff_status, "api_error")
        return JSONResponse(
            {"type": "error", "error": {"type": err_t, "message": message}},
            status_code=eff_status,
            headers=hdrs,
        )

    if proto == "openai":
        eff_status = 400 if (is_validation or status_code == 422) else status_code
        oa_map = {
            400: ("invalid_request_error", "invalid_request"),
            401: ("authentication_error", "invalid_api_key"),
            403: ("permission_error", "insufficient_permissions"),
            404: ("invalid_request_error", "model_not_found"),
            413: ("invalid_request_error", "request_too_large"),
            429: ("rate_limit_error", "rate_limit_exceeded"),
            503: ("server_error", "service_unavailable"),
        }
        default_type, default_code = oa_map.get(eff_status, ("server_error", "internal_error"))
        return JSONResponse(
            {
                "error": {
                    "message": message,
                    "type": error_type or default_type,
                    "param": param,
                    "code": code or default_code,
                }
            },
            status_code=eff_status,
            headers=hdrs,
        )

    if proto == "ollama":
        eff_status = 400 if (is_validation or status_code == 422) else status_code
        return JSONResponse({"error": message}, status_code=eff_status, headers=hdrs)

    if proto == "mcp":
        rpc_code = -32600
        if status_code in (401, 403):
            rpc_code = -32001
        elif status_code == 429:
            rpc_code = -32029
        elif status_code >= 500:
            rpc_code = -32603
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": rpc_code, "message": message}},
            status_code=status_code,
            headers=hdrs,
        )

    # REST v1 / Atlas uniform error envelope preserving exact status code (incl. 422)
    return JSONResponse(
        {"error": message, "detail": detail if detail is not None else message},
        status_code=status_code,
        headers=hdrs,
    )


# ---------------------------------------------------------------------------
# Zero-Egress In-Process Prometheus Metrics Registry
# ---------------------------------------------------------------------------


def _prom_escape(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class _MetricsRegistry:
    """Thread-safe zero-dependency Prometheus text exposition registry."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._http_requests: Dict[Tuple[str, str, str], int] = {}
        self._http_dur_buckets: Dict[str, List[int]] = {}
        self._http_dur_sum: Dict[str, float] = {}
        self._http_dur_count: Dict[str, int] = {}
        self._auth_rejections: Dict[str, int] = {}
        self._rate_rejections: Dict[str, int] = {}
        self._body_rejections: Dict[str, int] = {}
        self._inflight: int = 0

    def inc_inflight(self, delta: int) -> None:
        with self._lock:
            self._inflight = max(0, self._inflight + delta)

    def record_http(self, method: str, path_group: str, status: int, duration_s: float) -> None:
        key = (method.upper(), path_group, str(status))
        with self._lock:
            self._http_requests[key] = self._http_requests.get(key, 0) + 1
            buckets = self._http_dur_buckets.get(path_group)
            if buckets is None:
                buckets = [0] * (len(_HISTOGRAM_BUCKETS) + 1)
                self._http_dur_buckets[path_group] = buckets
            for i, bound in enumerate(_HISTOGRAM_BUCKETS):
                if duration_s <= bound:
                    buckets[i] += 1
            buckets[-1] += 1
            self._http_dur_sum[path_group] = self._http_dur_sum.get(path_group, 0.0) + duration_s
            self._http_dur_count[path_group] = self._http_dur_count.get(path_group, 0) + 1

    def inc_auth_rejection(self, reason: str) -> None:
        with self._lock:
            self._auth_rejections[reason] = self._auth_rejections.get(reason, 0) + 1

    def inc_rate_rejection(self, path_group: str) -> None:
        with self._lock:
            self._rate_rejections[path_group] = self._rate_rejections.get(path_group, 0) + 1

    def inc_body_rejection(self, path_group: str) -> None:
        with self._lock:
            self._body_rejections[path_group] = self._body_rejections.get(path_group, 0) + 1

    def render(self, app: FastAPI) -> str:
        lines: List[str] = [
            "# HELP boresight_info Boresight server version info.",
            "# TYPE boresight_info gauge",
            f'boresight_info{{version="{_prom_escape(__version__)}"}} 1',
        ]
        started_at = float(getattr(app.state, "started_at", time.time()))
        lines.extend(
            [
                "# HELP boresight_uptime_seconds Server uptime in seconds.",
                "# TYPE boresight_uptime_seconds gauge",
                f"boresight_uptime_seconds {max(0.0, time.time() - started_at):.3f}",
            ]
        )

        with self._lock:
            inflight = self._inflight
            http_reqs = sorted(self._http_requests.items())
            dur_groups = sorted(self._http_dur_count.keys())
            dur_buckets = {k: list(v) for k, v in self._http_dur_buckets.items()}
            dur_sum = dict(self._http_dur_sum)
            dur_count = dict(self._http_dur_count)
            auth_rej = sorted(self._auth_rejections.items())
            rate_rej = sorted(self._rate_rejections.items())
            body_rej = sorted(self._body_rejections.items())

        lines.extend(
            [
                "# HELP boresight_inflight_requests Active in-flight HTTP requests.",
                "# TYPE boresight_inflight_requests gauge",
                f"boresight_inflight_requests {inflight}",
            ]
        )

        lines.append("# HELP boresight_http_requests_total Total HTTP requests handled.")
        lines.append("# TYPE boresight_http_requests_total counter")
        for (method, pg, st), cnt in http_reqs:
            lines.append(
                f'boresight_http_requests_total{{method="{_prom_escape(method)}",path_group="{_prom_escape(pg)}",status="{_prom_escape(st)}"}} {cnt}'
            )

        lines.append("# HELP boresight_http_request_duration_seconds HTTP request latency histogram.")
        lines.append("# TYPE boresight_http_request_duration_seconds histogram")
        for pg in dur_groups:
            pg_esc = _prom_escape(pg)
            bvals = dur_buckets[pg]
            for i, bound in enumerate(_HISTOGRAM_BUCKETS):
                lines.append(
                    f'boresight_http_request_duration_seconds_bucket{{path_group="{pg_esc}",le="{bound}"}} {bvals[i]}'
                )
            lines.append(
                f'boresight_http_request_duration_seconds_bucket{{path_group="{pg_esc}",le="+Inf"}} {bvals[-1]}'
            )
            lines.append(f'boresight_http_request_duration_seconds_sum{{path_group="{pg_esc}"}} {dur_sum[pg]:.6f}')
            lines.append(f'boresight_http_request_duration_seconds_count{{path_group="{pg_esc}"}} {dur_count[pg]}')

        if auth_rej:
            lines.append("# HELP boresight_auth_rejections_total Authentication/authorization rejections.")
            lines.append("# TYPE boresight_auth_rejections_total counter")
            for reason, cnt in auth_rej:
                lines.append(f'boresight_auth_rejections_total{{reason="{_prom_escape(reason)}"}} {cnt}')

        if rate_rej:
            lines.append("# HELP boresight_rate_limit_rejections_total Rate-limit 429 rejections.")
            lines.append("# TYPE boresight_rate_limit_rejections_total counter")
            for pg, cnt in rate_rej:
                lines.append(f'boresight_rate_limit_rejections_total{{path_group="{_prom_escape(pg)}"}} {cnt}')

        if body_rej:
            lines.append("# HELP boresight_body_limit_rejections_total Request body size 413 rejections.")
            lines.append("# TYPE boresight_body_limit_rejections_total counter")
            for pg, cnt in body_rej:
                lines.append(f'boresight_body_limit_rejections_total{{path_group="{_prom_escape(pg)}"}} {cnt}')

        # Live runtime gauges (SQLite, ONNX embeddings, ASMIE)
        db: Optional[Database] = getattr(app.state, "db", None)
        if db is not None:
            db_bytes = db.db_path.stat().st_size if db.db_path.exists() else 0
            wal_path = Path(str(db.db_path) + "-wal")
            wal_bytes = wal_path.stat().st_size if wal_path.exists() else 0
            lines.extend(
                [
                    "# HELP boresight_sqlite_db_bytes SQLite corpus DB size in bytes.",
                    "# TYPE boresight_sqlite_db_bytes gauge",
                    f"boresight_sqlite_db_bytes {db_bytes}",
                    "# HELP boresight_sqlite_wal_bytes SQLite WAL file size in bytes.",
                    "# TYPE boresight_sqlite_wal_bytes gauge",
                    f"boresight_sqlite_wal_bytes {wal_bytes}",
                    "# HELP boresight_sqlite_readonly Whether SQLite corpus is opened read-only.",
                    "# TYPE boresight_sqlite_readonly gauge",
                    f"boresight_sqlite_readonly {1 if db.readonly else 0}",
                ]
            )

        se: Optional[HybridSearchEngine] = getattr(app.state, "search_engine", None)
        if se is not None:
            try:
                estats = se.stats()
                loaded_scopes = estats.get("loaded_scopes") or {}
                total_vecs = sum(int(v.get("count", 0)) for v in loaded_scopes.values() if isinstance(v, dict))
                total_ram = sum(int(v.get("bytes", 0)) for v in loaded_scopes.values() if isinstance(v, dict))
                lines.extend(
                    [
                        "# HELP boresight_embeddings_loaded_vectors Dense vectors loaded in RAM.",
                        "# TYPE boresight_embeddings_loaded_vectors gauge",
                        f"boresight_embeddings_loaded_vectors {total_vecs}",
                        "# HELP boresight_embeddings_ram_bytes Dense vector matrix RAM footprint in bytes.",
                        "# TYPE boresight_embeddings_ram_bytes gauge",
                        f"boresight_embeddings_ram_bytes {total_ram}",
                    ]
                )
            except Exception:
                pass

        llm: Optional[AsmieRuntime] = getattr(app.state, "llm", None)
        if llm is not None:
            try:
                hinfo = llm.health_info()
                aspx = hinfo.get("aspx_prefix_cache") or {}
                lines.extend(
                    [
                        "# HELP boresight_asmie_loaded Whether the local ASMIE LLM is loaded.",
                        "# TYPE boresight_asmie_loaded gauge",
                        f"boresight_asmie_loaded {1 if hinfo.get('loaded') else 0}",
                        "# HELP boresight_asmie_pool_size Configured ASMIE inference context pool size.",
                        "# TYPE boresight_asmie_pool_size gauge",
                        f"boresight_asmie_pool_size {int(hinfo.get('ctx_pool_size', 1))}",
                        "# HELP boresight_asmie_aspx_entries Cached ASPX prefix entries.",
                        "# TYPE boresight_asmie_aspx_entries gauge",
                        f"boresight_asmie_aspx_entries {int(aspx.get('entries', 0))}",
                        "# HELP boresight_asmie_aspx_bytes Cached ASPX prefix bytes.",
                        "# TYPE boresight_asmie_aspx_bytes gauge",
                        f"boresight_asmie_aspx_bytes {int(aspx.get('bytes', 0))}",
                    ]
                )
            except Exception:
                pass

        return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Scoped Multi-Token Auth Configuration & Pure ASGI Middlewares
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _TokenEntry:
    token_bytes: bytes
    scopes: FrozenSet[str]
    token_id: str
    expires_ts: Optional[float] = None


def _parse_iso_expiry(raw: Any) -> Optional[float]:
    if not raw:
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    s = str(raw).strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def _parse_scopes(raw: Any) -> FrozenSet[str]:
    if raw is None:
        return _ALL_SCOPES
    if isinstance(raw, str):
        parts = [p.strip().lower() for p in re.split(r"[,+\s]+", raw) if p.strip()]
    elif isinstance(raw, (list, tuple, set, frozenset)):
        parts = [str(p).strip().lower() for p in raw if str(p).strip()]
    else:
        return _ALL_SCOPES
    valid = frozenset(p for p in parts if p in _VALID_SCOPES)
    return valid or frozenset({"read"})


def _load_api_tokens(cfg: BoresightSettings) -> List[_TokenEntry]:
    """Load legacy `BORESIGHT_API_TOKEN` plus scoped multi-token `BORESIGHT_API_TOKENS`."""
    entries: List[_TokenEntry] = []
    seen_tokens: set[bytes] = set()

    def _add(tok: str, scopes: FrozenSet[str], token_id: str = "", expires_ts: Optional[float] = None) -> None:
        t = (tok or "").strip()
        if not t:
            return
        tb = t.encode("utf-8")
        if tb in seen_tokens:
            return
        seen_tokens.add(tb)
        tid = token_id or hashlib.sha256(tb).hexdigest()[:8]
        entries.append(_TokenEntry(token_bytes=tb, scopes=scopes, token_id=tid, expires_ts=expires_ts))

    if cfg.api_token:
        _add(cfg.api_token, _ALL_SCOPES, token_id="legacy")

    raw_sources: List[Any] = []
    cfg_raw = getattr(cfg, "api_tokens_raw", None)
    if cfg_raw:
        raw_sources.append(cfg_raw)
    cfg_parsed = getattr(cfg, "api_tokens", None)
    if cfg_parsed:
        raw_sources.append(cfg_parsed)
    env_raw = os.environ.get("BORESIGHT_API_TOKENS")
    if env_raw and env_raw != cfg_raw:
        raw_sources.append(env_raw)

    if not raw_sources:
        return entries

    for raw_multi in raw_sources:
        parsed_obj: Any = raw_multi
        if isinstance(raw_multi, str):
            s = raw_multi.strip()
            if not s:
                continue
            # Support path to JSON file for secret-file mounts (Kubernetes/Docker/systemd)
            if not s.startswith(("[", "{")) and (s.startswith(("/", "./", "../", "~")) or Path(s).is_file()):
                p = Path(s).expanduser()
                if p.is_file():
                    s = p.read_text(encoding="utf-8").strip()
            if s.startswith(("[", "{")):
                try:
                    parsed_obj = json.loads(s)
                except Exception:
                    parsed_obj = s
            else:
                parsed_obj = s

        if isinstance(parsed_obj, list):
            for idx, item in enumerate(parsed_obj):
                if isinstance(item, str):
                    _add(item, _ALL_SCOPES, token_id=f"tok-{idx}")
                elif isinstance(item, dict) and item.get("token"):
                    _add(
                        str(item["token"]),
                        _parse_scopes(item.get("scopes")),
                        token_id=str(item.get("id") or f"tok-{idx}"),
                        expires_ts=_parse_iso_expiry(item.get("expires_at")),
                    )
        elif isinstance(parsed_obj, dict):
            if "tokens" in parsed_obj and isinstance(parsed_obj["tokens"], list):
                for idx, item in enumerate(parsed_obj["tokens"]):
                    if isinstance(item, dict) and item.get("token"):
                        _add(
                            str(item["token"]),
                            _parse_scopes(item.get("scopes")),
                            token_id=str(item.get("id") or f"tok-{idx}"),
                            expires_ts=_parse_iso_expiry(item.get("expires_at")),
                        )
            else:
                for k, v in parsed_obj.items():
                    if isinstance(v, dict):
                        _add(
                            str(k),
                            _parse_scopes(v.get("scopes")),
                            token_id=str(v.get("id") or ""),
                            expires_ts=_parse_iso_expiry(v.get("expires_at")),
                        )
                    else:
                        _add(str(k), _parse_scopes(v))
        elif isinstance(parsed_obj, str):
            # Comma-separated shorthand: `tokA:read+llm,tokB:admin` or `tokA,tokB`
            for idx, chunk in enumerate(parsed_obj.split(",")):
                part = chunk.strip()
                if not part:
                    continue
                if ":" in part:
                    tok_val, scope_val = part.rsplit(":", 1)
                    cand_scopes = [p.strip().lower() for p in re.split(r"[+\s]+", scope_val) if p.strip()]
                    if cand_scopes and all(c in _VALID_SCOPES for c in cand_scopes):
                        _add(tok_val, frozenset(cand_scopes), token_id=f"tok-{idx}")
                        continue
                _add(part, _ALL_SCOPES, token_id=f"tok-{idx}")

    return entries


def _required_scope(method: str, norm_path: str) -> Optional[str]:
    """Return required auth scope (`read`|`write`|`llm`|`admin`) or None if unauthenticated."""
    m = method.upper()
    if m == "OPTIONS":
        return None
    if norm_path in ("/healthz", "/readyz"):
        return None
    if norm_path == "/.well-known/oauth-protected-resource" or norm_path.startswith(
        "/.well-known/oauth-protected-resource/"
    ):
        return None

    protected = (
        norm_path == "/metrics"
        or norm_path == "/api"
        or norm_path.startswith("/api/")
        or norm_path == "/v1"
        or norm_path.startswith("/v1/")
    )
    if not protected:
        return None

    if norm_path in _ADMIN_PATHS:
        return "admin"

    if norm_path in _LLM_PATHS:
        return "llm"

    if m in ("POST", "PUT", "PATCH", "DELETE"):
        if (
            norm_path == "/api/v1/docs"
            or norm_path.startswith("/api/v1/docs/")
            or norm_path == "/api/v1/engagements"
            or norm_path.startswith("/api/v1/engagements/")
        ):
            return "write"
        if m == "DELETE" and norm_path.startswith("/api/v1/agent/sessions/"):
            return "write"

    return "read"


def _extract_bearer_or_apikey_bytes(headers: Sequence[Tuple[bytes, bytes]]) -> Optional[bytes]:
    """Extract token as raw bytes (UTF-8 safe for hmac.compare_digest; never raises on non-ASCII)."""
    auth_val: Optional[bytes] = None
    x_key_val: Optional[bytes] = None
    for k, v in headers:
        kl = k.lower()
        if kl == b"authorization":
            auth_val = v
        elif kl == b"x-api-key":
            x_key_val = v
    if auth_val is not None:
        stripped = auth_val.strip()
        if len(stripped) >= 7 and stripped[:7].lower() == b"bearer ":
            tok = stripped[7:].strip()
            if tok:
                return tok
    if x_key_val is not None:
        tok = x_key_val.strip()
        if tok:
            return tok
    return None


def _base_url_from_scope(scope: Dict[str, Any], public_url: Optional[str]) -> str:
    if public_url:
        return public_url.rstrip("/")
    scheme = scope.get("scheme") or "http"
    server = scope.get("server")
    if server and len(server) >= 2:
        host, port = server[0], server[1]
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            return f"{scheme}://{host}"
        return f"{scheme}://{host}:{port}"
    return "http://127.0.0.1:8787"


class _SecurityHeadersMiddleware:
    """Pure ASGI security headers middleware (zero StreamingResponse/receive wrapping)."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def _send_with_headers(message: Dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers") or [])
                present = {k.lower() for k, _ in headers}
                for hk, hv in _SECURITY_HEADERS:
                    if hk not in present:
                        headers.append((hk, hv))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, _send_with_headers)


class _ObservabilityMiddleware:
    """Pure ASGI X-Request-Id propagation, structured request logging, and Prometheus timing."""

    def __init__(self, app: Any, metrics: _MetricsRegistry) -> None:
        self.app = app
        self.metrics = metrics
        self.logger = logging.getLogger("boresight.http")

    async def __call__(self, scope: Dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        incoming_rid = ""
        for k, v in scope.get("headers") or ():
            if k.lower() == b"x-request-id":
                cand = v.decode("latin-1").strip()
                if _SAFE_REQUEST_ID_RE.match(cand):
                    incoming_rid = cand
                break
        req_id = incoming_rid or f"req_{secrets.token_hex(8)}"
        token = _REQUEST_ID_VAR.set(req_id)
        scope.setdefault("state", {})["request_id"] = req_id

        method = str(scope.get("method") or "GET").upper()
        norm_path = normalize_request_path(str(scope.get("path") or "/"))
        pg = _path_group(norm_path)
        client = scope.get("client")
        client_ip = str(client[0]) if client else "unknown"
        status_code = 500
        t0 = time.perf_counter()

        async def _send_obs(message: Dict[str, Any]) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 200))
                headers = list(message.get("headers") or [])
                present = {k.lower() for k, _ in headers}
                if b"x-request-id" not in present:
                    headers.append((b"x-request-id", req_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        self.metrics.inc_inflight(1)
        try:
            await self.app(scope, receive, _send_obs)
        finally:
            dur_s = max(0.0, time.perf_counter() - t0)
            self.metrics.inc_inflight(-1)
            if norm_path != "/metrics":
                self.metrics.record_http(method, pg, status_code, dur_s)
            lvl = logging.WARNING if status_code >= 400 else logging.INFO
            self.logger.log(
                lvl,
                f"{method} {norm_path} -> {status_code}",
                extra={
                    "request_id": req_id,
                    "structured": {
                        "method": method,
                        "path": norm_path,
                        "status": status_code,
                        "duration_ms": round(dur_s * 1000.0, 2),
                        "client": client_ip,
                    },
                },
            )
            _REQUEST_ID_VAR.reset(token)


class _BearerAuthMiddleware:
    """Pure ASGI Bearer / x-api-key scoped multi-token auth middleware.

    Registered INSIDE CORSMiddleware so 401/403 error responses preserve CORS headers,
    compares raw UTF-8 bytes in hmac.compare_digest (zero non-ASCII TypeError crashes),
    normalizes paths before matching, emits RFC 6750/9728 WWW-Authenticate headers,
    and formats 401/403 bodies for the target protocol (Anthropic/OpenAI/Ollama/MCP/REST).
    """

    def __init__(
        self,
        app: Any,
        tokens: Sequence[_TokenEntry],
        *,
        public_url: Optional[str] = None,
        metrics: Optional[_MetricsRegistry] = None,
    ) -> None:
        self.app = app
        self.tokens = list(tokens)
        self.public_url = public_url
        self.metrics = metrics

    def _match_token(self, presented: bytes) -> Tuple[Optional[_TokenEntry], bool]:
        """Constant-time scan across all configured tokens. Returns (entry_if_active, matched_but_expired)."""
        now = time.time()
        matched_active: Optional[_TokenEntry] = None
        matched_expired = False
        for entry in self.tokens:
            if hmac.compare_digest(presented, entry.token_bytes):
                if entry.expires_ts is not None and now >= entry.expires_ts:
                    matched_expired = True
                elif matched_active is None:
                    matched_active = entry
        return matched_active, matched_expired

    async def __call__(self, scope: Dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method") or "GET").upper()
        norm_path = normalize_request_path(str(scope.get("path") or "/"))
        req_scope = _required_scope(method, norm_path)
        if req_scope is None:
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_ip = str(client[0]) if client else "unknown"
        base_url = _base_url_from_scope(scope, self.public_url)
        meta_url = f"{base_url}/.well-known/oauth-protected-resource"

        presented = _extract_bearer_or_apikey_bytes(scope.get("headers") or ())
        if not presented:
            if self.metrics:
                self.metrics.inc_auth_rejection("missing_token")
            log_audit_event("auth_rejected", reason="missing_token", method=method, path=norm_path, client=client_ip)
            resp = format_protocol_error(
                norm_path,
                401,
                "Missing Bearer token or x-api-key header.",
                headers={"WWW-Authenticate": f'Bearer realm="boresight", resource_metadata="{meta_url}"'},
            )
            await resp(scope, receive, send)
            return

        entry, is_expired = self._match_token(presented)
        if entry is None:
            reason = "expired_token" if is_expired else "invalid_token"
            if self.metrics:
                self.metrics.inc_auth_rejection(reason)
            log_audit_event("auth_rejected", reason=reason, method=method, path=norm_path, client=client_ip)
            msg = "Expired API token." if is_expired else "Invalid API token."
            resp = format_protocol_error(
                norm_path,
                403,
                msg,
                headers={"WWW-Authenticate": f'Bearer realm="boresight", error="invalid_token", resource_metadata="{meta_url}"'},
            )
            await resp(scope, receive, send)
            return

        if "admin" not in entry.scopes and req_scope not in entry.scopes:
            if self.metrics:
                self.metrics.inc_auth_rejection("insufficient_scope")
            log_audit_event(
                "auth_rejected",
                reason="insufficient_scope",
                method=method,
                path=norm_path,
                client=client_ip,
                token_id=entry.token_id,
                required_scope=req_scope,
            )
            resp = format_protocol_error(
                norm_path,
                403,
                f"API token lacks required '{req_scope}' scope.",
                headers={
                    "WWW-Authenticate": (
                        f'Bearer realm="boresight", error="insufficient_scope", '
                        f'scope="{req_scope}", resource_metadata="{meta_url}"'
                    )
                },
            )
            await resp(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        state["auth_token_id"] = entry.token_id
        state["auth_scopes"] = entry.scopes
        await self.app(scope, receive, send)


class _BodyTooLargeError(Exception):
    """Internal control-flow signal raised by _BodyLimitMiddleware when streamed bytes exceed cap."""


def _body_limit_for_path(norm_path: str) -> Optional[int]:
    if norm_path == "/api/mcp" or norm_path.startswith("/api/mcp/"):
        return _BODY_LIMIT_MCP
    if (
        norm_path == "/api/v1/enrich"
        or norm_path.startswith("/api/v1/enrich/")
        or norm_path in ("/api/v1/boresight_enrich_findings", "/api/v1/enrich_findings", "/api/v1/hexbrain_enrich_findings")
    ):
        return _BODY_LIMIT_ENRICH
    if norm_path.startswith("/api/") or norm_path.startswith("/v1/"):
        return _BODY_LIMIT_DEFAULT
    return None


class _BodyLimitMiddleware:
    """Pure ASGI streaming request body size cap enforced on Content-Length AND chunked receive()."""

    def __init__(self, app: Any, metrics: Optional[_MetricsRegistry] = None) -> None:
        self.app = app
        self.metrics = metrics

    async def __call__(self, scope: Dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method") or "GET").upper()
        if method not in ("POST", "PUT", "PATCH"):
            await self.app(scope, receive, send)
            return

        norm_path = normalize_request_path(str(scope.get("path") or "/"))
        limit = _body_limit_for_path(norm_path)
        if limit is None:
            await self.app(scope, receive, send)
            return

        # Fast reject on declared Content-Length before touching receive()
        for k, v in scope.get("headers") or ():
            if k.lower() == b"content-length":
                try:
                    cl = int(v.decode("ascii").strip())
                except ValueError:
                    cl = -1
                if cl > limit:
                    if self.metrics:
                        self.metrics.inc_body_rejection(_path_group(norm_path))
                    log_audit_event("body_limit_exceeded", path=norm_path, declared_bytes=cl, limit_bytes=limit)
                    resp = format_protocol_error(
                        norm_path,
                        413,
                        f"Request body exceeds maximum limit of {limit:,} bytes.",
                    )
                    await resp(scope, receive, send)
                    return
                break

        seen_bytes = 0
        exceeded = False
        response_started = False

        async def _limited_receive() -> Dict[str, Any]:
            nonlocal seen_bytes, exceeded
            msg = await receive()
            if msg.get("type") == "http.request":
                chunk = msg.get("body") or b""
                seen_bytes += len(chunk)
                if seen_bytes > limit:
                    exceeded = True
                    raise _BodyTooLargeError()
            return msg

        async def _tracking_send(message: Dict[str, Any]) -> None:
            nonlocal response_started
            if exceeded:
                # Suppress any 400/500 synthesized if FastAPI's body parser caught _BodyTooLargeError
                return
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, _limited_receive, _tracking_send)
        except _BodyTooLargeError:
            exceeded = True

        if exceeded:
            if self.metrics:
                self.metrics.inc_body_rejection(_path_group(norm_path))
            log_audit_event("body_limit_exceeded", path=norm_path, streamed_bytes=seen_bytes, limit_bytes=limit)
            if not response_started:
                resp = format_protocol_error(
                    norm_path,
                    413,
                    f"Request body exceeds maximum limit of {limit:,} bytes.",
                )
                await resp(scope, receive, send)


class _RateLimitMiddleware:
    """Configurable pure ASGI token-bucket rate limiter returning protocol-scoped 429 + Retry-After."""

    def __init__(
        self,
        app: Any,
        rpm: int,
        *,
        burst: Optional[int] = None,
        metrics: Optional[_MetricsRegistry] = None,
    ) -> None:
        self.app = app
        self.rpm = max(1, int(rpm))
        self.rate_per_sec = self.rpm / 60.0
        self.capacity = float(max(1, int(burst))) if burst is not None else float(self.rpm)
        self.metrics = metrics
        self._lock = threading.Lock()
        self._buckets: "OrderedDict[str, Tuple[float, float]]" = OrderedDict()
        self._max_buckets = 4096

    def _consume(self, bucket_key: str) -> Tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            entry = self._buckets.get(bucket_key)
            if entry is None:
                tokens = self.capacity
                last_t = now
            else:
                tokens, last_t = entry
                elapsed = max(0.0, now - last_t)
                tokens = min(self.capacity, tokens + elapsed * self.rate_per_sec)
                last_t = now
            if tokens >= 1.0:
                tokens -= 1.0
                self._buckets[bucket_key] = (tokens, last_t)
                self._buckets.move_to_end(bucket_key)
                if len(self._buckets) > self._max_buckets:
                    self._buckets.popitem(last=False)
                return True, 0
            retry_after = max(1, int(math.ceil((1.0 - tokens) / max(self.rate_per_sec, 1e-6))))
            self._buckets[bucket_key] = (tokens, last_t)
            self._buckets.move_to_end(bucket_key)
            return False, retry_after

    async def __call__(self, scope: Dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method") or "GET").upper()
        norm_path = normalize_request_path(str(scope.get("path") or "/"))
        if method == "OPTIONS" or norm_path in ("/healthz", "/readyz", "/metrics"):
            await self.app(scope, receive, send)
            return
        if not (norm_path.startswith("/api/") or norm_path.startswith("/v1/")):
            await self.app(scope, receive, send)
            return

        state = scope.get("state") or {}
        tok_id = state.get("auth_token_id")
        if tok_id:
            client_id = f"tok:{tok_id}"
        else:
            client = scope.get("client")
            client_id = f"ip:{client[0] if client else 'unknown'}"
        tier = "llm" if norm_path in _LLM_PATHS else "api"
        allowed, retry_after = self._consume(f"{client_id}:{tier}")
        if not allowed:
            pg = _path_group(norm_path)
            if self.metrics:
                self.metrics.inc_rate_rejection(pg)
            log_audit_event(
                "rate_limited",
                method=method,
                path=norm_path,
                client=client_id,
                retry_after=retry_after,
            )
            resp = format_protocol_error(
                norm_path,
                429,
                f"Rate limit exceeded ({self.rpm} requests/minute). Retry after {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )
            await resp(scope, receive, send)
            return

        await self.app(scope, receive, send)


# ---------------------------------------------------------------------------
# Self-Hosted Zero-CDN Offline API Reference Page (`/api/docs`)
# ---------------------------------------------------------------------------


def _render_offline_docs_html() -> str:
    """Render a strict zero-CDN, zero-inline-JS, _OFFLINE_CSP-compliant API documentation page."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{APP_NAME} v{__version__} - Offline API Reference</title>
<style>
  :root {{
    color-scheme: dark;
    --bg: #0c0e11;
    --panel: #14181f;
    --line: #252c38;
    --ink: #e8ecf2;
    --muted: #98a2b3;
    --accent: #ff622e;
    --local: #34d399;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 32px 24px 56px;
    background: var(--bg);
    color: var(--ink);
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif;
    line-height: 1.55;
  }}
  main {{ max-width: 960px; margin: 0 auto; }}
  h1 {{ margin: 0 0 8px; font-size: 1.7rem; letter-spacing: -0.02em; }}
  h2 {{ margin: 28px 0 10px; font-size: 1.05rem; color: var(--accent); text-transform: uppercase; letter-spacing: 0.08em; }}
  p {{ margin: 0 0 14px; color: var(--muted); }}
  .pill {{
    display: inline-block;
    padding: 2px 9px;
    border: 1px solid var(--line);
    border-radius: 999px;
    font-size: 0.78rem;
    color: var(--local);
    margin-right: 8px;
  }}
  .links {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 18px 0 24px; }}
  .links a {{
    color: var(--ink);
    background: var(--panel);
    border: 1px solid var(--line);
    padding: 8px 14px;
    border-radius: 6px;
    text-decoration: none;
    font-size: 0.88rem;
  }}
  .links a:hover {{ border-color: var(--accent); }}
  table {{ width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: 6px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--line); font-size: 0.88rem; vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; }}
  tr:last-child td {{ border-bottom: 0; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; color: var(--ink); }}
</style>
</head>
<body>
<main>
  <div>
    <span class="pill">100% OFFLINE</span>
    <span class="pill">ZERO CDN</span>
    <span class="pill">v{__version__}</span>
  </div>
  <h1>{APP_NAME} Offline API Reference</h1>
  <p>{TAGLINE}. This documentation page loads zero external stylesheets, scripts, or fonts.</p>

  <div class="links">
    <a href="/">Open Command Deck UI</a>
    <a href="/api/openapi.json">Full OpenAPI 3.1 JSON</a>
    <a href="/api/v1/openapi.json">Tools OpenAPI 3.1 JSON</a>
    <a href="/healthz">Liveness (/healthz)</a>
    <a href="/readyz">Readiness (/readyz)</a>
    <a href="/metrics">Prometheus Metrics (/metrics)</a>
  </div>

  <h2>Core REST v1 &amp; Operator Workflows</h2>
  <table>
    <thead><tr><th>Method &amp; Path</th><th>Description</th></tr></thead>
    <tbody>
      <tr><td><code>POST /api/v1/semantic_search</code></td><td>Hybrid Int8 dense + FTS5 BM25 RRF search across reports, sections, techniques, CVEs, and custom docs.</td></tr>
      <tr><td><code>POST /api/v1/hunt</code></td><td>Synthesize a 1-shot offline Target Attack Dossier for a program or product.</td></tr>
      <tr><td><code>POST /api/v1/enrich</code></td><td>Enrich Nuclei JSONL, Burp XML, SARIF 2.1.0, Nmap XML, CycloneDX/SPDX SBOMs offline (10 MiB cap, XXE hardened).</td></tr>
      <tr><td><code>POST /api/v1/enrich/diff</code></td><td>Diff baseline vs current scan payloads into New, Escalated, Persisting, and Fixed buckets.</td></tr>
      <tr><td><code>POST /api/v1/triage</code></td><td>Pre-submission duplicate/informative risk triage and multi-platform finding drafts (LLM or deterministic mode).</td></tr>
      <tr><td><code>POST /api/v1/ask</code> &amp; <code>/api/v1/agent/run</code></td><td>Grounded local ASMIE v0.4.0 Q&amp;A and multi-step ReAct agent with SSE streaming and HMAC-SHA256 receipts.</td></tr>
      <tr><td><code>GET|POST|DELETE /api/v1/docs</code></td><td>Private researcher Markdown notes indexed with FTS5 and immediate Int8 embeddings.</td></tr>
      <tr><td><code>GET|POST|DELETE /api/v1/engagements</code></td><td>Engagement workspace CRUD and pinned artifact storage (respects read-only mode).</td></tr>
      <tr><td><code>GET /api/v1/receipts/verify</code></td><td>Verify hash-chained HMAC-SHA256 tool execution receipt integrity.</td></tr>
      <tr><td><code>GET /api/v1/system/{{health,doctor,verify-pack,models}}</code></td><td>Runtime diagnostics, offline doctor checks, portable pack SHA-256 verification, and installed model status.</td></tr>
      <tr><td><code>GET|POST /api/v1/{{tool}}</code></td><td>Invoke any of the 16 canonical Boresight tools directly over JSON REST.</td></tr>
    </tbody>
  </table>

  <h2>Agent &amp; IDE Protocols</h2>
  <table>
    <thead><tr><th>Protocol &amp; Endpoint</th><th>Description</th></tr></thead>
    <tbody>
      <tr><td><code>POST|DELETE /api/mcp</code></td><td>MCP Streamable HTTP (2025-06-18 / 2025-11-25): 16 tools with outputSchema, 5 resources, prompts, completions, SSE progress, and session lifecycle.</td></tr>
      <tr><td><code>POST /v1/chat/completions</code> &amp; <code>/v1/embeddings</code></td><td>OpenAI-compatible chat (streaming tool calls, response_format, usage) and ONNX INT8 embeddings (float/base64).</td></tr>
      <tr><td><code>POST /v1/messages</code> &amp; <code>/v1/messages/count_tokens</code></td><td>Anthropic Messages API compatibility with streaming tool_use, ASPX cache telemetry, and grounded citations.</td></tr>
      <tr><td><code>POST /api/{{chat,generate,embed,embeddings,show}}</code></td><td>Ollama-compatible NDJSON chat/generate/tool-calls and embeddings plus <code>GET /api/tags</code>, <code>/api/ps</code>, <code>/api/version</code>.</td></tr>
      <tr><td><code>GET /api/{{semantic-map,program-matrix,cve-matrix,graph,chains}}</code></td><td>5-Lens Optical Command Deck datasets and lightweight <code>GET /api/program/{{handle}}</code> lookup.</td></tr>
    </tbody>
  </table>
</main>
</body>
</html>
"""


def _parse_bool_env(val: Optional[str], default: bool) -> bool:
    if val is None or not val.strip():
        return default
    return val.strip().lower() not in ("0", "false", "no", "off")


def _parse_int_env(val: Optional[str], default: int) -> int:
    if val is None or not val.strip():
        return default
    try:
        return int(val.strip())
    except ValueError:
        return default


# ---------------------------------------------------------------------------
# FastAPI Application Factory
# ---------------------------------------------------------------------------


def create_app(
    settings: Optional[BoresightSettings] = None,
    *,
    db_path: Optional[str | Path] = None,
    readonly: bool = False,
) -> FastAPI:
    cfg = settings or (BoresightSettings.from_env(db_path=db_path) if db_path is not None else get_settings())
    configure_logging(getattr(cfg, "log_format", None))

    effective_readonly = bool(readonly or getattr(cfg, "readonly", False))
    db = Database(cfg.db_path, readonly=effective_readonly, settings=cfg)
    search_engine = HybridSearchEngine(db, embedder_dir=cfg.embedder_dir, settings=cfg)
    subdomains = SubdomainStore(db)
    tools = ToolRuntime(db, search_engine, subdomains)
    llm = AsmieRuntime(cfg)
    read_executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="boresight-read")
    metrics = _MetricsRegistry()

    tokens = _load_api_tokens(cfg)
    auth_enabled = len(tokens) > 0

    metrics_env = os.environ.get("BORESIGHT_METRICS")
    metrics_cfg = getattr(cfg, "metrics_enabled", None)
    if metrics_env is not None and metrics_env.strip():
        metrics_enabled = _parse_bool_env(metrics_env, True)
    elif metrics_cfg is not None:
        metrics_enabled = bool(metrics_cfg)
    else:
        metrics_enabled = True

    rpm_cfg = int(getattr(cfg, "rate_limit_rpm", 0) or 0)
    rate_limit_rpm = rpm_cfg if rpm_cfg > 0 else _parse_int_env(os.environ.get("BORESIGHT_RATE_LIMIT_RPM"), 0)

    burst_env = os.environ.get("BORESIGHT_RATE_LIMIT_BURST")
    rate_limit_burst = _parse_int_env(burst_env, 0) if burst_env else None
    if rate_limit_burst is not None and rate_limit_burst <= 0:
        rate_limit_burst = None

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        _app.state.shutting_down = False
        ex = getattr(_app.state, "read_executor", None)
        if ex is None or getattr(ex, "_shutdown", False):
            _app.state.read_executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="boresight-read")
        try:
            yield
        finally:
            _app.state.shutting_down = True
            try:
                llm.close()
            except Exception:
                pass
            # Clean WAL checkpoint before closing writable SQLite handles
            if not db.readonly:
                try:
                    db.conn().execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except Exception:
                    pass
            if getattr(db, "has_state_db", False) and not getattr(db, "state_readonly", False):
                try:
                    state_conn_fn = getattr(db, "state_conn", None)
                    if callable(state_conn_fn):
                        state_conn_fn().execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except Exception:
                    pass
            try:
                db.close()
            except Exception:
                pass
            try:
                cur_ex = getattr(_app.state, "read_executor", None)
                if cur_ex is not None:
                    cur_ex.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass

    app = FastAPI(
        title=APP_NAME,
        description=TAGLINE,
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=_lifespan,
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.search_engine = search_engine
    app.state.subdomains = subdomains
    app.state.tools = tools
    app.state.llm = llm
    app.state.read_executor = read_executor
    app.state.metrics = metrics
    app.state.auth_enabled = auth_enabled
    app.state.metrics_enabled = metrics_enabled
    app.state.shutting_down = False
    app.state.started_at = time.time()

    # Protocol-scoped FastAPI exception handlers (HTTPException & RequestValidationError)
    @app.exception_handler(StarletteHTTPException)
    async def _http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        detail = exc.detail
        msg = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False, default=str)
        hdrs = dict(exc.headers) if exc.headers else None
        return format_protocol_error(
            request.url.path,
            int(exc.status_code),
            msg,
            detail=detail,
            headers=hdrs,
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        errs = jsonable_encoder(exc.errors())
        first_param: Optional[str] = None
        if errs:
            loc = errs[0].get("loc") or ()
            first_param = ".".join(str(x) for x in loc if x != "body") or None
            first_msg = str(errs[0].get("msg") or "Validation error")
            summary = f"{first_param}: {first_msg}" if first_param else first_msg
        else:
            summary = "Request validation error."
        return format_protocol_error(
            request.url.path,
            422,
            summary,
            detail=errs,
            param=first_param,
            is_validation=True,
        )

    # Middleware stack (add_middleware wraps inside-out; last added is outermost):
    # Inner -> Outer: RateLimit -> BodyLimit -> BearerAuth -> CORS -> Observability -> SecurityHeaders
    if rate_limit_rpm > 0:
        app.add_middleware(
            _RateLimitMiddleware,
            rpm=rate_limit_rpm,
            burst=rate_limit_burst,
            metrics=metrics,
        )
    app.add_middleware(_BodyLimitMiddleware, metrics=metrics)
    if auth_enabled:
        app.add_middleware(
            _BearerAuthMiddleware,
            tokens=tokens,
            public_url=cfg.public_url,
            metrics=metrics,
        )

    # Localhost dev CORS + user-configured origins (wraps Auth/Body/RateLimit so 401/403/413/429 keep CORS headers)
    cors_origins = list(
        dict.fromkeys(
            [
                "http://127.0.0.1:5173",
                "http://localhost:5173",
                "http://127.0.0.1:8787",
                "http://localhost:8787",
                *cfg.allowed_origins,
            ]
        )
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
        expose_headers=["Mcp-Session-Id", "MCP-Protocol-Version", "X-Request-Id", "Retry-After"],
    )
    app.add_middleware(_ObservabilityMiddleware, metrics=metrics)
    app.add_middleware(_SecurityHeadersMiddleware)

    # ---- Minimal Unauthenticated Health / Readiness Probes ----
    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> JSONResponse:
        return JSONResponse(
            {"status": "alive", "product": APP_NAME, "version": __version__},
            status_code=200,
        )

    @app.get("/readyz", include_in_schema=False)
    async def readyz(request: Request) -> JSONResponse:
        if getattr(request.app.state, "shutting_down", False):
            return JSONResponse(
                {"status": "not_ready", "sqlite_ok": False, "shutting_down": True},
                status_code=503,
            )

        def _probe_sqlite() -> bool:
            try:
                row = db.fetchone("SELECT 1 AS ok")
                return bool(row and int(row[0]) == 1)
            except Exception:
                return False

        loop = asyncio.get_running_loop()
        sqlite_ok = await loop.run_in_executor(getattr(request.app.state, "read_executor", None), _probe_sqlite)
        if not sqlite_ok:
            return JSONResponse(
                {"status": "not_ready", "sqlite_ok": False, "shutting_down": False},
                status_code=503,
            )
        return JSONResponse(
            {
                "status": "ready",
                "sqlite_ok": True,
                "embedder_ready": bool(search_engine.embedder.available),
                "shutting_down": False,
            },
            status_code=200,
        )

    # ---- RFC 9728 OAuth Protected Resource Metadata (when auth enabled) ----
    @app.get("/.well-known/oauth-protected-resource", include_in_schema=False)
    @app.get("/.well-known/oauth-protected-resource/{subpath:path}", include_in_schema=False)
    async def oauth_protected_resource(request: Request, subpath: str = "") -> Response:
        if not auth_enabled:
            return JSONResponse({"error": "Authentication is not enabled on this instance."}, status_code=404)
        base = (cfg.public_url or str(request.base_url)).rstrip("/")
        resource_url = f"{base}/{subpath.lstrip('/')}" if subpath else base
        return JSONResponse(
            {
                "resource": resource_url,
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["read", "write", "llm", "admin"],
                "resource_documentation": f"{base}/api/docs",
                "mcp_endpoint": f"{base}/api/mcp",
            }
        )

    # ---- Self-Hosted Zero-CDN Offline API Docs (`/api/docs`) ----
    _docs_html = _render_offline_docs_html()

    @app.get("/api/docs", include_in_schema=False)
    async def offline_api_docs() -> HTMLResponse:
        return HTMLResponse(content=_docs_html, status_code=200)

    # ---- Zero-Egress Prometheus Metrics (`/metrics`) ----
    @app.get("/metrics", include_in_schema=False)
    async def prometheus_metrics(request: Request) -> Response:
        if not metrics_enabled:
            return JSONResponse({"error": "Metrics endpoint is disabled."}, status_code=404)
        loop = asyncio.get_running_loop()
        body = await loop.run_in_executor(getattr(request.app.state, "read_executor", None), metrics.render, request.app)
        return PlainTextResponse(body, media_type="text/plain; version=0.0.4; charset=utf-8")

    # ---- API Routers ----
    app.include_router(build_mcp_router())
    app.include_router(build_openai_router())
    app.include_router(build_anthropic_router())
    app.include_router(build_ollama_router())
    app.include_router(build_v1_router())
    app.include_router(build_atlas_router())

    # 100% offline SPA static serving from frontend/dist/ with client-side route fallback
    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str) -> Response:
        if full_path.startswith(("api/", "v1/", "logos/", ".well-known/")) or full_path in (
            "api",
            "v1",
            "logos",
            "metrics",
            ".well-known",
        ):
            return JSONResponse({"error": "Not found.", "detail": "Not found."}, status_code=404)
        dist_dir = cfg.frontend_dist_dir
        if not dist_dir or not dist_dir.exists():
            return JSONResponse(
                {
                    "product": APP_NAME,
                    "version": __version__,
                    "tagline": TAGLINE,
                    "offline": cfg.offline,
                    "spa_built": False,
                    "endpoints": {
                        "healthz": "/healthz",
                        "readyz": "/readyz",
                        "health": "/api/v1/system/health",
                        "docs": "/api/docs",
                        "openapi": "/api/openapi.json",
                        "tools_openapi": "/api/v1/openapi.json",
                        "ingest_status": "/api/v1/ingest/status",
                        "mcp": "/api/mcp",
                        "hunt": "/api/v1/hunt",
                        "enrich": "/api/v1/enrich",
                        "enrich_diff": "/api/v1/enrich/diff",
                        "engagements": "/api/v1/engagements",
                        "receipts_verify": "/api/v1/receipts/verify",
                        "openai_models": "/v1/models",
                        "anthropic_messages": "/v1/messages",
                        "anthropic_count_tokens": "/v1/messages/count_tokens",
                        "ollama_tags": "/api/tags",
                        "semantic_map": "/api/semantic-map",
                        "program_matrix": "/api/program-matrix",
                        "cve_matrix": "/api/cve-matrix",
                        "graph": "/api/graph",
                    },
                }
            )
        dist_resolved = dist_dir.resolve()
        if full_path:
            candidate = (dist_resolved / full_path).resolve()
            try:
                candidate.relative_to(dist_resolved)
                if candidate.is_file():
                    return FileResponse(str(candidate))
            except ValueError:
                return JSONResponse({"error": "Invalid path.", "detail": "Invalid path."}, status_code=400)
        index_html = dist_resolved / "index.html"
        if index_html.is_file():
            return FileResponse(str(index_html))
        return JSONResponse({"error": "Frontend index.html not found.", "detail": "Frontend index.html not found."}, status_code=404)

    return app


def __getattr__(name: str) -> Any:
    if name == "app":
        return create_app()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
