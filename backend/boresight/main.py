"""FastAPI application factory, pure ASGI security/auth/body-limit/rate-limit/observability middleware,
protocol-scoped error handling, zero-CDN offline /api/docs, isolated probes (/healthz, /readyz),
bounded Prometheus /metrics, W3C traceparent propagation, BORESIGHT_AUDIT_SINK, real ASMIE
Linux kernel sandbox activation, and offline SPA mount."""

from __future__ import annotations

import asyncio
import contextvars
import hmac
import ipaddress
import json
import logging
import math
import os
import posixpath
import re
import secrets
import socket
import sys
import threading
import time
from collections import OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

from fastapi import FastAPI, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import APP_NAME, TAGLINE, __version__
from .api.anthropic_compat import build_anthropic_router
from .api.atlas import build_atlas_router
from .api.mcp import _McpSessionStore, allow_localhost_dev_origins, build_mcp_router
from .api.ollama_compat import build_ollama_router
from .api.openai_compat import build_openai_router
from .api.v1 import build_v1_router
from .config import ApiTokenEntry, BoresightSettings, get_settings, load_api_tokens_strict
from .core.db import Database
from .core.subdomains import SubdomainStore
from .core.tools import ToolRuntime
from .engine.asmie_runtime import AsmieRuntime, decode_sandbox_layers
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
_TRACEPARENT_RE = re.compile(r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_REQUEST_ID_VAR: contextvars.ContextVar[str] = contextvars.ContextVar("boresight_request_id", default="")
_TRACE_ID_VAR: contextvars.ContextVar[str] = contextvars.ContextVar("boresight_trace_id", default="")
_SPAN_ID_VAR: contextvars.ContextVar[str] = contextvars.ContextVar("boresight_span_id", default="")

_BODY_LIMIT_MCP = 64 * 1024  # 64 KiB
_BODY_LIMIT_ENRICH = 10 * 1024 * 1024  # 10 MiB
_BODY_LIMIT_DEFAULT = 1 * 1024 * 1024  # 1 MiB
_MAX_METRIC_KEYS = 256
_AUDIT_ROTATE_BYTES = 50 * 1024 * 1024  # 50 MiB JSONL rotation cap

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
        "/api/v1/ingest/status",
        "/api/v1/receipts/verify",
        "/api/v1/receipts/rotate",
    }
)

_PRIVATE_TOOL_PATHS: FrozenSet[str] = frozenset(
    {
        "/api/v1/boresight_search_custom_docs",
        "/api/v1/search_custom_docs",
        "/api/v1/hexbrain_search_custom_docs",
    }
)

_KNOWN_STATIC_METRIC_PATHS: FrozenSet[str] = frozenset(
    {
        "/healthz",
        "/readyz",
        "/metrics",
        "/api/docs",
        "/api/openapi.json",
        "/api/v1/openapi.json",
        "/api/mcp",
        "/v1/models",
        "/v1/chat/completions",
        "/v1/embeddings",
        "/v1/messages",
        "/v1/messages/count_tokens",
        "/api/chat",
        "/api/generate",
        "/api/embed",
        "/api/embeddings",
        "/api/show",
        "/api/tags",
        "/api/ps",
        "/api/version",
        "/api/v1/ask",
        "/api/v1/agent/run",
        "/api/v1/triage",
        "/api/v1/hunt",
        "/api/v1/enrich",
        "/api/v1/enrich/diff",
        "/api/v1/semantic_search",
        "/api/v1/system/health",
        "/api/v1/system/doctor",
        "/api/v1/system/verify-pack",
        "/api/v1/system/models",
        "/api/v1/ingest/status",
        "/api/v1/receipts",
        "/api/v1/receipts/verify",
        "/api/v1/receipts/rotate",
        "/api/v1/docs",
        "/api/v1/engagements",
        "/api/v1/agent/sessions",
        "/api/semantic-map",
        "/api/program-matrix",
        "/api/cve-matrix",
        "/api/graph",
        "/api/chains",
        "/api/reports",
        "/api/bypasses",
        "/api/payloads",
        "/api/cves",
        "/api/subdomains",
        "/api/subdomains/download",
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

IpNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


# ---------------------------------------------------------------------------
# Structured Logging (`BORESIGHT_LOG_FORMAT=json|text`), W3C traceparent & Audit Sink
# ---------------------------------------------------------------------------


def _parse_or_create_traceparent(raw_header: Optional[str]) -> Tuple[str, str, str]:
    """Parse W3C traceparent header or start a fresh trace, returning (trace_id, span_id, out_header)."""
    if raw_header:
        m = _TRACEPARENT_RE.match(raw_header.strip().lower())
        if m:
            ver, tid, pid, flags = m.groups()
            if ver != "ff" and tid != ("0" * 32) and pid != ("0" * 16):
                new_span = secrets.token_hex(8)
                return tid, new_span, f"00-{tid}-{new_span}-{flags}"
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    return trace_id, span_id, f"00-{trace_id}-{span_id}-01"


class _JsonLogFormatter(logging.Formatter):
    """Single-line stdlib JSON log formatter embedding request_id, trace_id, and span_id."""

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
        tid = getattr(record, "trace_id", None) or _TRACE_ID_VAR.get("")
        if tid:
            payload["trace_id"] = tid
        sid = getattr(record, "span_id", None) or _SPAN_ID_VAR.get("")
        if sid:
            payload["span_id"] = sid
        extra = getattr(record, "structured", None)
        if isinstance(extra, dict):
            for k, v in extra.items():
                if k not in payload and v is not None:
                    payload[k] = v
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


class _TextLogFormatter(logging.Formatter):
    """Compact key=value text formatter embedding request_id and trace_id."""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rid = getattr(record, "request_id", None) or _REQUEST_ID_VAR.get("")
        tid = getattr(record, "trace_id", None) or _TRACE_ID_VAR.get("")
        parts = [f"{ts} [{record.levelname}] {record.name}: {record.getMessage()}"]
        if rid:
            parts.append(f"request_id={rid}")
        if tid:
            parts.append(f"trace_id={tid}")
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


class _AuditSink:
    """Zero-egress local SIEM audit event sink supporting `file://` (0600 JSONL) and `unix://` (AF_UNIX DGRAM)."""

    def __init__(self, uri: str) -> None:
        clean = (uri or "").strip()
        if not clean:
            raise ValueError("Empty audit sink URI.")
        self.uri = clean
        self._lock = threading.Lock()
        self._mode: str = ""
        self._file_path: Optional[Path] = None
        self._unix_path: Optional[str] = None
        self._unix_sock: Optional[socket.socket] = None

        if clean.startswith("file://"):
            raw_path = clean[len("file://") :]
            if os.name == "nt" and len(raw_path) >= 3 and raw_path[0] == "/" and raw_path[2] == ":":
                raw_path = raw_path[1:]
            if not raw_path or "\x00" in raw_path:
                raise ValueError(f"Invalid file:// audit sink path: {uri!r}")
            p = Path(raw_path).expanduser().resolve()
            p.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(
                str(p),
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0),
                0o600,
            )
            try:
                try:
                    os.chmod(str(p), 0o600)
                except OSError:
                    pass
            finally:
                os.close(fd)
            self._mode = "file"
            self._file_path = p
        elif clean.startswith("unix://"):
            if not hasattr(socket, "AF_UNIX"):
                raise ValueError("unix:// audit sink is not supported on this platform.")
            raw_sock = clean[len("unix://") :]
            if not raw_sock or "\x00" in raw_sock:
                raise ValueError(f"Invalid unix:// audit sink path: {uri!r}")
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            sock.setblocking(False)
            self._mode = "unix"
            self._unix_path = str(Path(raw_sock).expanduser())
            self._unix_sock = sock
        else:
            raise ValueError(
                f"Unsupported BORESIGHT_AUDIT_SINK scheme in {uri!r}. "
                "Only strictly local 'file:///path/to/audit.jsonl' and 'unix:///path/to/audit.sock' are permitted."
            )

    def emit(self, event: str, fields: Dict[str, Any]) -> None:
        record: Dict[str, Any] = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "event": event,
            "product": APP_NAME,
            "version": __version__,
        }
        rid = _REQUEST_ID_VAR.get("")
        if rid:
            record["request_id"] = rid
        tid = _TRACE_ID_VAR.get("")
        if tid:
            record["trace_id"] = tid
        sid = _SPAN_ID_VAR.get("")
        if sid:
            record["span_id"] = sid
        for k, v in fields.items():
            if v is not None and k not in record:
                record[k] = v
        line = (json.dumps(record, ensure_ascii=False, default=str) + "\n").encode("utf-8")

        with self._lock:
            if self._mode == "file" and self._file_path is not None:
                try:
                    if self._file_path.exists() and self._file_path.stat().st_size >= _AUDIT_ROTATE_BYTES:
                        rotated = self._file_path.with_name(f"{self._file_path.name}.1")
                        os.replace(self._file_path, rotated)
                except OSError:
                    pass
                try:
                    fd = os.open(
                        str(self._file_path),
                        os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0),
                        0o600,
                    )
                    try:
                        os.write(fd, line)
                    finally:
                        os.close(fd)
                except OSError:
                    pass
            elif self._mode == "unix" and self._unix_sock is not None and self._unix_path:
                try:
                    self._unix_sock.sendto(line, self._unix_path)
                except OSError:
                    pass

    def close(self) -> None:
        with self._lock:
            if self._unix_sock is not None:
                try:
                    self._unix_sock.close()
                except OSError:
                    pass
                self._unix_sock = None


def log_audit_event(
    event: str,
    *,
    level: int = logging.WARNING,
    audit_sink: Optional[_AuditSink] = None,
    **fields: Any,
) -> None:
    """Emit a structured security/audit log record to stdlib logger and optional local SIEM sink."""
    audit_logger = logging.getLogger("boresight.audit")
    audit_logger.log(level, event, extra={"structured": {"event": event, **fields}})
    if audit_sink is not None:
        audit_sink.emit(event, fields)


# ---------------------------------------------------------------------------
# Bounded Read/Probe ThreadPoolExecutor (`503` Load Shedding)
# ---------------------------------------------------------------------------


class ExecutorOverloadedError(RuntimeError):
    """Raised when bounded read_executor pending queue is saturated."""


class _BoundedThreadPoolExecutor(ThreadPoolExecutor):
    """ThreadPoolExecutor with bounded queue backpressure and live active/queued/rejected counters."""

    def __init__(
        self,
        *,
        max_workers: int,
        max_queue: int,
        thread_name_prefix: str,
    ) -> None:
        super().__init__(max_workers=max_workers, thread_name_prefix=thread_name_prefix)
        self._max_workers = max(1, int(max_workers))
        self._max_queue = max(1, int(max_queue))
        self._slots = threading.BoundedSemaphore(self._max_workers + self._max_queue)
        self._stats_lock = threading.Lock()
        self._active = 0
        self._queued = 0
        self._rejected = 0

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future[Any]:
        if not self._slots.acquire(blocking=False):
            with self._stats_lock:
                self._rejected += 1
            raise ExecutorOverloadedError(
                f"Executor queue saturated ({self._max_workers} workers + {self._max_queue} queued); retry shortly."
            )
        with self._stats_lock:
            self._queued += 1

        def _wrapped() -> Any:
            with self._stats_lock:
                self._queued = max(0, self._queued - 1)
                self._active += 1
            try:
                return fn(*args, **kwargs)
            finally:
                with self._stats_lock:
                    self._active = max(0, self._active - 1)
                self._slots.release()

        try:
            return super().submit(_wrapped)
        except Exception:
            with self._stats_lock:
                self._queued = max(0, self._queued - 1)
            self._slots.release()
            raise

    def stats(self) -> Dict[str, int]:
        with self._stats_lock:
            return {
                "active": self._active,
                "queued": self._queued,
                "rejected": self._rejected,
                "max_workers": self._max_workers,
                "max_queue": self._max_queue,
            }


# ---------------------------------------------------------------------------
# Path Normalization, Proxy CIDR Client IP, Protocol Detection & Error Envelope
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


def _parse_trusted_proxies(raw: Any) -> Tuple[IpNet, ...]:
    items: List[str] = []
    if isinstance(raw, str):
        items = [x.strip() for x in raw.split(",") if x.strip()]
    elif isinstance(raw, (list, tuple, set)):
        items = [str(x).strip() for x in raw if str(x).strip()]
    nets: List[IpNet] = []
    for item in items:
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            logging.getLogger("boresight").warning("Ignoring invalid BORESIGHT_TRUSTED_PROXIES entry: %r", item)
    return tuple(nets)


def _ip_in_trusted(ip_str: str, trusted: Tuple[IpNet, ...]) -> bool:
    if not trusted or not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return any(addr in net for net in trusted)


def resolve_client_ip(scope: Dict[str, Any], trusted_proxies: Tuple[IpNet, ...]) -> str:
    """Extract real client IP via rightmost-untrusted X-Forwarded-For ONLY when peer matches trusted proxy CIDRs."""
    client = scope.get("client")
    peer_ip = str(client[0]).strip() if (client and len(client) >= 1 and client[0]) else "unknown"
    if not trusted_proxies or not _ip_in_trusted(peer_ip, trusted_proxies):
        return peer_ip

    xff_parts: List[str] = []
    for k, v in scope.get("headers") or ():
        if k.lower() == b"x-forwarded-for":
            xff_parts.append(v.decode("latin-1"))
    if not xff_parts:
        return peer_ip

    hops = [h.strip() for h in ",".join(xff_parts).split(",") if h.strip()]
    for hop in reversed(hops):
        try:
            addr = ipaddress.ip_address(hop)
        except ValueError:
            continue
        if not any(addr in net for net in trusted_proxies):
            return str(addr)
    return peer_ip


def _resolve_metric_path_group(scope: Dict[str, Any], norm_path: str, status_code: int) -> str:
    """Resolve finite, strictly bounded route template for Prometheus labels (zero user-input cardinality)."""
    route = scope.get("route")
    rpath = getattr(route, "path", None) if route is not None else None
    if isinstance(rpath, str) and rpath:
        if rpath == "/{full_path:path}":
            return "/_unmatched" if status_code == 404 else "/spa"
        if rpath == "/api/v1/{tool}" and status_code == 404:
            return "/_unmatched"
        return rpath
    if norm_path in _KNOWN_STATIC_METRIC_PATHS:
        return norm_path
    if status_code in (401, 403, 413, 429):
        return "/_rejected"
    return "/_unmatched"


def _static_path_group(norm_path: str) -> str:
    """Finite bucket for pre-routing middleware counters (body/rate limit rejections)."""
    if norm_path in _KNOWN_STATIC_METRIC_PATHS:
        return norm_path
    if norm_path.startswith("/api/v1/"):
        return "/_rejected"
    if norm_path.startswith("/v1/"):
        return "/_rejected"
    if norm_path.startswith("/api/"):
        return "/_rejected"
    return "/_unmatched"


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
# Strictly Bounded Zero-Egress In-Process Prometheus Metrics Registry
# ---------------------------------------------------------------------------


def _prom_escape(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class _MetricsRegistry:
    """Thread-safe zero-dependency Prometheus text exposition registry with hard 256-key cap."""

    def __init__(self, max_keys: int = _MAX_METRIC_KEYS) -> None:
        self._lock = threading.Lock()
        self._max_keys = max(16, int(max_keys))
        self._http_requests: Dict[Tuple[str, str, str], int] = {}
        self._http_dur_buckets: Dict[str, List[int]] = {}
        self._http_dur_sum: Dict[str, float] = {}
        self._http_dur_count: Dict[str, int] = {}
        self._auth_rejections: Dict[str, int] = {}
        self._rate_rejections: Dict[str, int] = {}
        self._body_rejections: Dict[str, int] = {}
        self._asmie_pool_timeouts: int = 0
        self._inflight: int = 0

    def inc_inflight(self, delta: int) -> None:
        with self._lock:
            self._inflight = max(0, self._inflight + delta)

    def inc_asmie_pool_timeout(self) -> None:
        with self._lock:
            self._asmie_pool_timeouts += 1

    def record_http(self, method: str, path_group: str, status: int, duration_s: float) -> None:
        m = method.upper()
        st = str(status)
        with self._lock:
            key = (m, path_group, st)
            if key not in self._http_requests and len(self._http_requests) >= self._max_keys:
                key = (m, "_other", st)
                if key not in self._http_requests and len(self._http_requests) >= self._max_keys:
                    key = ("OTHER", "_other", "other")
            self._http_requests[key] = self._http_requests.get(key, 0) + 1

            pg = path_group
            if pg not in self._http_dur_buckets and len(self._http_dur_buckets) >= self._max_keys:
                pg = "_other"
            buckets = self._http_dur_buckets.get(pg)
            if buckets is None:
                buckets = [0] * (len(_HISTOGRAM_BUCKETS) + 1)
                self._http_dur_buckets[pg] = buckets
            for i, bound in enumerate(_HISTOGRAM_BUCKETS):
                if duration_s <= bound:
                    buckets[i] += 1
            buckets[-1] += 1
            self._http_dur_sum[pg] = self._http_dur_sum.get(pg, 0.0) + duration_s
            self._http_dur_count[pg] = self._http_dur_count.get(pg, 0) + 1

    def inc_auth_rejection(self, reason: str) -> None:
        with self._lock:
            k = reason if (reason in self._auth_rejections or len(self._auth_rejections) < self._max_keys) else "_other"
            self._auth_rejections[k] = self._auth_rejections.get(k, 0) + 1

    def inc_rate_rejection(self, path_group: str) -> None:
        with self._lock:
            k = path_group if (path_group in self._rate_rejections or len(self._rate_rejections) < self._max_keys) else "_other"
            self._rate_rejections[k] = self._rate_rejections.get(k, 0) + 1

    def inc_body_rejection(self, path_group: str) -> None:
        with self._lock:
            k = path_group if (path_group in self._body_rejections or len(self._body_rejections) < self._max_keys) else "_other"
            self._body_rejections[k] = self._body_rejections.get(k, 0) + 1

    def cardinality(self) -> Dict[str, int]:
        with self._lock:
            return {
                "http_requests": len(self._http_requests),
                "http_duration": len(self._http_dur_buckets),
                "auth_rejections": len(self._auth_rejections),
                "rate_rejections": len(self._rate_rejections),
                "body_rejections": len(self._body_rejections),
            }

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
            pool_timeouts = self._asmie_pool_timeouts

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

        # Read & Probe Executor Saturation / Backpressure Gauges
        read_ex = getattr(app.state, "read_executor", None)
        if read_ex is not None and callable(getattr(read_ex, "stats", None)):
            rst = read_ex.stats()
            lines.extend(
                [
                    "# HELP boresight_read_executor_active Active worker threads on read_executor.",
                    "# TYPE boresight_read_executor_active gauge",
                    f"boresight_read_executor_active {int(rst.get('active', 0))}",
                    "# HELP boresight_read_executor_queued Queued tasks awaiting read_executor.",
                    "# TYPE boresight_read_executor_queued gauge",
                    f"boresight_read_executor_queued {int(rst.get('queued', 0))}",
                    "# HELP boresight_read_executor_rejected_total Total 503 load-shedding rejections on read_executor.",
                    "# TYPE boresight_read_executor_rejected_total counter",
                    f"boresight_read_executor_rejected_total {int(rst.get('rejected', 0))}",
                ]
            )

        probe_ex = getattr(app.state, "probe_executor", None)
        if probe_ex is not None and callable(getattr(probe_ex, "stats", None)):
            pst = probe_ex.stats()
            lines.extend(
                [
                    "# HELP boresight_probe_executor_active Active worker threads on dedicated probe_executor.",
                    "# TYPE boresight_probe_executor_active gauge",
                    f"boresight_probe_executor_active {int(pst.get('active', 0))}",
                ]
            )

        # MCP Session & Tool Call Telemetry
        mcp_sess = getattr(app.state, "mcp_sessions", None)
        if mcp_sess is not None and callable(getattr(mcp_sess, "stats", None)):
            mst = mcp_sess.stats()
            lines.extend(
                [
                    "# HELP boresight_mcp_active_sessions Active Streamable HTTP MCP sessions.",
                    "# TYPE boresight_mcp_active_sessions gauge",
                    f"boresight_mcp_active_sessions {int(mst.get('active_sessions', 0))}",
                    "# HELP boresight_mcp_active_principals Distinct principals holding active MCP sessions.",
                    "# TYPE boresight_mcp_active_principals gauge",
                    f"boresight_mcp_active_principals {int(mst.get('active_principals', 0))}",
                    "# HELP boresight_mcp_tool_calls_total Total MCP tools/call invocations.",
                    "# TYPE boresight_mcp_tool_calls_total counter",
                    f"boresight_mcp_tool_calls_total {int(mst.get('tool_calls_total', 0))}",
                    "# HELP boresight_mcp_tool_errors_total Total failed MCP tools/call invocations.",
                    "# TYPE boresight_mcp_tool_errors_total counter",
                    f"boresight_mcp_tool_errors_total {int(mst.get('tool_errors_total', 0))}",
                    "# HELP boresight_mcp_quota_rejections_total Total MCP 429 session-quota rejections.",
                    "# TYPE boresight_mcp_quota_rejections_total counter",
                    f"boresight_mcp_quota_rejections_total {int(mst.get('quota_rejections_total', 0))}",
                ]
            )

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
                total_vecs = sum(
                    int(v.get("rows", v.get("count", 0)))
                    for v in loaded_scopes.values()
                    if isinstance(v, dict)
                )
                total_ram = sum(
                    int(v.get("ram_bytes", v.get("bytes", 0)))
                    for v in loaded_scopes.values()
                    if isinstance(v, dict)
                )
                qcache = estats.get("query_cache") if isinstance(estats.get("query_cache"), dict) else {}
                qcache_entries = int(
                    qcache.get(
                        "entries",
                        len(getattr(se, "_query_vec_cache", {}) or {}),
                    )
                )
                qcache_hits = int(qcache.get("hits", getattr(se, "_query_cache_hits", 0)))
                qcache_misses = int(qcache.get("misses", getattr(se, "_query_cache_misses", 0)))
                embed_latency_ms = float(
                    qcache.get(
                        "last_encode_ms",
                        getattr(se.embedder, "last_encode_ms", 0.0),
                    )
                )
                lines.extend(
                    [
                        "# HELP boresight_embeddings_loaded Whether ONNX INT8 embedder is loaded.",
                        "# TYPE boresight_embeddings_loaded gauge",
                        f"boresight_embeddings_loaded {1 if estats.get('loaded') else 0}",
                        "# HELP boresight_embeddings_simd_available Whether native C99 Int8 SIMD kernel is active.",
                        "# TYPE boresight_embeddings_simd_available gauge",
                        f"boresight_embeddings_simd_available {1 if estats.get('simd_available') else 0}",
                        "# HELP boresight_embeddings_loaded_vectors Dense vectors loaded in RAM.",
                        "# TYPE boresight_embeddings_loaded_vectors gauge",
                        f"boresight_embeddings_loaded_vectors {total_vecs}",
                        "# HELP boresight_embeddings_ram_bytes Dense vector matrix RAM footprint in bytes.",
                        "# TYPE boresight_embeddings_ram_bytes gauge",
                        f"boresight_embeddings_ram_bytes {total_ram}",
                        "# HELP boresight_embeddings_query_cache_entries Cached ONNX query embedding vectors.",
                        "# TYPE boresight_embeddings_query_cache_entries gauge",
                        f"boresight_embeddings_query_cache_entries {qcache_entries}",
                        "# HELP boresight_embeddings_query_cache_hits_total ONNX query embedding cache hits.",
                        "# TYPE boresight_embeddings_query_cache_hits_total counter",
                        f"boresight_embeddings_query_cache_hits_total {qcache_hits}",
                        "# HELP boresight_embeddings_query_cache_misses_total ONNX query embedding cache misses.",
                        "# TYPE boresight_embeddings_query_cache_misses_total counter",
                        f"boresight_embeddings_query_cache_misses_total {qcache_misses}",
                        "# HELP boresight_embeddings_last_encode_ms Last ONNX query encode latency in ms.",
                        "# TYPE boresight_embeddings_last_encode_ms gauge",
                        f"boresight_embeddings_last_encode_ms {embed_latency_ms:.3f}",
                    ]
                )
            except Exception:
                pass

        llm: Optional[AsmieRuntime] = getattr(app.state, "llm", None)
        if llm is not None:
            try:
                hinfo = llm.health_info()
                aspx = hinfo.get("aspx_prefix_cache") or {}
                pool = hinfo.get("ctx_pool") or {}
                eff_timeouts = max(pool_timeouts, int(pool.get("timeouts", 0)))
                lines.extend(
                    [
                        "# HELP boresight_asmie_loaded Whether the local ASMIE LLM is loaded.",
                        "# TYPE boresight_asmie_loaded gauge",
                        f"boresight_asmie_loaded {1 if hinfo.get('loaded') else 0}",
                        "# HELP boresight_asmie_pool_size Configured ASMIE inference context pool size.",
                        "# TYPE boresight_asmie_pool_size gauge",
                        f"boresight_asmie_pool_size {int(hinfo.get('ctx_pool_size', 1))}",
                        "# HELP boresight_asmie_pool_active Currently checked-out ASMIE inference contexts.",
                        "# TYPE boresight_asmie_pool_active gauge",
                        f"boresight_asmie_pool_active {int(pool.get('active', 0))}",
                        "# HELP boresight_asmie_pool_available Free ASMIE inference contexts in pool.",
                        "# TYPE boresight_asmie_pool_available gauge",
                        f"boresight_asmie_pool_available {int(pool.get('available', 0))}",
                        "# HELP boresight_asmie_pool_waiters Requests queued waiting for an ASMIE context.",
                        "# TYPE boresight_asmie_pool_waiters gauge",
                        f"boresight_asmie_pool_waiters {int(pool.get('waiters', 0))}",
                        "# HELP boresight_asmie_pool_checkouts_total Total ASMIE context pool checkouts.",
                        "# TYPE boresight_asmie_pool_checkouts_total counter",
                        f"boresight_asmie_pool_checkouts_total {int(pool.get('checkouts', 0))}",
                        "# HELP boresight_asmie_pool_wait_seconds_total Cumulative ASMIE context pool wait seconds.",
                        "# TYPE boresight_asmie_pool_wait_seconds_total counter",
                        f"boresight_asmie_pool_wait_seconds_total {float(pool.get('wait_seconds_total', 0.0)):.6f}",
                        "# HELP boresight_asmie_pool_timeouts_total Total ASMIE pool 503 timeouts/saturations.",
                        "# TYPE boresight_asmie_pool_timeouts_total counter",
                        f"boresight_asmie_pool_timeouts_total {eff_timeouts}",
                        "# HELP boresight_asmie_aspx_entries Cached ASPX prefix entries.",
                        "# TYPE boresight_asmie_aspx_entries gauge",
                        f"boresight_asmie_aspx_entries {int(aspx.get('entries', 0))}",
                        "# HELP boresight_asmie_aspx_bytes Cached ASPX prefix bytes.",
                        "# TYPE boresight_asmie_aspx_bytes gauge",
                        f"boresight_asmie_aspx_bytes {int(aspx.get('bytes', 0))}",
                        "# HELP boresight_asmie_aspx_hits_total ASPX radix prefix cache hits.",
                        "# TYPE boresight_asmie_aspx_hits_total counter",
                        f"boresight_asmie_aspx_hits_total {int(aspx.get('hits', 0))}",
                        "# HELP boresight_asmie_aspx_misses_total ASPX radix prefix cache misses.",
                        "# TYPE boresight_asmie_aspx_misses_total counter",
                        f"boresight_asmie_aspx_misses_total {int(aspx.get('misses', 0))}",
                        "# HELP boresight_asmie_aspx_disk_hits_total ASPX disk cold-start hits.",
                        "# TYPE boresight_asmie_aspx_disk_hits_total counter",
                        f"boresight_asmie_aspx_disk_hits_total {int(aspx.get('disk_hits', 0))}",
                    ]
                )
            except Exception:
                pass

        return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Fail-Closed Scoped Multi-Token Auth & Pure ASGI Middlewares
# ---------------------------------------------------------------------------


def _load_api_tokens(cfg: BoresightSettings) -> List[ApiTokenEntry]:
    """Delegate token loading strictly to unified fail-closed `config.load_api_tokens_strict()`."""
    return load_api_tokens_strict(cfg)


def _required_scopes(method: str, norm_path: str) -> Tuple[Optional[FrozenSet[str]], str]:
    """Return `(accepted_scopes_or_None, primary_scope_label)` enforcing least-privilege RBAC."""
    m = method.upper()
    if m == "OPTIONS":
        return None, ""
    if norm_path in ("/healthz", "/readyz"):
        return None, ""
    if norm_path == "/.well-known/oauth-protected-resource" or norm_path.startswith(
        "/.well-known/oauth-protected-resource/"
    ):
        return None, ""

    protected = (
        norm_path == "/metrics"
        or norm_path == "/api"
        or norm_path.startswith("/api/")
        or norm_path == "/v1"
        or norm_path.startswith("/v1/")
    )
    if not protected:
        return None, ""

    if norm_path in _ADMIN_PATHS:
        return frozenset({"admin"}), "admin"

    if norm_path in _LLM_PATHS:
        return frozenset({"llm", "admin"}), "llm"

    if norm_path in _PRIVATE_TOOL_PATHS:
        return frozenset({"write", "private", "admin"}), "private"

    if norm_path == "/api/v1/docs" or norm_path.startswith("/api/v1/docs/"):
        if m in ("POST", "PUT", "PATCH", "DELETE"):
            return frozenset({"write", "admin"}), "write"
        return frozenset({"write", "private", "admin"}), "private"

    if norm_path == "/api/v1/agent/sessions" or norm_path.startswith("/api/v1/agent/sessions/"):
        if m == "DELETE":
            return frozenset({"write", "admin"}), "write"
        return frozenset({"write", "private", "admin"}), "private"

    if m == "DELETE" and (norm_path == "/api/mcp" or norm_path.startswith("/api/mcp/")):
        return frozenset({"write", "private", "admin"}), "private"

    if norm_path == "/api/v1/engagements" or norm_path.startswith("/api/v1/engagements/"):
        if m in ("POST", "PUT", "PATCH", "DELETE"):
            if norm_path.endswith("/bundle"):
                return frozenset({"write", "private", "admin"}), "private"
            return frozenset({"write", "admin"}), "write"
        return frozenset({"read", "write", "private", "admin"}), "read"

    if norm_path == "/metrics":
        return frozenset({"read", "metrics", "admin"}), "read"

    return frozenset({"read", "admin"}), "read"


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
    """Pure ASGI X-Request-Id + W3C traceparent propagation, client IP resolution, structured logging, and bounded Prometheus timing."""

    def __init__(
        self,
        app: Any,
        metrics: _MetricsRegistry,
        *,
        trusted_proxies: Tuple[IpNet, ...] = (),
        audit_sink: Optional[_AuditSink] = None,
    ) -> None:
        self.app = app
        self.metrics = metrics
        self.trusted_proxies = trusted_proxies
        self.audit_sink = audit_sink
        self.logger = logging.getLogger("boresight.http")

    async def __call__(self, scope: Dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        incoming_rid = ""
        incoming_tp: Optional[str] = None
        for k, v in scope.get("headers") or ():
            kl = k.lower()
            if kl == b"x-request-id":
                cand = v.decode("latin-1").strip()
                if _SAFE_REQUEST_ID_RE.match(cand):
                    incoming_rid = cand
            elif kl == b"traceparent":
                incoming_tp = v.decode("latin-1").strip()

        req_id = incoming_rid or f"req_{secrets.token_hex(8)}"
        trace_id, span_id, out_traceparent = _parse_or_create_traceparent(incoming_tp)
        client_ip = resolve_client_ip(scope, self.trusted_proxies)

        rid_tok = _REQUEST_ID_VAR.set(req_id)
        tid_tok = _TRACE_ID_VAR.set(trace_id)
        sid_tok = _SPAN_ID_VAR.set(span_id)

        state = scope.setdefault("state", {})
        state["request_id"] = req_id
        state["trace_id"] = trace_id
        state["span_id"] = span_id
        state["traceparent"] = out_traceparent
        state["client_ip"] = client_ip

        method = str(scope.get("method") or "GET").upper()
        norm_path = normalize_request_path(str(scope.get("path") or "/"))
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
                if b"traceparent" not in present:
                    headers.append((b"traceparent", out_traceparent.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        self.metrics.inc_inflight(1)
        try:
            await self.app(scope, receive, _send_obs)
        finally:
            dur_s = max(0.0, time.perf_counter() - t0)
            self.metrics.inc_inflight(-1)
            pg = _resolve_metric_path_group(scope, norm_path, status_code)
            if norm_path != "/metrics":
                self.metrics.record_http(method, pg, status_code, dur_s)

            # Audit successful privileged operations when audit_sink is active (even if auth is disabled)
            if self.audit_sink is not None and status_code < 400 and not state.get("_privileged_audited"):
                _acc, primary_scope = _required_scopes(method, norm_path)
                if primary_scope in ("admin", "write", "private", "llm"):
                    self.audit_sink.emit(
                        "privileged_access",
                        {
                            "method": method,
                            "path": norm_path,
                            "route": pg,
                            "status": status_code,
                            "scope": primary_scope,
                            "client": client_ip,
                            "token_id": state.get("auth_token_id"),
                            "token_fingerprint": (str(state.get("auth_token_fingerprint") or "")[:16] or None),
                            "duration_ms": round(dur_s * 1000.0, 2),
                        },
                    )

            lvl = logging.WARNING if status_code >= 400 else logging.INFO
            self.logger.log(
                lvl,
                f"{method} {norm_path} -> {status_code}",
                extra={
                    "request_id": req_id,
                    "trace_id": trace_id,
                    "span_id": span_id,
                    "structured": {
                        "method": method,
                        "path": norm_path,
                        "route": pg,
                        "status": status_code,
                        "duration_ms": round(dur_s * 1000.0, 2),
                        "client": client_ip,
                    },
                },
            )
            _REQUEST_ID_VAR.reset(rid_tok)
            _TRACE_ID_VAR.reset(tid_tok)
            _SPAN_ID_VAR.reset(sid_tok)


class _BearerAuthMiddleware:
    """Pure ASGI Bearer / x-api-key scoped multi-token auth middleware (RFC 6750 compliant).

    - Returns HTTP 401 Unauthorized (`WWW-Authenticate: Bearer`) for missing, invalid, or expired tokens.
    - Returns HTTP 403 Forbidden (`error="insufficient_scope"`) ONLY when a valid token lacks required scope.
    - Emits structured audit events for both auth failures AND successful admin/write/private/llm calls.
    """

    def __init__(
        self,
        app: Any,
        tokens: Sequence[ApiTokenEntry],
        *,
        public_url: Optional[str] = None,
        metrics: Optional[_MetricsRegistry] = None,
        trusted_proxies: Tuple[IpNet, ...] = (),
        audit_sink: Optional[_AuditSink] = None,
    ) -> None:
        self.app = app
        self.tokens = list(tokens)
        self.public_url = public_url
        self.metrics = metrics
        self.trusted_proxies = trusted_proxies
        self.audit_sink = audit_sink

    def _match_token(self, presented: bytes) -> Tuple[Optional[ApiTokenEntry], bool]:
        """Constant-time scan across all configured tokens. Returns (entry_if_active, matched_but_expired)."""
        now = time.time()
        matched_active: Optional[ApiTokenEntry] = None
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
        accepted_scopes, primary_scope = _required_scopes(method, norm_path)
        if accepted_scopes is None:
            await self.app(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        client_ip = state.get("client_ip") or resolve_client_ip(scope, self.trusted_proxies)
        base_url = _base_url_from_scope(scope, self.public_url)
        meta_url = f"{base_url}/.well-known/oauth-protected-resource"

        presented = _extract_bearer_or_apikey_bytes(scope.get("headers") or ())
        if not presented:
            if self.metrics:
                self.metrics.inc_auth_rejection("missing_token")
            log_audit_event(
                "auth_rejected",
                audit_sink=self.audit_sink,
                reason="missing_token",
                method=method,
                path=norm_path,
                client=client_ip,
            )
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
            log_audit_event(
                "auth_rejected",
                audit_sink=self.audit_sink,
                reason=reason,
                method=method,
                path=norm_path,
                client=client_ip,
            )
            msg = "Expired API token." if is_expired else "Invalid API token."
            err_desc = "The access token expired" if is_expired else "The access token is invalid"
            resp = format_protocol_error(
                norm_path,
                401,
                msg,
                headers={
                    "WWW-Authenticate": (
                        f'Bearer realm="boresight", error="invalid_token", '
                        f'error_description="{err_desc}", resource_metadata="{meta_url}"'
                    )
                },
            )
            await resp(scope, receive, send)
            return

        if "admin" not in entry.scopes and not (entry.scopes & accepted_scopes):
            if self.metrics:
                self.metrics.inc_auth_rejection("insufficient_scope")
            log_audit_event(
                "auth_rejected",
                audit_sink=self.audit_sink,
                reason="insufficient_scope",
                method=method,
                path=norm_path,
                client=client_ip,
                token_id=entry.token_id,
                token_fingerprint=entry.token_fingerprint[:16],
                required_scope=primary_scope,
            )
            resp = format_protocol_error(
                norm_path,
                403,
                f"API token lacks required '{primary_scope}' scope.",
                headers={
                    "WWW-Authenticate": (
                        f'Bearer realm="boresight", error="insufficient_scope", '
                        f'scope="{primary_scope}", resource_metadata="{meta_url}"'
                    )
                },
            )
            await resp(scope, receive, send)
            return

        state["auth_token_id"] = entry.token_id
        state["auth_token_fingerprint"] = entry.token_fingerprint
        state["auth_scopes"] = entry.scopes

        if primary_scope not in ("admin", "write", "private", "llm"):
            await self.app(scope, receive, send)
            return

        # Audit privileged admin/write/private/llm requests with final HTTP status
        status_seen = 500

        async def _send_audit(message: Dict[str, Any]) -> None:
            nonlocal status_seen
            if message.get("type") == "http.response.start":
                status_seen = int(message.get("status", 200))
            await send(message)

        try:
            await self.app(scope, receive, _send_audit)
        finally:
            state["_privileged_audited"] = True
            log_audit_event(
                "privileged_access",
                level=logging.INFO if status_seen < 400 else logging.WARNING,
                audit_sink=self.audit_sink,
                method=method,
                path=norm_path,
                status=status_seen,
                scope=primary_scope,
                client=client_ip,
                token_id=entry.token_id,
                token_fingerprint=entry.token_fingerprint[:16],
                scopes=sorted(entry.scopes),
            )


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

    def __init__(
        self,
        app: Any,
        metrics: Optional[_MetricsRegistry] = None,
        audit_sink: Optional[_AuditSink] = None,
    ) -> None:
        self.app = app
        self.metrics = metrics
        self.audit_sink = audit_sink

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
                        self.metrics.inc_body_rejection(_static_path_group(norm_path))
                    log_audit_event(
                        "body_limit_exceeded",
                        audit_sink=self.audit_sink,
                        path=norm_path,
                        declared_bytes=cl,
                        limit_bytes=limit,
                    )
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
                self.metrics.inc_body_rejection(_static_path_group(norm_path))
            log_audit_event(
                "body_limit_exceeded",
                audit_sink=self.audit_sink,
                path=norm_path,
                streamed_bytes=seen_bytes,
                limit_bytes=limit,
            )
            if not response_started:
                resp = format_protocol_error(
                    norm_path,
                    413,
                    f"Request body exceeds maximum limit of {limit:,} bytes.",
                )
                await resp(scope, receive, send)


class _TokenBucketStore:
    """Thread-safe token bucket map sweeping expired/refilled idle entries BEFORE LRU eviction."""

    def __init__(self, rpm: int, *, burst: Optional[int] = None, max_buckets: int = 4096) -> None:
        self.rpm = max(1, int(rpm))
        self.rate_per_sec = self.rpm / 60.0
        self.capacity = float(max(1, int(burst))) if burst is not None else float(self.rpm)
        self._idle_ttl_s = max(60.0, self.capacity / max(self.rate_per_sec, 1e-6))
        self._max_buckets = max(16, int(max_buckets))
        self._lock = threading.Lock()
        self._buckets: "OrderedDict[str, Tuple[float, float]]" = OrderedDict()

    def _sweep_expired_locked(self, now: float) -> None:
        expired = [
            k
            for k, (tokens, last_t) in self._buckets.items()
            if (now - last_t) >= self._idle_ttl_s
            or (tokens + max(0.0, now - last_t) * self.rate_per_sec) >= self.capacity
        ]
        for k in expired:
            self._buckets.pop(k, None)

    def consume(self, bucket_key: str) -> Tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            entry = self._buckets.get(bucket_key)
            if entry is None:
                if len(self._buckets) >= self._max_buckets:
                    self._sweep_expired_locked(now)
                    while len(self._buckets) >= self._max_buckets:
                        self._buckets.popitem(last=False)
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
                return True, 0
            retry_after = max(1, int(math.ceil((1.0 - tokens) / max(self.rate_per_sec, 1e-6))))
            self._buckets[bucket_key] = (tokens, last_t)
            self._buckets.move_to_end(bucket_key)
            return False, retry_after


class _PreAuthRateLimitMiddleware:
    """Outer pre-auth IP rate limiter throttling 401/403/413 credential-stuffing and body floods."""

    def __init__(
        self,
        app: Any,
        rpm: int,
        *,
        burst: Optional[int] = None,
        metrics: Optional[_MetricsRegistry] = None,
        trusted_proxies: Tuple[IpNet, ...] = (),
        audit_sink: Optional[_AuditSink] = None,
    ) -> None:
        self.app = app
        self.store = _TokenBucketStore(rpm, burst=burst)
        self.rpm = self.store.rpm
        self.metrics = metrics
        self.trusted_proxies = trusted_proxies
        self.audit_sink = audit_sink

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
        client_ip = state.get("client_ip") or resolve_client_ip(scope, self.trusted_proxies)
        allowed, retry_after = self.store.consume(f"preauth:ip:{client_ip}")
        if not allowed:
            pg = _static_path_group(norm_path)
            if self.metrics:
                self.metrics.inc_rate_rejection(pg)
            log_audit_event(
                "rate_limited",
                audit_sink=self.audit_sink,
                stage="pre_auth",
                method=method,
                path=norm_path,
                client=f"ip:{client_ip}",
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


class _RateLimitMiddleware:
    """Post-auth per-token tier rate limiter keyed on collision-free SHA-256 `token_fingerprint`."""

    def __init__(
        self,
        app: Any,
        rpm: int,
        *,
        burst: Optional[int] = None,
        metrics: Optional[_MetricsRegistry] = None,
        trusted_proxies: Tuple[IpNet, ...] = (),
        audit_sink: Optional[_AuditSink] = None,
    ) -> None:
        self.app = app
        self.store = _TokenBucketStore(rpm, burst=burst)
        self.rpm = self.store.rpm
        self.metrics = metrics
        self.trusted_proxies = trusted_proxies
        self.audit_sink = audit_sink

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
        tok_fp = state.get("auth_token_fingerprint")
        tier = "llm" if norm_path in _LLM_PATHS else ("write" if method in ("POST", "PUT", "PATCH", "DELETE") else "read")

        if tok_fp:
            client_id = f"tok:{tok_fp}"
            bucket_key = f"{client_id}:{tier}"
        else:
            # Outer pre-auth IP limiter already covers general API requests; isolate LLM tier here.
            if tier != "llm":
                await self.app(scope, receive, send)
                return
            client_ip = state.get("client_ip") or resolve_client_ip(scope, self.trusted_proxies)
            client_id = f"ip:{client_ip}"
            bucket_key = f"{client_id}:llm"

        allowed, retry_after = self.store.consume(bucket_key)
        if not allowed:
            pg = _static_path_group(norm_path)
            if self.metrics:
                self.metrics.inc_rate_rejection(pg)
            log_audit_event(
                "rate_limited",
                audit_sink=self.audit_sink,
                stage="post_auth",
                tier=tier,
                method=method,
                path=norm_path,
                client=client_id[:32],
                retry_after=retry_after,
            )
            resp = format_protocol_error(
                norm_path,
                429,
                f"Rate limit exceeded ({self.rpm} requests/minute on '{tier}' tier). Retry after {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )
            await resp(scope, receive, send)
            return

        await self.app(scope, receive, send)


# ---------------------------------------------------------------------------
# ASMIE Linux Kernel Sandbox Startup Hook (Post-Import, Pre-Worker-Threads)
# ---------------------------------------------------------------------------


def _engage_runtime_sandbox(
    cfg: BoresightSettings,
    llm: AsmieRuntime,
    db: Database,
    *,
    search_engine: Optional[HybridSearchEngine] = None,
    allow_net_server: bool = True,
) -> Dict[str, Any]:
    """Activate ASMIE v0.5.0 Linux kernel sandbox when `BORESIGHT_ASMIE_SANDBOX=1`.

    Post-bind / lifecycle semantics:
    - Invoked inside FastAPI `_lifespan` startup BEFORE any HTTP request submits work to
      `read_executor`, `probe_executor`, `llm.executor`, or `_search_pool` so lazily spawned
      worker threads inherit kernel `NO_NEW_PRIVS` + `SECCOMP` (and `LANDLOCK` when read-only).
    - In read-only corpus mode without a writable state DB, engages all 4 layers
      (`NO_NEW_PRIVS`, `RLIMIT`, `SECCOMP`, `LANDLOCK`) via `llm.apply_sandbox(...)`.
    - In writable DB / state-DB mode, skips single-directory Landlock (which grants zero write
      rights) and engages `NO_NEW_PRIVS + RLIMIT + SECCOMP` (blocking `execve`/`fork`/`ptrace`/
      `mount`/`bpf`/`setuid`) with `SANDBOX_ALLOW_NET_SERVER` so `uvicorn` can bind/accept.
    - Fails closed (`RuntimeError`) on Linux whenever `BORESIGHT_ASMIE_SANDBOX=1` cannot activate.
    """
    if not bool(getattr(cfg, "asmie_sandbox", False)):
        return {"requested": False, "active": False, "layers": [], "mask": 0}

    logger = logging.getLogger("boresight.sandbox")
    if not sys.platform.startswith("linux"):
        msg = f"BORESIGHT_ASMIE_SANDBOX=1 requested on non-Linux platform ({sys.platform}); kernel sandbox unavailable."
        logger.warning(msg)
        return {"requested": True, "active": False, "layers": [], "mask": 0, "reason": msg}

    has_writable_state = bool(getattr(db, "has_state_db", False) and not getattr(db, "state_readonly", True))
    is_fully_readonly = bool(db.readonly and not has_writable_state)

    ro_root = cfg.data_dir
    try:
        db.db_path.resolve().relative_to(cfg.data_dir.resolve())
    except ValueError:
        ro_root = db.db_path.resolve().parent

    # If read-only mode OR `apply_sandbox` was explicitly overridden/mocked, delegate directly to `llm.apply_sandbox()`.
    custom_override = "apply_sandbox" in getattr(llm, "__dict__", {})
    if is_fully_readonly or custom_override or not cfg.asmie_lib_path.exists() or not cfg.asmie_py_dir.exists():
        # Pre-warm native shared libraries (libboresight_simd, libasmie) and SQLite handles BEFORE
        # Landlock restricts filesystem opens exclusively to `ro_root`.
        if is_fully_readonly and not custom_override:
            try:
                db.fetchone("SELECT 1")
            except Exception:
                pass
            if search_engine is not None:
                try:
                    search_engine.stats()
                except Exception:
                    pass
            try:
                llm.health_info()
            except Exception:
                pass
        res = llm.apply_sandbox(readonly_path=ro_root, allow_net_server=allow_net_server, strict=False)
        if not res.get("active"):
            detail = res.get("error") or res.get("reason") or f"mask={res.get('mask', 0)}"
            raise RuntimeError(f"BORESIGHT_ASMIE_SANDBOX=1 fail-closed: Linux sandbox did not activate ({detail}).")
        logger.info("ASMIE Linux kernel sandbox active (layers=%s, mode=readonly)", res.get("layers"))
        return {"requested": True, "mode": "readonly", **res}

    # Writable server mode: engage NO_NEW_PRIVS + RLIMIT + SECCOMP (skip single-dir Landlock so SQLite WAL writes work).
    try:
        os.environ["ASMIE_LIB_PATH"] = str(cfg.asmie_lib_path)
        py_dir = str(cfg.asmie_py_dir)
        if py_dir not in sys.path:
            sys.path.insert(0, py_dir)
        import asmie  # type: ignore

        lib = asmie.load_library(cfg.asmie_lib_path)
        flags = asmie.SANDBOX_ALLOW_STDOUT | asmie.SANDBOX_ALLOW_FS_READ
        if allow_net_server:
            flags |= asmie.SANDBOX_ALLOW_NET_SERVER
        mask = int(asmie.sandbox_lock(flags=flags, readonly_path=None, lib=lib))
    except Exception as exc:
        raise RuntimeError(f"BORESIGHT_ASMIE_SANDBOX=1 fail-closed: Linux sandbox activation failed ({exc}).") from exc

    if mask == 0:
        raise RuntimeError("BORESIGHT_ASMIE_SANDBOX=1 fail-closed: asmie.sandbox_lock returned active mask=0.")

    layers = decode_sandbox_layers(mask)
    llm._sandbox_layers_mask = mask
    llm._sandbox_layers = list(layers)
    logger.info("ASMIE Linux kernel sandbox active (layers=%s, mode=writable_seccomp)", layers)
    return {
        "requested": True,
        "active": True,
        "mode": "writable_seccomp",
        "mask": mask,
        "layers": layers,
    }


def _check_multi_worker_guard() -> Optional[str]:
    """Detect multi-worker process models (`WEB_CONCURRENCY > 1` / `UVICORN_WORKERS > 1`) without shared state."""
    for env_key in ("WEB_CONCURRENCY", "UVICORN_WORKERS"):
        raw = (os.environ.get(env_key) or "").strip()
        if not raw:
            continue
        try:
            workers = int(raw)
        except ValueError:
            continue
        if workers > 1:
            msg = (
                f"{env_key}={workers} detected without a shared state backend: MCP sessions, "
                "rate-limit buckets, Prometheus metrics, and ASPX KV caches are process-local and each "
                "worker loads its own ~2 GiB GGUF weights. Prefer 1 worker + BORESIGHT_CTX_POOL, or "
                "BORESIGHT_READONLY=1 replicas behind sticky routing."
            )
            logging.getLogger("boresight").warning(msg)
            return msg
    return None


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
      <tr><td><code>POST /api/v1/enrich</code></td><td>Enrich Nuclei JSONL, Burp XML, SARIF 2.1.0, Nmap XML, CycloneDX/SPDX SBOMs, Trivy, Semgrep, Checkov, Checksec, and ecosystem payloads offline (10 MiB cap, XXE hardened).</td></tr>
      <tr><td><code>POST /api/v1/enrich/diff</code></td><td>Diff baseline vs current scan payloads into New, Escalated, Persisting, and Fixed buckets with fail_on and EPSS gates.</td></tr>
      <tr><td><code>POST /api/v1/profile</code> &amp; <code>/api/v1/correlate</code></td><td>Empirical target stack/CWE/H1/KEV/EPSS risk profiler and multi-stage attack-chain correlator (100% offline).</td></tr>
      <tr><td><code>POST /api/v1/triage</code></td><td>Pre-submission duplicate/informative risk triage and multi-platform finding drafts with CVSS 3.1 vectors.</td></tr>
      <tr><td><code>POST /api/v1/ask</code> &amp; <code>/api/v1/agent/run</code></td><td>Grounded local ASMIE v0.5.0 Q&amp;A and multi-step ReAct agent with SSE streaming and HMAC-SHA256 receipts.</td></tr>
      <tr><td><code>GET|POST|DELETE /api/v1/docs</code></td><td>Private researcher Markdown notes indexed with FTS5 and immediate Int8 embeddings.</td></tr>
      <tr><td><code>GET|POST|PATCH|DELETE /api/v1/engagements</code></td><td>Engagement workspace CRUD, pinned artifacts, and signed offline <code>/bundle</code> ZIP evidence packs.</td></tr>
      <tr><td><code>POST /api/v1/export/{{target}}</code></td><td>Schema-validated ecosystem exports for <code>metamorph</code>, <code>bounty-report-studio</code>, <code>ebpf-sentinel</code>, <code>bulkhead-kev-catalog</code>, <code>ironforge-cti-pack</code>, and <code>caisson-pov-seed</code>.</td></tr>
      <tr><td><code>GET /api/v1/receipts/verify</code> &amp; <code>POST /api/v1/receipts/rotate</code></td><td>Verify hash-chained HMAC-SHA256 tool execution receipt integrity and rotate active signing keys (admin).</td></tr>
      <tr><td><code>GET /api/v1/system/{{health,doctor,verify-pack,models}}</code></td><td>Runtime diagnostics, offline doctor checks, portable pack SHA-256 verification, and installed model status.</td></tr>
      <tr><td><code>GET|POST /api/v1/{{tool}}</code></td><td>Invoke any of the 20 canonical Boresight tools directly over JSON REST.</td></tr>
    </tbody>
  </table>

  <h2>Agent &amp; IDE Protocols</h2>
  <table>
    <thead><tr><th>Protocol &amp; Endpoint</th><th>Description</th></tr></thead>
    <tbody>
      <tr><td><code>POST|DELETE /api/mcp</code></td><td>MCP Streamable HTTP (2025-11-25 / 2025-06-18): 20 tools (`?profile=full|core`) with outputSchema, 5 resources, prompts, completions, SSE progress, and per-principal session quotas.</td></tr>
      <tr><td><code>POST /v1/chat/completions</code> &amp; <code>/v1/embeddings</code></td><td>OpenAI-compatible chat (streaming tool calls, json_schema validation, usage) and ONNX INT8 embeddings (float/base64).</td></tr>
      <tr><td><code>POST /v1/messages</code> &amp; <code>/v1/messages/count_tokens</code></td><td>Anthropic Messages API compatibility with monotonic streaming tool_use blocks, ASPX cache telemetry, and grounded citations.</td></tr>
      <tr><td><code>POST /api/{{chat,generate,embed,embeddings,show}}</code></td><td>Ollama-compatible NDJSON streaming tool-calls, JSON Schema validation, and embeddings plus <code>GET /api/tags</code>, <code>/api/ps</code>, <code>/api/version</code>.</td></tr>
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


def _origin_from_url(raw_url: str) -> Optional[str]:
    try:
        p = urlparse((raw_url or "").strip())
    except Exception:
        return None
    if p.scheme in ("http", "https") and p.netloc:
        return f"{p.scheme}://{p.netloc}"
    return None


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

    # Fail-closed multi-token loading BEFORE constructing DB/runtime state
    tokens = _load_api_tokens(cfg)
    auth_enabled = len(tokens) > 0

    trusted_raw = getattr(cfg, "trusted_proxies", None) or os.environ.get("BORESIGHT_TRUSTED_PROXIES", "")
    trusted_proxies = _parse_trusted_proxies(trusted_raw)

    audit_sink_uri = (getattr(cfg, "audit_sink", None) or os.environ.get("BORESIGHT_AUDIT_SINK") or "").strip()
    audit_sink: Optional[_AuditSink] = _AuditSink(audit_sink_uri) if audit_sink_uri else None

    multi_worker_warning = _check_multi_worker_guard()

    effective_readonly = bool(readonly or getattr(cfg, "readonly", False))
    db = Database(cfg.db_path, readonly=effective_readonly, settings=cfg)
    search_engine = HybridSearchEngine(db, embedder_dir=cfg.embedder_dir, settings=cfg)
    subdomains = SubdomainStore(db)
    tools = ToolRuntime(db, search_engine, subdomains)
    llm = AsmieRuntime(cfg)

    read_max_queue = max(4, _parse_int_env(os.environ.get("BORESIGHT_READ_MAX_QUEUE"), 64))
    read_executor = _BoundedThreadPoolExecutor(
        max_workers=8,
        max_queue=read_max_queue,
        thread_name_prefix="boresight-read",
    )
    probe_executor = _BoundedThreadPoolExecutor(
        max_workers=2,
        max_queue=32,
        thread_name_prefix="boresight-probe",
    )
    metrics = _MetricsRegistry()
    mcp_sessions = _McpSessionStore()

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

    preauth_rpm_env = os.environ.get("BORESIGHT_PREAUTH_RATE_LIMIT_RPM")
    preauth_rpm = _parse_int_env(preauth_rpm_env, 0) if preauth_rpm_env else rate_limit_rpm
    if preauth_rpm <= 0 and rate_limit_rpm > 0:
        preauth_rpm = rate_limit_rpm

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        _app.state.shutting_down = False
        cur_read = getattr(_app.state, "read_executor", None)
        if cur_read is None or getattr(cur_read, "_shutdown", False):
            _app.state.read_executor = _BoundedThreadPoolExecutor(
                max_workers=8,
                max_queue=read_max_queue,
                thread_name_prefix="boresight-read",
            )
        cur_probe = getattr(_app.state, "probe_executor", None)
        if cur_probe is None or getattr(cur_probe, "_shutdown", False):
            _app.state.probe_executor = _BoundedThreadPoolExecutor(
                max_workers=2,
                max_queue=32,
                thread_name_prefix="boresight-probe",
            )

        # Engage ASMIE Linux kernel sandbox BEFORE spawning worker threads (fails closed on Linux).
        _app.state.sandbox_status = _engage_runtime_sandbox(
            cfg, llm, db, search_engine=search_engine, allow_net_server=True
        )

        try:
            yield
        finally:
            # Strict deterministic shutdown order (zero UAF or thread-pool leak):
            # 1) Mark shutting_down -> /readyz immediately returns 503
            _app.state.shutting_down = True
            # 2) Drain read_executor + probe_executor before closing search_engine/llm/db
            try:
                rex = getattr(_app.state, "read_executor", None)
                if rex is not None:
                    rex.shutdown(wait=True, cancel_futures=True)
            except Exception:
                pass
            try:
                pex = getattr(_app.state, "probe_executor", None)
                if pex is not None:
                    pex.shutdown(wait=True, cancel_futures=True)
            except Exception:
                pass
            # 3) Close HybridSearchEngine (_search_pool threads)
            try:
                search_engine.close()
            except Exception:
                pass
            # 4) Close ASMIE LLM runtime & dedicated llm.executor
            try:
                llm.close()
            except Exception:
                pass
            # 5) Clean WAL checkpoint before closing writable SQLite handles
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
            # 6) Close SQLite connections & audit sink
            try:
                db.close()
            except Exception:
                pass
            if audit_sink is not None:
                try:
                    audit_sink.close()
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
    app.state.probe_executor = probe_executor
    app.state.metrics = metrics
    app.state.mcp_sessions = mcp_sessions
    app.state.audit_sink = audit_sink
    app.state.trusted_proxies = trusted_proxies
    app.state.multi_worker_warning = multi_worker_warning
    app.state.sandbox_status = {"requested": bool(cfg.asmie_sandbox), "active": False, "layers": []}
    app.state.auth_enabled = auth_enabled
    app.state.metrics_enabled = metrics_enabled
    app.state.shutting_down = False
    app.state.started_at = time.time()

    # Protocol-scoped FastAPI exception handlers (HTTPException, RequestValidationError, ExecutorOverloadedError)
    @app.exception_handler(ExecutorOverloadedError)
    async def _executor_overloaded_handler(request: Request, exc: ExecutorOverloadedError) -> JSONResponse:
        log_audit_event(
            "executor_overloaded",
            audit_sink=audit_sink,
            path=normalize_request_path(request.url.path),
        )
        return format_protocol_error(
            request.url.path,
            503,
            str(exc),
            headers={"Retry-After": "1"},
        )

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
    # Inner -> Outer:
    #   PostAuthRateLimit -> BodyLimit -> BearerAuth -> PreAuthRateLimit -> CORS -> Observability -> SecurityHeaders
    if rate_limit_rpm > 0:
        app.add_middleware(
            _RateLimitMiddleware,
            rpm=rate_limit_rpm,
            burst=rate_limit_burst,
            metrics=metrics,
            trusted_proxies=trusted_proxies,
            audit_sink=audit_sink,
        )
    app.add_middleware(_BodyLimitMiddleware, metrics=metrics, audit_sink=audit_sink)
    if auth_enabled:
        app.add_middleware(
            _BearerAuthMiddleware,
            tokens=tokens,
            public_url=cfg.public_url,
            metrics=metrics,
            trusted_proxies=trusted_proxies,
            audit_sink=audit_sink,
        )
    if preauth_rpm > 0:
        app.add_middleware(
            _PreAuthRateLimitMiddleware,
            rpm=preauth_rpm,
            burst=rate_limit_burst,
            metrics=metrics,
            trusted_proxies=trusted_proxies,
            audit_sink=audit_sink,
        )

    # Hardcoded localhost dev CORS is disabled automatically when BORESIGHT_PUBLIC_URL or non-loopback host is set
    # (opt-in via BORESIGHT_DEV_CORS=1). Wraps RateLimit/Auth/BodyLimit so 401/403/413/429 keep CORS headers.
    cors_candidates: List[str] = []
    if allow_localhost_dev_origins(cfg):
        cors_candidates.extend(
            [
                "http://127.0.0.1:5173",
                "http://localhost:5173",
                "http://127.0.0.1:8787",
                "http://localhost:8787",
            ]
        )
    if cfg.public_url:
        pub_origin = _origin_from_url(cfg.public_url)
        if pub_origin:
            cors_candidates.append(pub_origin)
    cors_candidates.extend(cfg.allowed_origins)
    cors_origins = list(dict.fromkeys(cors_candidates))

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
        expose_headers=[
            "Mcp-Session-Id",
            "MCP-Protocol-Version",
            "X-Request-Id",
            "traceparent",
            "Retry-After",
            "Content-Disposition",
        ],
    )
    app.add_middleware(
        _ObservabilityMiddleware,
        metrics=metrics,
        trusted_proxies=trusted_proxies,
        audit_sink=audit_sink,
    )
    app.add_middleware(_SecurityHeadersMiddleware)

    # ---- Minimal Unauthenticated Health / Isolated Readiness Probes ----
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
        # Isolated dedicated 2-worker probe_executor: 100% read_executor saturation never starves /readyz
        sqlite_ok = await loop.run_in_executor(getattr(request.app.state, "probe_executor", None), _probe_sqlite)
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
                "scopes_supported": ["read", "write", "private", "llm", "metrics", "admin"],
                "resource_documentation": f"{base}/api/docs",
                "mcp_endpoint": f"{base}/api/mcp",
            }
        )

    # ---- Self-Hosted Zero-CDN Offline API Docs (`/api/docs`) ----
    _docs_html = _render_offline_docs_html()

    @app.get("/api/docs", include_in_schema=False)
    async def offline_api_docs() -> HTMLResponse:
        return HTMLResponse(content=_docs_html, status_code=200)

    # ---- Isolated Zero-Egress Prometheus Metrics (`/metrics`) ----
    @app.get("/metrics", include_in_schema=False)
    async def prometheus_metrics(request: Request) -> Response:
        if not metrics_enabled:
            return JSONResponse({"error": "Metrics endpoint is disabled."}, status_code=404)
        loop = asyncio.get_running_loop()
        body = await loop.run_in_executor(getattr(request.app.state, "probe_executor", None), metrics.render, request.app)
        return PlainTextResponse(body, media_type="text/plain; version=0.0.4; charset=utf-8")

    # ---- API Routers ----
    app.include_router(build_mcp_router(session_store=mcp_sessions))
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
                        "export": "/api/v1/export/{target}",
                        "receipts_verify": "/api/v1/receipts/verify",
                        "receipts_rotate": "/api/v1/receipts/rotate",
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
