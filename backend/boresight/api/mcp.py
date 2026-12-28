"""Dual MCP Transport (Streamable HTTP `POST|DELETE /api/mcp` + Stdio `boresight mcp-stdio`).

Implements MCP 2025-06-18 / 2025-11-25 Streamable HTTP:
- `Mcp-Session-Id` header lifecycle + `DELETE /api/mcp` session teardown
- `MCP-Protocol-Version` header negotiation & validation
- `POST` SSE streaming (`Accept: text/event-stream`) with `notifications/progress` for `_meta.progressToken`
- `notifications/cancelled` tracking & in-flight cancellation
- 20 canonical `boresight_*` tools with JSON `outputSchema` & `--profile core|full` filtering (plus `hexbrain_*` & unprefixed aliases)
- 5 read-only `boresight://*` resources with spec `-32002` Resource Not Found error codes
- `completion/complete` for program, CVE, vulnerability class, format, and policy arguments
- Prompts (`hunt_program`, `check_finding`, `triage_scanner_output`, `analyze_cve`)
- Strict scheme+host Origin allowlist independent of client `Host` header
- Event-loop offloading onto the dedicated read executor
"""

from __future__ import annotations

import asyncio
import functools
import json
import logging
import os
import secrets
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Callable, Dict, FrozenSet, List, Optional, Set, Tuple
from urllib.parse import unquote, urlparse

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from .. import APP_NAME, __version__
from ..core.db import PROGRAM_SQL, escape_like
from ..core.taxonomy import CLASSES, OTHER
from ..core.tools import (
    INSTRUCTIONS,
    PROMPTS,
    TOOLS,
    VALID_MCP_PROFILES,
    ToolError,
    ToolRuntime,
    contains_nul_byte,
    tools_for_profile,
)

VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
DEFAULT_PROTOCOL_VERSION = "2025-06-18"
MAX_BODY_BYTES = 65_536
MAX_BATCH_SIZE = 10
_SESSION_TTL_S = 3600.0
_MAX_SESSIONS = 1024
MAX_SESSIONS_PER_PRINCIPAL = 64
_PRIVATE_SCOPE_TOOLS: FrozenSet[str] = frozenset({"boresight_search_custom_docs"})
_PRIVATE_ALLOWED_SCOPES: FrozenSet[str] = frozenset({"write", "private", "admin"})
_LOOPBACK_HOSTS: FrozenSet[str] = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})

_AUDIT_LOGGER = logging.getLogger("boresight.audit")

STATIC_RESOURCES: List[Dict[str, Any]] = [
    {
        "uri": "boresight://stats",
        "name": "Boresight Corpus Statistics",
        "description": "Live counts of local HackerOne reports, write-ups, lateral corpora, CVEs, subdomains, and Int8 vectors.",
        "mimeType": "application/json",
    },
    {
        "uri": "boresight://classes",
        "name": "Vulnerability Taxonomy Classes",
        "description": "All 18 Boresight vulnerability classes with report volumes, paid bounties, and HackerOne weakness breakdown.",
        "mimeType": "application/json",
    },
]

RESOURCE_TEMPLATES: List[Dict[str, Any]] = [
    {
        "uriTemplate": "boresight://report/{id}",
        "name": "HackerOne Disclosed Report",
        "description": "Full local report metadata, summary, write-up, CVSS/CWE, and duplicate/bypass graph by report ID.",
        "mimeType": "application/json",
    },
    {
        "uriTemplate": "boresight://cve/{id}",
        "name": "CVE Intelligence Record",
        "description": "Full local CVE intelligence including CVSS, CWE, CISA KEV status, FIRST EPSS score, and Nuclei template.",
        "mimeType": "application/json",
    },
    {
        "uriTemplate": "boresight://program/{name}",
        "name": "Program Vulnerability History",
        "description": "Program-specific disclosed history, payout profile, rejection trends, and attack surface summary.",
        "mimeType": "application/json",
    },
]

_EXTRA_PROMPTS: List[Dict[str, Any]] = [
    {
        "name": "triage_scanner_output",
        "title": "Triage scanner findings or SBOM offline",
        "description": "Enriches Nuclei JSONL, Burp XML, SARIF 2.1.0, Nmap XML, or CycloneDX/SPDX SBOM payloads with KEV/EPSS priority, H1 precedents, OWASP fixes, and SigmaHQ detections.",
        "arguments": [
            {"name": "scanner_output", "description": "Raw scanner output or SBOM snippet to enrich.", "required": True},
            {"name": "format", "description": "Optional format hint: auto, nuclei, burp, sarif, nmap, sbom.", "required": False},
            {"name": "fail_on", "description": "Optional CI policy gate: none, kev, critical, high, medium, low.", "required": False},
        ],
        "render": lambda arg: (
            f"Triage the following scanner output using {APP_NAME} strictly offline.\n"
            + (f"Format hint: {arg('format')}\n" if arg("format") else "")
            + (f"Policy gate: {arg('fail_on')}\n" if arg("fail_on") else "")
            + "1. Call boresight_enrich_findings with the payload below.\n"
            "2. Prioritize all P0-KEV and P1-HIGH findings first; call boresight_get_cve for any KEV CVEs.\n"
            "3. Inspect top HackerOne precedents with boresight_get_report and map remediation via OWASP CheatSheets and SigmaHQ rules.\n"
            "4. Produce an executive remediation queue ranked by active exploitation risk and empirical bounty impact.\n\n"
            f"Payload:\n{arg('scanner_output')}"
        ),
    },
    {
        "name": "analyze_cve",
        "title": "Deep offline CVE intelligence brief",
        "description": "Synthesizes a complete offline offensive and defensive brief for a CVE: KEV/EPSS risk, Nuclei check, H1 precedents, MITRE ATT&CK, OWASP fixes, and SigmaHQ detection rules.",
        "arguments": [
            {"name": "cve_id", "description": 'CVE identifier, e.g. "CVE-2021-41773" or "CVE-2024-3400".', "required": True},
            {"name": "stack", "description": "Optional target stack or deployment context.", "required": False},
        ],
        "render": lambda arg: (
            f"Build an offline purple-team intelligence brief for {arg('cve_id')}"
            + (f" in the context of {arg('stack')}" if arg("stack") else "")
            + f" using {APP_NAME}.\n"
            f"1. Call boresight_get_cve(id=\"{arg('cve_id')}\") to inspect CVSS, CWE, CISA KEV status, FIRST EPSS, and any Nuclei check.\n"
            f"2. Call boresight_semantic_search(query=\"{arg('cve_id')}\", scope=\"all\") and boresight_search_reports to find real disclosed reports or related exploits.\n"
            "3. Call boresight_find_payloads with source=\"MITRE-ATTACK\", source=\"SigmaHQ\", and source=\"OWASP-CheatSheets\" for detection and hardening guidance.\n"
            "4. Summarize exploitability, confirmation check, concrete remediation, and detection rules."
        ),
    },
]

_TOOL_OUTPUT_SCHEMAS: Dict[str, Dict[str, Any]] = {
    "boresight_list_classes": {
        "type": "object",
        "properties": {
            "total_reports": {"type": "integer"},
            "with_body": {"type": "integer"},
            "programs": {"type": "integer"},
            "classes": {"type": "array", "items": {"type": "object"}},
        },
        "required": ["total_reports", "classes"],
        "additionalProperties": True,
    },
    "boresight_search_reports": {
        "type": "object",
        "properties": {
            "total": {"type": "integer"},
            "offset": {"type": "integer"},
            "has_more": {"type": "boolean"},
            "reports": {"type": "array", "items": {"type": "object"}},
            "closest_matches": {"type": "array", "items": {"type": "object"}},
        },
        "required": ["total", "reports"],
        "additionalProperties": True,
    },
    "boresight_get_report": {
        "type": "object",
        "properties": {
            "id": {"type": "integer"},
            "title": {"type": "string"},
            "program": {"type": ["string", "null"]},
            "vuln_class": {"type": "string"},
            "severity": {"type": ["string", "null"]},
            "writeup": {"type": ["string", "null"]},
        },
        "required": ["id", "title"],
        "additionalProperties": True,
    },
    "boresight_get_testing_playbook": {
        "type": "object",
        "properties": {
            "topic": {"type": "string"},
            "total_reports": {"type": "integer"},
            "examples": {"type": "array", "items": {"type": "object"}},
            "often_chained_with": {"type": "array", "items": {"type": "object"}},
        },
        "required": ["topic", "total_reports", "examples"],
        "additionalProperties": True,
    },
    "boresight_get_program_history": {
        "type": "object",
        "properties": {
            "program": {"type": "string"},
            "total_reports": {"type": "integer"},
            "bounties_usd": {"type": "number"},
            "by_class": {"type": "array", "items": {"type": "object"}},
        },
        "required": ["program", "total_reports"],
        "additionalProperties": True,
    },
    "boresight_find_bypasses": {
        "type": "object",
        "properties": {
            "total_reports": {"type": "integer"},
            "results": {"type": "array", "items": {"type": "object"}},
            "protections": {"type": "array", "items": {"type": "object"}},
        },
        "additionalProperties": True,
    },
    "boresight_find_payloads": {
        "type": "object",
        "properties": {
            "topics": {"type": "array", "items": {"type": "object"}},
            "results": {"type": "array", "items": {"type": "object"}},
            "sources": {"type": "array", "items": {"type": "object"}},
        },
        "additionalProperties": True,
    },
    "boresight_plan_tests": {
        "type": "object",
        "properties": {
            "feature": {"type": "string"},
            "total_reports": {"type": "integer"},
            "classes": {"type": "array", "items": {"type": "object"}},
        },
        "required": ["total_reports", "classes"],
        "additionalProperties": True,
    },
    "boresight_find_cves": {
        "type": "object",
        "properties": {
            "results": {"type": "array", "items": {"type": "object"}},
        },
        "required": ["results"],
        "additionalProperties": True,
    },
    "boresight_get_attack_surface": {
        "type": "object",
        "properties": {
            "program": {"type": "string"},
            "total_subdomains": {"type": "integer"},
            "in_scope_guaranteed": {"type": "boolean"},
            "hosts": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["total_subdomains", "in_scope_guaranteed"],
        "additionalProperties": True,
    },
    "boresight_get_cve": {
        "type": "object",
        "properties": {
            "id": {"type": "string"},
            "severity": {"type": ["string", "null"]},
            "cvss": {"type": ["number", "null"]},
            "exploited_in_the_wild": {"type": "boolean"},
        },
        "required": ["id"],
        "additionalProperties": True,
    },
    "boresight_semantic_search": {
        "type": "object",
        "properties": {
            "query": {"type": "string"},
            "scope": {"type": "string"},
            "effective_mode": {"type": "string"},
            "results": {"type": "array", "items": {"type": "object"}},
        },
        "required": ["query", "results"],
        "additionalProperties": True,
    },
    "boresight_similar_reports": {
        "type": "object",
        "properties": {
            "found": {"type": "boolean"},
            "report_id": {"type": "integer"},
            "neighbors": {"type": "array", "items": {"type": "object"}},
        },
        "required": ["found", "neighbors"],
        "additionalProperties": True,
    },
    "boresight_search_custom_docs": {
        "type": "object",
        "properties": {
            "total": {"type": "integer"},
            "results": {"type": "array", "items": {"type": "object"}},
            "docs": {"type": "array", "items": {"type": "object"}},
        },
        "additionalProperties": True,
    },
    "boresight_hunt_target": {
        "type": "object",
        "properties": {
            "target": {"type": "string"},
            "matched_program": {"type": ["string", "null"]},
            "summary": {"type": "object"},
            "dossier_md": {"type": "string"},
        },
        "required": ["target", "summary", "dossier_md"],
        "additionalProperties": True,
    },
    "boresight_enrich_findings": {
        "type": "object",
        "properties": {
            "format_detected": {"type": "string"},
            "summary": {"type": "object"},
            "findings": {"type": "array", "items": {"type": "object"}},
            "markdown": {"type": "string"},
            "sarif": {"type": "object"},
        },
        "required": ["format_detected", "summary", "findings", "markdown"],
        "additionalProperties": True,
    },
    "boresight_profile_target": {
        "type": "object",
        "properties": {
            "target": {"type": "string"},
            "risk_score": {"type": "integer"},
            "risk_tier": {"type": "string"},
            "summary": {"type": "object"},
            "cwe_profile": {"type": "array", "items": {"type": "object"}},
            "stack_cves": {"type": "array", "items": {"type": "object"}},
            "triage_queue": {"type": "array", "items": {"type": "object"}},
            "markdown": {"type": "string"},
        },
        "required": ["target", "risk_score", "risk_tier", "summary", "triage_queue", "markdown"],
        "additionalProperties": True,
    },
    "boresight_correlate_attack_chain": {
        "type": "object",
        "properties": {
            "seed": {"type": "string"},
            "vuln_class": {"type": "string"},
            "chain_stages": {"type": "array", "items": {"type": "object"}},
            "entity_graph_edges": {"type": "array", "items": {"type": "object"}},
            "owasp_remediation": {"type": "array", "items": {"type": "object"}},
            "sigmahq_detection": {"type": "array", "items": {"type": "object"}},
        },
        "required": ["seed", "vuln_class", "chain_stages"],
        "additionalProperties": True,
    },
    "boresight_sync_status": {
        "type": "object",
        "properties": {
            "offline_default": {"type": "boolean"},
            "corpus": {"type": "object"},
            "delta_overlay": {"type": "object"},
            "receipt_ledger": {"type": "object"},
        },
        "required": ["offline_default", "corpus", "delta_overlay", "receipt_ledger"],
        "additionalProperties": True,
    },
    "boresight_export_metamorph_seed": {
        "type": "object",
        "properties": {
            "schema": {"type": "string"},
            "target": {"type": "string"},
            "risk_score": {"type": "integer"},
            "risk_tier": {"type": "string"},
            "metamorph_bundle": {"type": "object"},
            "triage_queue": {"type": "array", "items": {"type": "object"}},
        },
        "required": ["schema", "target", "risk_score", "risk_tier", "metamorph_bundle"],
        "additionalProperties": True,
    },
}


class ResourceNotFoundError(Exception):
    """MCP -32002 Resource Not Found error carrying the missing URI."""

    def __init__(self, uri: str, message: str) -> None:
        super().__init__(message)
        self.uri = uri


def _all_prompts() -> List[Dict[str, Any]]:
    seen = {p["name"] for p in PROMPTS}
    combined = list(PROMPTS)
    for ep in _EXTRA_PROMPTS:
        if ep["name"] not in seen:
            combined.append(ep)
            seen.add(ep["name"])
    return combined


def _ok(req_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _fail(req_id: Any, code: int, message: str, *, data: Any = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


# ---------------------------------------------------------------------------
# MCP Session Lifecycle & Cancellation Store (Per-Principal Quotas)
# ---------------------------------------------------------------------------


class McpSessionQuotaError(Exception):
    """Raised when a principal exceeds its bounded MCP session quota."""


def _typed_req_key(req_id: Any) -> Tuple[str, Any]:
    """Preserve JSON-RPC ID runtime type so integer `1` and string `'1'` never collide."""
    if isinstance(req_id, (int, str, float, bool)) or req_id is None:
        return (type(req_id).__name__, req_id)
    return (type(req_id).__name__, json.dumps(req_id, sort_keys=True, default=str))


@dataclass
class _McpSession:
    session_id: str
    protocol_version: str
    created_at: float
    last_seen: float
    principal: str = "local"
    inflight: Dict[Tuple[str, Any], threading.Event] = field(default_factory=dict)
    cancelled_ids: "OrderedDict[Tuple[str, Any], float]" = field(default_factory=OrderedDict)


class _McpSessionStore:
    """Thread-safe MCP session & cancellation registry with per-principal quotas and zero cross-client hijack."""

    def __init__(
        self,
        max_sessions: int = _MAX_SESSIONS,
        ttl_s: float = _SESSION_TTL_S,
        max_per_principal: int = MAX_SESSIONS_PER_PRINCIPAL,
    ) -> None:
        self._lock = threading.Lock()
        self._sessions: "OrderedDict[str, _McpSession]" = OrderedDict()
        self._by_principal: Dict[str, Set[str]] = {}
        self._max_sessions = max(1, int(max_sessions))
        self._ttl_s = max(1.0, float(ttl_s))
        self._max_per_principal = max(1, int(max_per_principal))
        self._tool_calls_total: int = 0
        self._tool_errors_total: int = 0
        self._quota_rejections_total: int = 0

    def _remove_locked(self, sid: str) -> Optional[_McpSession]:
        sess = self._sessions.pop(sid, None)
        if sess is None:
            return None
        pset = self._by_principal.get(sess.principal)
        if pset is not None:
            pset.discard(sid)
            if not pset:
                self._by_principal.pop(sess.principal, None)
        for ev in sess.inflight.values():
            ev.set()
        return sess

    def _prune_locked(self, now: float) -> None:
        expired = [sid for sid, sess in self._sessions.items() if (now - sess.last_seen) > self._ttl_s]
        for sid in expired:
            self._remove_locked(sid)

    def create(self, protocol_version: str, *, principal: str = "local") -> _McpSession:
        now = time.monotonic()
        eff_principal = (principal or "local").strip() or "local"
        sid = secrets.token_hex(16)
        sess = _McpSession(
            session_id=sid,
            protocol_version=protocol_version,
            created_at=now,
            last_seen=now,
            principal=eff_principal,
        )
        with self._lock:
            self._prune_locked(now)
            pset = self._by_principal.get(eff_principal)
            if pset is not None and len(pset) >= self._max_per_principal:
                self._quota_rejections_total += 1
                raise McpSessionQuotaError(
                    f"Principal exceeded maximum of {self._max_per_principal} active MCP sessions."
                )
            if len(self._sessions) >= self._max_sessions:
                # Never evict another principal's active sessions; reject with 429 instead.
                self._quota_rejections_total += 1
                raise McpSessionQuotaError(
                    f"Server active MCP session capacity ({self._max_sessions}) reached."
                )
            self._sessions[sid] = sess
            self._by_principal.setdefault(eff_principal, set()).add(sid)
        return sess

    def get(self, session_id: str, *, principal: Optional[str] = None) -> Optional[_McpSession]:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            sess = self._sessions.get(session_id)
            if sess is None:
                return None
            if principal is not None and sess.principal != principal:
                return None
            sess.last_seen = now
            self._sessions.move_to_end(session_id)
            return sess

    def delete(self, session_id: str, *, principal: Optional[str] = None) -> bool:
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                return False
            if principal is not None and sess.principal != principal:
                return False
            return self._remove_locked(session_id) is not None

    def register_inflight(self, session_id: Optional[str], req_id: Any) -> threading.Event:
        """Register an in-flight request cancellation event.

        Stateless requests (`session_id is None`) receive a request-local event that is never
        stored globally, eliminating cross-client stateless cancellation hijacking.
        """
        ev = threading.Event()
        if not session_id:
            return ev
        key = _typed_req_key(req_id)
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is not None:
                if key in sess.cancelled_ids:
                    ev.set()
                sess.inflight[key] = ev
        return ev

    def clear_inflight(self, session_id: Optional[str], req_id: Any) -> None:
        if not session_id:
            return
        key = _typed_req_key(req_id)
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is not None:
                sess.inflight.pop(key, None)

    def mark_cancelled(self, session_id: Optional[str], req_id: Any) -> None:
        if not session_id or req_id is None:
            return
        key = _typed_req_key(req_id)
        now = time.monotonic()
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                return
            sess.cancelled_ids[key] = now
            sess.cancelled_ids.move_to_end(key)
            while len(sess.cancelled_ids) > 256:
                sess.cancelled_ids.popitem(last=False)
            ev = sess.inflight.get(key)
            if ev is not None:
                ev.set()

    def is_cancelled(self, session_id: Optional[str], req_id: Any) -> bool:
        if not session_id or req_id is None:
            return False
        key = _typed_req_key(req_id)
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                return False
            return key in sess.cancelled_ids

    def record_tool_call(self, *, is_error: bool = False) -> None:
        with self._lock:
            self._tool_calls_total += 1
            if is_error:
                self._tool_errors_total += 1

    def stats(self) -> Dict[str, int]:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            return {
                "active_sessions": len(self._sessions),
                "active_principals": len(self._by_principal),
                "tool_calls_total": self._tool_calls_total,
                "tool_errors_total": self._tool_errors_total,
                "quota_rejections_total": self._quota_rejections_total,
            }


# ---------------------------------------------------------------------------
# Resource Reading & Autocompletion
# ---------------------------------------------------------------------------


def _read_resource(rt: ToolRuntime, uri: str) -> Dict[str, Any]:
    clean = (uri or "").strip()
    if not clean.startswith("boresight://") or "\x00" in clean or len(clean) > 512:
        raise ValueError(f"Unsupported or invalid resource URI: {uri!r}")

    parsed = urlparse(clean)
    host = (parsed.netloc or "").strip().lower()
    path_seg = unquote((parsed.path or "").lstrip("/")).strip()

    if host == "stats" and not path_seg:
        payload = {
            "product": APP_NAME,
            "version": __version__,
            "offline": True,
            "tools_count": len(TOOLS),
            "corpus": rt.db.ingest_status(),
            "embeddings": rt.search_engine.stats(),
        }
        return {
            "contents": [
                {
                    "uri": "boresight://stats",
                    "mimeType": "application/json",
                    "text": json.dumps(payload, indent=2, ensure_ascii=False, default=str),
                }
            ]
        }

    if host == "classes" and not path_seg:
        out = rt.execute("boresight_list_classes", {}, caller="mcp_resource", record_audit=False)
        return {
            "contents": [
                {
                    "uri": "boresight://classes",
                    "mimeType": "application/json",
                    "text": json.dumps(out["data"], indent=2, ensure_ascii=False, default=str),
                }
            ]
        }

    if host == "report" and path_seg:
        if not path_seg.isdigit():
            raise ValueError(f"Report resource ID must be numeric (got {path_seg!r}).")
        rid = int(path_seg)
        try:
            out = rt.execute(
                "boresight_get_report",
                {"id": rid, "max_chars": 20000},
                caller="mcp_resource",
                record_audit=False,
            )
        except ToolError as exc:
            raise ResourceNotFoundError(f"boresight://report/{rid}", str(exc)) from exc
        return {
            "contents": [
                {
                    "uri": f"boresight://report/{rid}",
                    "mimeType": "application/json",
                    "text": json.dumps(out["data"], indent=2, ensure_ascii=False, default=str),
                }
            ]
        }

    if host == "cve" and path_seg:
        cid = path_seg.upper()
        try:
            out = rt.execute(
                "boresight_get_cve",
                {"id": cid},
                caller="mcp_resource",
                record_audit=False,
            )
        except ToolError as exc:
            raise ResourceNotFoundError(f"boresight://cve/{cid}", str(exc)) from exc
        return {
            "contents": [
                {
                    "uri": f"boresight://cve/{cid}",
                    "mimeType": "application/json",
                    "text": json.dumps(out["data"], indent=2, ensure_ascii=False, default=str),
                }
            ]
        }

    if host == "program" and path_seg:
        try:
            out = rt.execute(
                "boresight_get_program_history",
                {"program": path_seg, "limit": 10},
                caller="mcp_resource",
                record_audit=False,
            )
        except ToolError as exc:
            raise ResourceNotFoundError(clean, str(exc)) from exc
        return {
            "contents": [
                {
                    "uri": clean,
                    "mimeType": "application/json",
                    "text": json.dumps(out["data"], indent=2, ensure_ascii=False, default=str),
                }
            ]
        }

    raise ResourceNotFoundError(
        clean,
        f"Resource not found: {uri!r}. Supported: boresight://stats, boresight://classes, "
        "boresight://report/{id}, boresight://cve/{id}, boresight://program/{name}.",
    )


def _complete_argument(rt: ToolRuntime, ref: Dict[str, Any], argument: Dict[str, Any]) -> Dict[str, Any]:
    """Autocomplete program, CVE, vulnerability class/topic, format, and policy arguments."""
    arg_name = str(argument.get("name") or "").strip().lower()
    prefix = str(argument.get("value") or "").replace("\x00", "").strip()[:120]
    ref_type = str(ref.get("type") or "")
    ref_name = str(ref.get("name") or ref.get("uri") or "").lower()
    limit = 20

    values: List[str] = []
    total = 0

    if arg_name in ("program", "name", "target") and "cve" not in ref_name:
        pat = escape_like(prefix) if prefix else "%"
        rows = rt.db.fetchall(
            f"SELECT {PROGRAM_SQL} AS prog, COUNT(*) AS n FROM reports "
            f"WHERE {PROGRAM_SQL} IS NOT NULL AND ({PROGRAM_SQL} LIKE ? ESCAPE '\\' OR lower(program) LIKE ? ESCAPE '\\') "
            "GROUP BY 1 ORDER BY n DESC, prog ASC LIMIT 50",
            (pat, pat),
        )
        all_vals = [str(r["prog"]) for r in rows if r["prog"]]
        total = len(all_vals)
        values = all_vals[:limit]

    elif arg_name in ("cve", "cve_id") or (arg_name == "id" and ("cve" in ref_name or ref_type == "ref/resource")):
        pref_up = prefix.upper()
        if pref_up:
            pat = escape_like(pref_up)
            rows = rt.db.fetchall(
                "SELECT id FROM cves WHERE upper(id) LIKE ? ESCAPE '\\' ORDER BY kev DESC, epss DESC NULLS LAST, id DESC LIMIT 50",
                (pat,),
            )
        else:
            rows = rt.db.fetchall(
                "SELECT id FROM cves ORDER BY kev DESC, epss DESC NULLS LAST, id DESC LIMIT 50"
            )
        all_vals = [str(r["id"]) for r in rows]
        total = len(all_vals)
        values = all_vals[:limit]

    elif arg_name in ("class", "vuln_class", "topic", "focus"):
        low = prefix.lower()
        cands: List[str] = []
        seen: Set[str] = set()
        for c in [*CLASSES, OTHER]:
            for label in (c.id, c.name):
                if (not low or low in label.lower()) and label not in seen:
                    seen.add(label)
                    cands.append(label)
        try:
            for t in rt.db.technique_topics():
                tp = str(t["topic"])
                if (not low or low in tp.lower()) and tp not in seen:
                    seen.add(tp)
                    cands.append(tp)
        except Exception as exc:
            _AUDIT_LOGGER.debug("MCP completion technique_topics fallback: %s", exc)
        total = len(cands)
        values = cands[:limit]

    elif arg_name == "format":
        opts = [
            "auto",
            "nuclei",
            "burp",
            "sarif",
            "nmap",
            "sbom",
            "ebpf-sentinel",
            "metamorph",
            "bulkhead",
            "caplock",
            "shearwall",
            "trivy",
            "semgrep",
            "checkov",
            "checksec",
        ]
        matched = [o for o in opts if not prefix or o.startswith(prefix.lower())]
        total = len(matched)
        values = matched[:limit]

    elif arg_name == "fail_on":
        opts = ["none", "kev", "critical", "high", "medium", "low"]
        matched = [o for o in opts if not prefix or o.startswith(prefix.lower())]
        total = len(matched)
        values = matched[:limit]

    return {
        "completion": {
            "values": values,
            "total": total,
            "hasMore": total > len(values),
        }
    }


# ---------------------------------------------------------------------------
# Core JSON-RPC 2.0 Dispatcher (Shared by HTTP & Stdio)
# ---------------------------------------------------------------------------


def handle_rpc_message(
    rt: ToolRuntime,
    msg: Any,
    *,
    caller: str = "mcp_http",
    session_store: Optional[_McpSessionStore] = None,
    session_id: Optional[str] = None,
    auth_enabled: bool = False,
    auth_scopes: Optional[FrozenSet[str]] = None,
    profile: str = "full",
) -> Optional[Dict[str, Any]]:
    """Process one JSON-RPC 2.0 MCP message synchronously."""
    if not isinstance(msg, dict):
        return _fail(None, -32600, "Not a JSON-RPC 2.0 request.")
    if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return _fail(msg.get("id"), -32600, "Not a JSON-RPC 2.0 request.")

    method = msg["method"]
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    active_tools = tools_for_profile(profile)
    active_names = {t.name for t in active_tools}

    if "id" not in msg:
        # Notification handling (no reply)
        if method == "notifications/cancelled" and session_store is not None:
            session_store.mark_cancelled(session_id, params.get("requestId"))
        return None

    req_id = msg.get("id")

    if method != "tools/call" and contains_nul_byte(params):
        return _fail(req_id, -32602, "Invalid params: NUL byte (\\x00) is not permitted.")

    if method == "initialize":
        asked = str(params.get("protocolVersion") or "")
        ver = asked if asked in VERSIONS else DEFAULT_PROTOCOL_VERSION
        return _ok(
            req_id,
            {
                "protocolVersion": ver,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "prompts": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "completions": {},
                },
                "serverInfo": {"name": "boresight", "title": APP_NAME, "version": __version__},
                "instructions": INSTRUCTIONS,
            },
        )

    if method == "ping":
        return _ok(req_id, {})

    if method == "tools/list":
        return _ok(
            req_id,
            {
                "tools": [
                    {
                        "name": t.name,
                        "title": t.title,
                        "description": t.description,
                        "inputSchema": t.input_schema,
                        "outputSchema": getattr(t, "output_schema", None)
                        or _TOOL_OUTPUT_SCHEMAS.get(t.name, {"type": "object", "additionalProperties": True}),
                        "annotations": {
                            "title": t.title,
                            "readOnlyHint": True,
                            "destructiveHint": False,
                            "idempotentHint": True,
                            "openWorldHint": False,
                        },
                    }
                    for t in active_tools
                ]
            },
        )

    if method == "tools/call":
        if session_store is not None and session_store.is_cancelled(session_id, req_id):
            return _fail(req_id, -32800, "Request cancelled.")
        if contains_nul_byte({k: v for k, v in params.items() if k != "arguments"}):
            return _fail(req_id, -32602, "Invalid params: NUL byte (\\x00) is not permitted.")
        raw_name = str(params.get("name") or "")
        tool = rt.resolve_tool(raw_name)
        if not tool or tool.name not in active_names:
            return _fail(
                req_id,
                -32602,
                f'Unknown tool "{raw_name}" for profile "{profile}". Available: {", ".join(t.name for t in active_tools)}.',
            )
        if auth_enabled and tool.name in _PRIVATE_SCOPE_TOOLS:
            eff_scopes = auth_scopes or frozenset()
            if not (eff_scopes & _PRIVATE_ALLOWED_SCOPES):
                if session_store is not None:
                    session_store.record_tool_call(is_error=True)
                return _fail(
                    req_id,
                    -32001,
                    f"API token lacks required 'write', 'private', or 'admin' scope for {tool.name}.",
                    data={"required_scope": "private", "http_status": 403},
                )
        raw_arguments = params.get("arguments")
        if raw_arguments is not None and not isinstance(raw_arguments, dict):
            return _fail(req_id, -32602, "Invalid params: arguments must be a JSON object.")
        arguments = raw_arguments if isinstance(raw_arguments, dict) else {}
        try:
            out = rt.execute(tool.name, arguments, caller=caller, record_audit=True)
            if session_store is not None:
                session_store.record_tool_call(is_error=False)
            structured = out["data"]
            if isinstance(structured, dict) and out.get("receipt"):
                structured = {
                    **structured,
                    "_receipt": {
                        "receipt_id": out["receipt"]["receipt_id"],
                        "receipt_hmac": out["receipt"]["receipt_hmac"],
                    },
                }
            return _ok(
                req_id,
                {
                    "content": [{"type": "text", "text": out["text"]}],
                    "structuredContent": structured,
                    "isError": False,
                },
            )
        except ToolError as exc:
            if session_store is not None:
                session_store.record_tool_call(is_error=True)
            return _ok(req_id, {"content": [{"type": "text", "text": str(exc)}], "isError": True})
        except Exception as exc:
            if session_store is not None:
                session_store.record_tool_call(is_error=True)
            sys.stderr.write(f"[mcp:{caller}] {tool.name} failed: {exc}\n")
            return _ok(
                req_id,
                {
                    "content": [{"type": "text", "text": "The tool failed unexpectedly. Try again or narrow your request."}],
                    "isError": True,
                },
            )

    if method == "resources/list":
        return _ok(req_id, {"resources": list(STATIC_RESOURCES)})

    if method == "resources/templates/list":
        return _ok(req_id, {"resourceTemplates": list(RESOURCE_TEMPLATES)})

    if method == "resources/read":
        uri = str(params.get("uri") or "")
        if not uri:
            return _fail(req_id, -32602, "uri is required for resources/read.")
        try:
            return _ok(req_id, _read_resource(rt, uri))
        except ResourceNotFoundError as exc:
            return _fail(req_id, -32002, str(exc), data={"uri": exc.uri})
        except (ValueError, ToolError) as exc:
            return _fail(req_id, -32602, str(exc))
        except Exception as exc:
            sys.stderr.write(f"[mcp:{caller}] resources/read({uri}) failed: {exc}\n")
            return _fail(req_id, -32603, "Failed to read resource.")

    if method == "prompts/list":
        prompts = _all_prompts()
        return _ok(
            req_id,
            {
                "prompts": [
                    {
                        "name": p["name"],
                        "title": p["title"],
                        "description": p["description"],
                        "arguments": p["arguments"],
                    }
                    for p in prompts
                ]
            },
        )

    if method == "prompts/get":
        prompts = _all_prompts()
        pname = str(params.get("name") or "")
        prompt_def = next((p for p in prompts if p["name"] == pname), None)
        if not prompt_def:
            return _fail(
                req_id,
                -32602,
                f'Unknown prompt "{pname}". Available: {", ".join(p["name"] for p in prompts)}.',
            )
        given = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        missing = [
            x["name"]
            for x in prompt_def["arguments"]
            if x.get("required") and not str(given.get(x["name"]) or "").strip()
        ]
        if missing:
            return _fail(req_id, -32602, f"Missing argument: {', '.join(missing)}.")

        def _arg(key: str) -> str:
            return " ".join(str(given.get(key) or "").split())[:2000]

        rendered = prompt_def["render"](_arg)
        return _ok(
            req_id,
            {
                "description": prompt_def["description"],
                "messages": [{"role": "user", "content": {"type": "text", "text": rendered}}],
            },
        )

    if method == "completion/complete":
        ref = params.get("ref") if isinstance(params.get("ref"), dict) else {}
        argument = params.get("argument") if isinstance(params.get("argument"), dict) else {}
        if not argument.get("name"):
            return _fail(req_id, -32602, "argument.name is required for completion/complete.")
        return _ok(req_id, _complete_argument(rt, ref, argument))

    return _fail(req_id, -32601, f'Method "{method}" is not supported.')


def _apply_stdio_sandbox_if_requested(rt: ToolRuntime) -> None:
    """Engage zero-network ASMIE kernel sandbox on Linux when BORESIGHT_ASMIE_SANDBOX=1."""
    cfg = getattr(rt.db, "settings", None)
    if cfg is None or not getattr(cfg, "asmie_sandbox", False):
        return
    if not sys.platform.startswith("linux"):
        _AUDIT_LOGGER.warning("BORESIGHT_ASMIE_SANDBOX=1 requested on non-Linux platform; sandbox inactive.")
        return

    from ..engine.asmie_runtime import apply_asmie_sandbox, decode_sandbox_layers

    # In read-only corpus mode without writable state DB, engage all 4 layers (incl. Landlock).
    has_writable_state = bool(getattr(rt.db, "has_state_db", False) and not getattr(rt.db, "state_readonly", True))
    is_fully_ro = bool(rt.db.readonly and not has_writable_state)
    if is_fully_ro:
        # Pre-warm native SIMD library and SQLite handle before Landlock restricts filesystem opens
        try:
            rt.db.fetchone("SELECT 1")
            rt.search_engine.stats()
        except Exception as exc:
            _AUDIT_LOGGER.debug("mcp-stdio sandbox pre-warm skipped: %s", exc)
        ro_root = cfg.data_dir
        try:
            rt.db.db_path.resolve().relative_to(cfg.data_dir.resolve())
        except ValueError:
            ro_root = rt.db.db_path.resolve().parent
        res = apply_asmie_sandbox(cfg, readonly_path=ro_root, allow_net_server=False, strict=False)
        if not res.get("active"):
            raise RuntimeError(
                f"BORESIGHT_ASMIE_SANDBOX=1 requested in mcp-stdio, but ASMIE Linux sandbox failed to activate: {res}"
            )
        return

    # Writable DB mode: engage zero-network seccomp + NO_NEW_PRIVS + RLIMIT (skip single-dir Landlock).
    if not cfg.asmie_lib_path.exists() or not cfg.asmie_py_dir.exists():
        raise RuntimeError(
            f"BORESIGHT_ASMIE_SANDBOX=1 requested in mcp-stdio, but ASMIE library not found at {cfg.asmie_lib_path}"
        )
    os.environ["ASMIE_LIB_PATH"] = str(cfg.asmie_lib_path)
    py_dir = str(cfg.asmie_py_dir)
    if py_dir not in sys.path:
        sys.path.insert(0, py_dir)
    import asmie  # type: ignore

    lib = asmie.load_library(cfg.asmie_lib_path)
    flags = asmie.SANDBOX_ALLOW_STDOUT | asmie.SANDBOX_ALLOW_FS_READ
    mask = int(asmie.sandbox_lock(flags=flags, readonly_path=None, lib=lib))
    if mask == 0:
        raise RuntimeError("BORESIGHT_ASMIE_SANDBOX=1 requested in mcp-stdio, but asmie.sandbox_lock returned mask=0.")
    _AUDIT_LOGGER.info(
        "mcp_stdio_sandbox_active",
        extra={"structured": {"event": "mcp_stdio_sandbox_active", "layers": decode_sandbox_layers(mask)}},
    )


def run_stdio_loop(rt: ToolRuntime, *, profile: str = "full") -> int:
    """Run Boresight MCP server over newline-delimited stdin/stdout JSON-RPC 2.0."""
    norm_profile = (profile or "full").strip().lower()
    if norm_profile not in VALID_MCP_PROFILES:
        raise ValueError(f"Unsupported MCP profile {profile!r}. Expected one of: {', '.join(VALID_MCP_PROFILES)}.")
    _apply_stdio_sandbox_if_requested(rt)
    stdin = sys.stdin
    stdout = sys.stdout
    stdio_sessions = _McpSessionStore(max_sessions=4)
    stdio_sess = stdio_sessions.create(DEFAULT_PROTOCOL_VERSION, principal="stdio")
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            resp = _fail(None, -32700, "Parse error: invalid JSON.")
            stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            stdout.flush()
            continue

        if isinstance(payload, list):
            if len(payload) > MAX_BATCH_SIZE:
                resp = _fail(None, -32600, f"A batch may hold at most {MAX_BATCH_SIZE} messages.")
                stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                stdout.flush()
                continue
            out = [
                r
                for r in (
                    handle_rpc_message(
                        rt,
                        m,
                        caller="mcp_stdio",
                        session_store=stdio_sessions,
                        session_id=stdio_sess.session_id,
                        profile=norm_profile,
                    )
                    for m in payload
                )
                if r is not None
            ]
            if out:
                stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
                stdout.flush()
        else:
            resp = handle_rpc_message(
                rt,
                payload,
                caller="mcp_stdio",
                session_store=stdio_sessions,
                session_id=stdio_sess.session_id,
                profile=norm_profile,
            )
            if resp is not None:
                stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                stdout.flush()
    return 0


# ---------------------------------------------------------------------------
# Strict Scheme+Host Origin Allowlist (Independent of Client `Host` Header)
# ---------------------------------------------------------------------------


def _normalize_origin(raw: str) -> Optional[str]:
    try:
        p = urlparse((raw or "").strip())
    except ValueError as exc:
        _AUDIT_LOGGER.debug("Malformed Origin header rejected: %s", exc)
        return None
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    port = p.port
    default_port = 80 if scheme == "http" else 443
    eff_port = port if port is not None else default_port
    if ":" in host:
        host = f"[{host}]"
    return f"{scheme}://{host}:{eff_port}"


def allow_localhost_dev_origins(settings: Any) -> bool:
    """Return True only for local loopback dev binds unless explicitly overridden via BORESIGHT_DEV_CORS."""
    env_raw = os.environ.get("BORESIGHT_DEV_CORS")
    if env_raw is not None and env_raw.strip():
        return env_raw.strip().lower() not in ("0", "false", "no", "off")
    if bool(getattr(settings, "dev_cors", False)):
        return True
    pub_url = getattr(settings, "public_url", None)
    if pub_url and str(pub_url).strip():
        return False
    host = str(getattr(settings, "host", "127.0.0.1") or "127.0.0.1").strip().lower()
    return host in _LOOPBACK_HOSTS


def _origin_allowed(request: Request, settings: Any) -> bool:
    """Validate browser Origin strictly against configured scheme+host allowlist (never trusts Host header)."""
    origin = request.headers.get("origin")
    if not origin:
        return True
    norm = _normalize_origin(origin)
    if norm is None:
        return False

    allowed: Set[str] = set()
    for item in getattr(settings, "allowed_origins", []) or []:
        n = _normalize_origin(str(item))
        if n:
            allowed.add(n)

    pub_url = getattr(settings, "public_url", None)
    if pub_url:
        n = _normalize_origin(str(pub_url))
        if n:
            allowed.add(n)

    if allow_localhost_dev_origins(settings):
        # Server scheme + kernel-bound socket port (from ASGI scope["server"], NOT client Host header)
        server_scheme = str(request.scope.get("scheme") or "http").lower()
        if server_scheme not in ("http", "https"):
            server_scheme = "http"

        loopback_ports: Set[int] = {5173, 8787}
        cfg_port = getattr(settings, "port", None)
        if isinstance(cfg_port, int) and cfg_port > 0:
            loopback_ports.add(cfg_port)
        srv_tuple = request.scope.get("server")
        if isinstance(srv_tuple, (tuple, list)) and len(srv_tuple) >= 2:
            try:
                sp = int(srv_tuple[1])
                if sp > 0:
                    loopback_ports.add(sp)
            except (TypeError, ValueError):
                pass

        for host in ("127.0.0.1", "localhost", "[::1]"):
            for port in loopback_ports:
                allowed.add(f"{server_scheme}://{host}:{port}")

    return norm in allowed


def _sse_message(payload: Dict[str, Any]) -> str:
    return f"event: message\ndata: {json.dumps(payload, ensure_ascii=False, default=str)}\n\n"


async def _run_read(request: Request, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    loop = asyncio.get_running_loop()
    executor = getattr(request.app.state, "read_executor", None)
    return await loop.run_in_executor(executor, functools.partial(fn, *args, **kwargs))


def _request_principal(request: Request) -> str:
    tok_fp = getattr(request.state, "auth_token_fingerprint", None)
    if tok_fp:
        return f"tok:{tok_fp}"
    client_ip = getattr(request.state, "client_ip", None)
    if client_ip:
        return f"ip:{client_ip}"
    client = request.scope.get("client")
    return f"ip:{client[0] if client else 'unknown'}"


# ---------------------------------------------------------------------------
# Streamable HTTP Router (`/api/mcp`)
# ---------------------------------------------------------------------------


def build_mcp_router(session_store: Optional[_McpSessionStore] = None) -> APIRouter:
    router = APIRouter()
    sessions = session_store if session_store is not None else _McpSessionStore()
    setattr(router, "_mcp_sessions", sessions)

    def _validate_protocol_header(request: Request) -> Optional[Response]:
        proto_hdr = request.headers.get("mcp-protocol-version")
        if proto_hdr is not None and proto_hdr.strip() and proto_hdr.strip() not in VERSIONS:
            return JSONResponse(
                _fail(
                    None,
                    -32600,
                    f"Unsupported MCP-Protocol-Version '{proto_hdr.strip()}'. Supported: {', '.join(VERSIONS)}.",
                ),
                status_code=400,
            )
        return None

    @router.post("/api/mcp")
    async def mcp_post(request: Request) -> Response:
        rt: ToolRuntime = request.app.state.tools
        settings = request.app.state.settings
        auth_enabled = bool(getattr(request.app.state, "auth_enabled", False))
        auth_scopes: FrozenSet[str] = getattr(request.state, "auth_scopes", frozenset())
        principal = _request_principal(request)
        principal_filter = principal if auth_enabled else None
        raw_profile = (
            request.query_params.get("profile")
            or getattr(settings, "mcp_profile", "full")
            or "full"
        ).strip().lower()
        if raw_profile not in VALID_MCP_PROFILES:
            return JSONResponse(
                _fail(None, -32602, f"Unsupported MCP profile '{raw_profile}'. Expected one of: {', '.join(VALID_MCP_PROFILES)}."),
                status_code=400,
            )

        if not _origin_allowed(request, settings):
            _AUDIT_LOGGER.warning(
                "mcp_origin_rejected",
                extra={
                    "structured": {
                        "event": "mcp_origin_rejected",
                        "origin": request.headers.get("origin"),
                        "path": "/api/mcp",
                    }
                },
            )
            return JSONResponse(_fail(None, -32000, "Origin not allowed."), status_code=403)

        bad_proto = _validate_protocol_header(request)
        if bad_proto is not None:
            return bad_proto

        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            return JSONResponse(
                _fail(None, -32600, f"Request body exceeds {MAX_BODY_BYTES} byte limit."),
                status_code=413,
            )
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            return JSONResponse(_fail(None, -32700, "Invalid JSON body."), status_code=400)

        # Validate existing Mcp-Session-Id if provided (enforcing principal ownership when auth enabled)
        req_sid = (request.headers.get("mcp-session-id") or "").strip() or None
        active_sess: Optional[_McpSession] = None
        if req_sid is not None:
            active_sess = sessions.get(req_sid, principal=principal_filter)
            if active_sess is None:
                return JSONResponse(
                    _fail(None, -32001, "MCP session not found or expired."),
                    status_code=404,
                )

        if isinstance(body, list):
            if len(body) > MAX_BATCH_SIZE:
                return JSONResponse(
                    _fail(None, -32600, f"A batch may hold at most {MAX_BATCH_SIZE} messages."),
                    status_code=400,
                )

            def _run_batch() -> Tuple[List[Dict[str, Any]], Optional[str]]:
                out_list: List[Dict[str, Any]] = []
                init_ver: Optional[str] = None
                for m in body:
                    r = handle_rpc_message(
                        rt,
                        m,
                        caller="mcp_http",
                        session_store=sessions,
                        session_id=req_sid,
                        auth_enabled=auth_enabled,
                        auth_scopes=auth_scopes,
                        profile=raw_profile,
                    )
                    if r is not None:
                        out_list.append(r)
                        if isinstance(m, dict) and m.get("method") == "initialize" and "result" in r:
                            init_ver = str(r["result"].get("protocolVersion") or DEFAULT_PROTOCOL_VERSION)
                return out_list, init_ver

            results, init_ver = await _run_read(request, _run_batch)
            resp_headers: Dict[str, str] = {}
            if init_ver and req_sid is None:
                try:
                    new_sess = sessions.create(init_ver, principal=principal)
                except McpSessionQuotaError as exc:
                    return JSONResponse(
                        _fail(None, -32029, str(exc)),
                        status_code=429,
                        headers={"Retry-After": "60"},
                    )
                resp_headers["Mcp-Session-Id"] = new_sess.session_id
                resp_headers["MCP-Protocol-Version"] = new_sess.protocol_version
            elif active_sess is not None:
                resp_headers["Mcp-Session-Id"] = active_sess.session_id
                resp_headers["MCP-Protocol-Version"] = active_sess.protocol_version
            return JSONResponse(results, headers=resp_headers) if results else Response(status_code=202, headers=resp_headers)

        # Check whether client accepts SSE streaming for single requests
        accept_hdr = (request.headers.get("accept") or "").lower()
        wants_sse = (
            "text/event-stream" in accept_hdr
            and isinstance(body, dict)
            and "id" in body
            and isinstance(body.get("method"), str)
        )

        # Pre-check private tool scope before starting an SSE stream so HTTP 403 is returned cleanly
        if (
            auth_enabled
            and isinstance(body, dict)
            and body.get("method") == "tools/call"
            and isinstance(body.get("params"), dict)
        ):
            tdef = rt.resolve_tool(str(body["params"].get("name") or ""))
            if tdef and tdef.name in _PRIVATE_SCOPE_TOOLS and not (auth_scopes & _PRIVATE_ALLOWED_SCOPES):
                sessions.record_tool_call(is_error=True)
                return JSONResponse(
                    _fail(
                        body.get("id"),
                        -32001,
                        f"API token lacks required 'write', 'private', or 'admin' scope for {tdef.name}.",
                        data={"required_scope": "private"},
                    ),
                    status_code=403,
                    headers={"WWW-Authenticate": 'Bearer realm="boresight", error="insufficient_scope", scope="private"'},
                )

        if wants_sse and body.get("method") == "tools/call":
            req_id = body.get("id")
            params = body.get("params") if isinstance(body.get("params"), dict) else {}
            meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
            progress_token = meta.get("progressToken")
            tool_name = str(params.get("name") or "")

            sse_headers: Dict[str, str] = {"Cache-Control": "no-cache"}
            if active_sess is not None:
                sse_headers["Mcp-Session-Id"] = active_sess.session_id
                sse_headers["MCP-Protocol-Version"] = active_sess.protocol_version
            else:
                sse_headers["MCP-Protocol-Version"] = (
                    (request.headers.get("mcp-protocol-version") or "").strip() or DEFAULT_PROTOCOL_VERSION
                )

            async def _sse_tool_call() -> AsyncIterator[str]:
                cancel_ev = sessions.register_inflight(req_sid, req_id)
                try:
                    if cancel_ev.is_set():
                        yield _sse_message(_fail(req_id, -32800, "Request cancelled."))
                        return
                    if progress_token is not None:
                        yield _sse_message(
                            {
                                "jsonrpc": "2.0",
                                "method": "notifications/progress",
                                "params": {
                                    "progressToken": progress_token,
                                    "progress": 0,
                                    "total": 100,
                                    "message": f"Starting {tool_name or 'tool'}...",
                                },
                            }
                        )

                    loop = asyncio.get_running_loop()
                    executor = getattr(request.app.state, "read_executor", None)
                    fut = loop.run_in_executor(
                        executor,
                        functools.partial(
                            handle_rpc_message,
                            rt,
                            body,
                            caller="mcp_http",
                            session_store=sessions,
                            session_id=req_sid,
                            auth_enabled=auth_enabled,
                            auth_scopes=auth_scopes,
                            profile=raw_profile,
                        ),
                    )

                    # Emit staged progress notifications for long-running workflows (`hunt` / `enrich`) while awaiting
                    is_long = any(k in tool_name.lower() for k in ("hunt", "enrich"))
                    emitted_stage = 0
                    started = time.monotonic()
                    while not fut.done():
                        if cancel_ev.is_set():
                            yield _sse_message(_fail(req_id, -32800, "Request cancelled."))
                            return
                        if await request.is_disconnected():
                            cancel_ev.set()
                            return
                        if progress_token is not None and is_long:
                            elapsed = time.monotonic() - started
                            if emitted_stage == 0 and elapsed >= 0.05:
                                emitted_stage = 1
                                yield _sse_message(
                                    {
                                        "jsonrpc": "2.0",
                                        "method": "notifications/progress",
                                        "params": {
                                            "progressToken": progress_token,
                                            "progress": 35,
                                            "total": 100,
                                            "message": f"Querying local corpus for {tool_name}...",
                                        },
                                    }
                                )
                            elif emitted_stage == 1 and elapsed >= 0.25:
                                emitted_stage = 2
                                yield _sse_message(
                                    {
                                        "jsonrpc": "2.0",
                                        "method": "notifications/progress",
                                        "params": {
                                            "progressToken": progress_token,
                                            "progress": 75,
                                            "total": 100,
                                            "message": f"Enriching results for {tool_name}...",
                                        },
                                    }
                                )
                        await asyncio.sleep(0.05)

                    res_msg = await fut
                    if cancel_ev.is_set():
                        yield _sse_message(_fail(req_id, -32800, "Request cancelled."))
                        return
                    if progress_token is not None:
                        yield _sse_message(
                            {
                                "jsonrpc": "2.0",
                                "method": "notifications/progress",
                                "params": {
                                    "progressToken": progress_token,
                                    "progress": 100,
                                    "total": 100,
                                    "message": f"Completed {tool_name or 'tool'}.",
                                },
                            }
                        )
                    if res_msg is not None:
                        yield _sse_message(res_msg)
                finally:
                    sessions.clear_inflight(req_sid, req_id)

            return StreamingResponse(_sse_tool_call(), media_type="text/event-stream", headers=sse_headers)

        res = await _run_read(
            request,
            handle_rpc_message,
            rt,
            body,
            caller="mcp_http",
            session_store=sessions,
            session_id=req_sid,
            auth_enabled=auth_enabled,
            auth_scopes=auth_scopes,
            profile=raw_profile,
        )

        resp_headers = {}
        if isinstance(body, dict) and body.get("method") == "initialize" and isinstance(res, dict) and "result" in res:
            ver = str(res["result"].get("protocolVersion") or DEFAULT_PROTOCOL_VERSION)
            try:
                new_sess = sessions.create(ver, principal=principal)
            except McpSessionQuotaError as exc:
                return JSONResponse(
                    _fail(body.get("id"), -32029, str(exc)),
                    status_code=429,
                    headers={"Retry-After": "60"},
                )
            resp_headers["Mcp-Session-Id"] = new_sess.session_id
            resp_headers["MCP-Protocol-Version"] = new_sess.protocol_version
        elif active_sess is not None:
            resp_headers["Mcp-Session-Id"] = active_sess.session_id
            resp_headers["MCP-Protocol-Version"] = active_sess.protocol_version

        if res is None:
            return Response(status_code=202, headers=resp_headers)

        if isinstance(res, dict) and isinstance(res.get("error"), dict):
            err_data = res["error"].get("data")
            if isinstance(err_data, dict) and err_data.get("http_status") == 403:
                return JSONResponse(
                    res,
                    status_code=403,
                    headers={
                        **resp_headers,
                        "WWW-Authenticate": 'Bearer realm="boresight", error="insufficient_scope", scope="private"',
                    },
                )

        if wants_sse:
            async def _sse_single() -> AsyncIterator[str]:
                yield _sse_message(res)

            return StreamingResponse(_sse_single(), media_type="text/event-stream", headers=resp_headers)

        return JSONResponse(res, headers=resp_headers)

    @router.delete("/api/mcp")
    async def mcp_delete(request: Request) -> Response:
        settings = request.app.state.settings
        auth_enabled = bool(getattr(request.app.state, "auth_enabled", False))
        principal_filter = _request_principal(request) if auth_enabled else None
        if not _origin_allowed(request, settings):
            _AUDIT_LOGGER.warning(
                "mcp_origin_rejected",
                extra={"structured": {"event": "mcp_origin_rejected", "origin": request.headers.get("origin"), "path": "/api/mcp"}},
            )
            return JSONResponse(_fail(None, -32000, "Origin not allowed."), status_code=403)

        bad_proto = _validate_protocol_header(request)
        if bad_proto is not None:
            return bad_proto

        sid = (request.headers.get("mcp-session-id") or "").strip()
        if not sid:
            return JSONResponse(
                _fail(None, -32600, "Mcp-Session-Id header is required to terminate a session."),
                status_code=400,
            )
        if not sessions.delete(sid, principal=principal_filter):
            return JSONResponse(_fail(None, -32001, "MCP session not found or already terminated."), status_code=404)
        return Response(status_code=204)

    @router.get("/api/mcp")
    async def mcp_get_not_allowed() -> Response:
        return Response(status_code=405, headers={"Allow": "POST, DELETE"})

    return router
