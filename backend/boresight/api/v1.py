"""Boresight REST v1 API: OpenAPI 3.1, Hybrid Search, Hunt, Profile, Enrich (+ Diff), Ask, ReAct Agent,
Triage (LLM + Deterministic), Custom Docs, Engagements Workspace, Receipts (+ Verify),
System Ops (Health/Doctor/Verify-Pack/Models) & 20 Tools."""

from __future__ import annotations

import asyncio
import functools
import hashlib
import hmac
import html
import importlib
import inspect
import io
import json
import logging
import re
import threading
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Dict, FrozenSet, List, Optional, Tuple

from fastapi import APIRouter, Body, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .. import APP_NAME, __version__
from ..core.custom_docs import delete_custom_doc, get_custom_doc, list_custom_docs, upsert_custom_doc
from ..core.db import Database
from ..core.ecosystem import (
    VALID_ECOSYSTEM_TARGETS as _VALID_ECOSYSTEM_TARGETS,
    export_ecosystem,
    normalize_target as _normalize_ecosystem_target,
)
from ..core.tools import INSTRUCTIONS, TOOLS, ToolError, ToolRuntime
from ..core.workflows import MAX_ENRICH_BYTES, correlate_attack_chain, enrich_findings, hunt_target, profile_target
from ..engine import receipts as receipts_mod
from ..engine.agent import (
    delete_session,
    get_session_detail,
    list_sessions,
    run_agent_stream,
    run_ask_stream,
    run_ask_sync_payload,
    run_triage,
)
from ..engine.asmie_runtime import AsmiePoolTimeoutError, AsmieRuntime
from ..engine.embeddings import HybridSearchEngine
from ..engine.receipts import list_receipts, record_receipt, verify_session_chain

_VALID_TRIAGE_TEMPLATES = ("h1", "bugcrowd", "intigriti", "jira", "ghsa")
_VALID_ENGAGEMENT_STATUSES = ("active", "paused", "completed", "archived")
_VALID_ARTIFACT_KINDS = ("hunt", "enrich", "triage", "report", "cve", "note", "session", "custom")
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_PRIORITY_RANK = {"P0-KEV": 4, "P0": 4, "P1-HIGH": 3, "P1": 3, "P2-MED": 2, "P2": 2, "P3-INFO": 1, "P3": 1}
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "none": 0}
_PRIVATE_ALLOWED_SCOPES: FrozenSet[str] = frozenset({"write", "private", "admin"})
_WIN_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")
_POSIX_HOST_PREFIX_RE = re.compile(r"^/(?:home|Users|var|opt|tmp|etc|run|srv)/")
_AUDIT_LOGGER = logging.getLogger("boresight.audit")


def _record_pool_timeout(request: Request) -> None:
    metrics = getattr(request.app.state, "metrics", None)
    inc_fn = getattr(metrics, "inc_asmie_pool_timeout", None)
    if callable(inc_fn):
        inc_fn()


def _caller_has_private_scope(request: Request) -> bool:
    if not bool(getattr(request.app.state, "auth_enabled", False)):
        return True
    scopes = getattr(request.state, "auth_scopes", frozenset())
    return bool(scopes & _PRIVATE_ALLOWED_SCOPES)


def _caller_is_admin(request: Request) -> bool:
    if not bool(getattr(request.app.state, "auth_enabled", False)):
        return True
    scopes = getattr(request.state, "auth_scopes", frozenset())
    return "admin" in scopes


def _strip_host_paths(obj: Any, *, parent_key: str = "") -> Any:
    """Recursively redact absolute host filesystem paths from health telemetry for non-admin callers."""
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            out[k] = _strip_host_paths(v, parent_key=str(k).lower())
        return out
    if isinstance(obj, list):
        return [_strip_host_paths(x, parent_key=parent_key) for x in obj]
    if isinstance(obj, str):
        s = obj.strip()
        is_abs = s.startswith("/") or bool(_WIN_PATH_RE.match(s))
        if is_abs and (
            any(tok in parent_key for tok in ("path", "dir", "file", "root", "socket", "pack"))
            or bool(_POSIX_HOST_PREFIX_RE.match(s))
        ):
            return Path(s).name or "redacted"
    return obj


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _sse_event(event: str, data: Any) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False, default=str)}\n\n"


async def _run_read(request: Request, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    loop = asyncio.get_running_loop()
    executor = getattr(request.app.state, "read_executor", None)
    return await loop.run_in_executor(executor, functools.partial(fn, *args, **kwargs))


async def _watch_disconnect(request: Request, cancel: threading.Event) -> None:
    try:
        while not cancel.is_set():
            if await request.is_disconnected():
                cancel.set()
                return
            await asyncio.sleep(0.15)
    except asyncio.CancelledError:
        return
    except Exception:
        return


# ---------------------------------------------------------------------------
# Request Models (Bounded Schemas)
# ---------------------------------------------------------------------------


class SemanticSearchBody(BaseModel):
    query: str = Field(..., min_length=1, max_length=4096)
    scope: str = "all"
    source: Optional[str] = Field(default=None, max_length=128)
    mode: str = "hybrid"
    rrf_k: Optional[int] = Field(default=None, ge=1, le=500)
    alpha: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    topic: Optional[str] = Field(default=None, max_length=200)
    program: Optional[str] = Field(default=None, max_length=200)
    min_severity: Optional[str] = Field(default=None, max_length=32)
    status: Optional[str] = Field(default=None, max_length=64)
    limit: int = Field(default=10, ge=1, le=50)


class AskBody(BaseModel):
    question: str = Field(..., min_length=1, max_length=4096)
    program: Optional[str] = Field(default=None, max_length=200)
    topic: Optional[str] = Field(default=None, max_length=200)
    scope: str = "all"
    mode: str = "hybrid"
    limit: int = Field(default=6, ge=1, le=20)
    max_tokens: int = Field(default=512, ge=32, le=2048)
    temperature: float = Field(default=0.15, ge=0.0, le=1.5)
    stream: bool = True


class AgentRunBody(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=4096)
    session_id: Optional[str] = Field(default=None, max_length=128)
    mode: str = "agent"
    program: Optional[str] = Field(default=None, max_length=200)
    max_steps: int = Field(default=3, ge=1, le=6)
    max_tokens: int = Field(default=640, ge=64, le=2048)
    temperature: float = Field(default=0.15, ge=0.0, le=1.5)
    stream: bool = True
    allow_private_docs: bool = False


class TriageBody(BaseModel):
    title: str = Field(..., min_length=1, max_length=600)
    description: str = Field(default="", max_length=16_384)
    program: Optional[str] = Field(default=None, max_length=200)
    weakness: Optional[str] = Field(default=None, max_length=200)
    severity_claim: Optional[str] = Field(default=None, max_length=32)
    cvss_vector: Optional[str] = Field(default=None, max_length=160)
    cvss_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    template: str = Field(default="h1", max_length=32)
    engagement: Optional[str] = Field(default=None, max_length=128)


class HuntBody(BaseModel):
    target: str = Field(..., min_length=1, max_length=200)
    focus: Optional[str] = Field(default=None, max_length=240)
    technologies: Optional[List[str]] = Field(default=None, max_length=15)
    limit: int = Field(default=8, ge=1, le=20)


class ProfileBody(BaseModel):
    target: str = Field(..., min_length=1, max_length=200)
    technologies: Optional[List[str]] = Field(default=None, max_length=15)
    ports: Optional[List[Any]] = Field(default=None, max_length=40)
    cwes: Optional[List[str]] = Field(default=None, max_length=15)
    subdomains: Optional[List[str]] = Field(default=None, max_length=50)
    program: Optional[str] = Field(default=None, max_length=200)
    limit: int = Field(default=6, ge=1, le=20)


class CorrelateChainBody(BaseModel):
    seed: str = Field(..., min_length=1, max_length=300)
    vuln_class: Optional[str] = Field(default=None, max_length=64)
    limit: int = Field(default=6, ge=1, le=15)


class EnrichDiffBody(BaseModel):
    baseline: str = Field(..., min_length=1)
    current: str = Field(..., min_length=1)
    format: str = Field(default="auto", max_length=32)
    fail_on: str = Field(default="none", max_length=32)
    fail_on_new: bool = False
    epss_threshold_pct: float = Field(default=50.0, ge=0.0, le=100.0)
    limit: int = Field(default=3, ge=1, le=10)


class CustomDocBody(BaseModel):
    slug: str = Field(..., min_length=1, max_length=128)
    title: str = Field(..., min_length=1, max_length=400)
    content: str = Field(..., min_length=1, max_length=200_000)
    program: Optional[str] = Field(default=None, max_length=200)
    vuln_class: Optional[str] = Field(default=None, max_length=64)
    severity: Optional[str] = Field(default=None, max_length=32)
    tags: List[str] = Field(default_factory=list, max_length=32)
    source_path: Optional[str] = Field(default=None, max_length=512)

    @field_validator("tags")
    @classmethod
    def _validate_tags(cls, value: List[str]) -> List[str]:
        if len(value) > 32:
            raise ValueError("tags may contain at most 32 items.")
        cleaned: List[str] = []
        for raw in value:
            s = str(raw).replace("\x00", "").strip()
            if not s:
                continue
            if len(s) > 64:
                raise ValueError("Each tag must be at most 64 characters.")
            cleaned.append(s)
        return cleaned


class EngagementCreateBody(BaseModel):
    slug: str = Field(..., min_length=1, max_length=128)
    name: Optional[str] = Field(default=None, max_length=240)
    title: Optional[str] = Field(default=None, max_length=240)
    target: Optional[str] = Field(default=None, max_length=240)
    program: Optional[str] = Field(default=None, max_length=200)
    scope: Optional[Any] = None
    status: str = Field(default="active", max_length=32)
    notes: Optional[str] = Field(default=None, max_length=50_000)


class EngagementUpdateBody(BaseModel):
    name: Optional[str] = Field(default=None, max_length=240)
    title: Optional[str] = Field(default=None, max_length=240)
    target: Optional[str] = Field(default=None, max_length=240)
    program: Optional[str] = Field(default=None, max_length=200)
    scope: Optional[Any] = None
    status: Optional[str] = Field(default=None, max_length=32)
    notes: Optional[str] = Field(default=None, max_length=50_000)


class EngagementArtifactBody(BaseModel):
    kind: str = Field(default="custom", max_length=32)
    title: str = Field(..., min_length=1, max_length=400)
    ref_id: Optional[str] = Field(default=None, max_length=128)
    payload: Optional[Any] = None
    content_md: Optional[str] = Field(default=None, max_length=200_000)


class ReceiptRotateBody(BaseModel):
    label: Optional[str] = Field(default=None, max_length=64)


class EcosystemExportBody(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    target_name: Optional[str] = Field(default=None, alias="target", max_length=200)
    program: Optional[str] = Field(default=None, max_length=200)
    vuln_class: Optional[str] = Field(default=None, max_length=100)
    protection: Optional[str] = Field(default=None, max_length=100)
    focus: Optional[str] = Field(default=None, max_length=240)
    technologies: Optional[List[str]] = Field(default=None, max_length=15)
    scenario: Optional[str] = Field(default=None, max_length=2000)
    engagement: Optional[str] = Field(default=None, max_length=128)
    limit: int = Field(default=3, ge=1, le=20)
    validate_schema: bool = Field(default=True, alias="validate")


# ---------------------------------------------------------------------------
# Diff Helpers (Policy Gate + Escalation Delta Normalization)
# ---------------------------------------------------------------------------


def _normalize_escalated_item(item: Dict[str, Any], prev: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    d = dict(item)
    prev_pri = d.get("previous_priority") or d.get("prev_priority") or (prev.get("priority") if prev else None)
    cur_pri = d.get("priority")
    prev_sev = d.get("previous_severity") or (
        (prev.get("effective_severity") or prev.get("severity")) if prev else None
    )
    cur_sev = d.get("effective_severity") or d.get("severity")
    prev_kev = bool(d.get("previous_kev_active")) if "previous_kev_active" in d else bool(prev.get("kev_active") if prev else False)
    cur_kev = bool(d.get("kev_active"))

    if prev_pri is not None:
        d["previous_priority"] = prev_pri
        d["prev_priority"] = prev_pri
    if prev_sev is not None:
        d["previous_severity"] = prev_sev
    d["previous_kev_active"] = prev_kev

    if "epss_delta" not in d and prev is not None:
        p_epss = prev.get("max_epss_pct") if prev.get("max_epss_pct") is not None else prev.get("epss_pct")
        c_epss = d.get("max_epss_pct") if d.get("max_epss_pct") is not None else d.get("epss_pct")
        if p_epss is not None and c_epss is not None:
            try:
                d["epss_delta"] = round(float(c_epss) - float(p_epss), 2)
            except (TypeError, ValueError):
                pass

    if not d.get("reason"):
        reasons: List[str] = []
        if cur_kev and not prev_kev:
            reasons.append("Added to CISA KEV")
        if prev_pri and cur_pri and str(prev_pri) != str(cur_pri):
            reasons.append(f"Priority {prev_pri} -> {cur_pri}")
        if prev_sev and cur_sev and str(prev_sev).lower() != str(cur_sev).lower():
            reasons.append(f"Severity {prev_sev} -> {cur_sev}")
        if d.get("epss_delta") is not None and float(d["epss_delta"]) > 0:
            reasons.append(f"EPSS +{d['epss_delta']}%")
        d["reason"] = "; ".join(reasons) if reasons else "Risk escalated"
    return d


def _finding_fingerprint(f: Dict[str, Any]) -> str:
    rule = str(f.get("rule_id") or f.get("cve_id") or "").strip().lower()
    target = str(f.get("target") or "").strip().lower()
    title = str(f.get("title") or "").strip().lower()
    cves = sorted(str(c).upper() for c in (f.get("cves") or []))
    if f.get("cve_id") and str(f["cve_id"]).upper() not in cves:
        cves.append(str(f["cve_id"]).upper())
    raw = json.dumps([rule, target, title, cves], separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _maybe_pre_enriched(payload: str) -> Optional[Dict[str, Any]]:
    s = (payload or "").strip()
    if not s.startswith("{"):
        return None
    try:
        obj = json.loads(s)
    except Exception:
        return None
    if isinstance(obj, dict) and isinstance(obj.get("findings"), list) and "format_detected" in obj:
        return obj
    return None


def _run_enrich_diff_sync(
    rt: ToolRuntime,
    db: Database,
    body: EnrichDiffBody,
) -> Dict[str, Any]:
    from ..core import workflows as wf_mod

    t0 = time.perf_counter()
    eff_lim = max(1, min(10, int(body.limit)))

    base_res = _maybe_pre_enriched(body.baseline)
    if base_res is None:
        base_res = enrich_findings(
            rt,
            body.baseline,
            fmt=body.format,
            max_bytes=MAX_ENRICH_BYTES,
            limit=eff_lim,
            fail_on="none",
            epss_threshold_pct=body.epss_threshold_pct,
        )

    curr_res = _maybe_pre_enriched(body.current)
    if curr_res is None:
        curr_res = enrich_findings(
            rt,
            body.current,
            fmt=body.format,
            max_bytes=MAX_ENRICH_BYTES,
            limit=eff_lim,
            fail_on=body.fail_on,
            epss_threshold_pct=body.epss_threshold_pct,
        )

    wf_diff = getattr(wf_mod, "diff_findings", None)
    diff_out: Optional[Dict[str, Any]] = None
    if callable(wf_diff):
        sig = inspect.signature(wf_diff)
        kwargs: Dict[str, Any] = {}
        if "fail_on_new" in sig.parameters:
            kwargs["fail_on_new"] = body.fail_on_new
        if "fail_on" in sig.parameters:
            kwargs["fail_on"] = body.fail_on
        if "epss_threshold_pct" in sig.parameters:
            kwargs["epss_threshold_pct"] = body.epss_threshold_pct
        cand = wf_diff(base_res, curr_res, **kwargs)
        if isinstance(cand, dict) and "new" in cand and "fixed" in cand:
            diff_out = dict(cand)

    base_findings = list(base_res.get("findings") or [])
    curr_findings = list(curr_res.get("findings") or [])
    base_map: Dict[str, Dict[str, Any]] = {
        str(f.get("fingerprint") or _finding_fingerprint(f)): f for f in base_findings
    }
    curr_map: Dict[str, Dict[str, Any]] = {
        str(f.get("fingerprint") or _finding_fingerprint(f)): f for f in curr_findings
    }

    if diff_out is None:
        new_items: List[Dict[str, Any]] = []
        escalated_items: List[Dict[str, Any]] = []
        persisting_items: List[Dict[str, Any]] = []
        fixed_items: List[Dict[str, Any]] = []

        for fp, cf in curr_map.items():
            bf = base_map.get(fp)
            if bf is None:
                new_items.append({**cf, "fingerprint": fp, "diff_status": "NEW"})
            else:
                b_pri = _PRIORITY_RANK.get(str(bf.get("priority") or "").upper(), 0)
                c_pri = _PRIORITY_RANK.get(str(cf.get("priority") or "").upper(), 0)
                b_sev = _SEV_RANK.get(str(bf.get("effective_severity") or bf.get("severity") or "").lower(), 0)
                c_sev = _SEV_RANK.get(str(cf.get("effective_severity") or cf.get("severity") or "").lower(), 0)
                b_kev = bool(bf.get("kev_active"))
                c_kev = bool(cf.get("kev_active"))
                if c_pri > b_pri or c_sev > b_sev or (c_kev and not b_kev):
                    escalated_items.append(
                        _normalize_escalated_item(
                            {
                                **cf,
                                "fingerprint": fp,
                                "diff_status": "ESCALATED",
                                "previous_priority": bf.get("priority"),
                                "previous_severity": bf.get("effective_severity") or bf.get("severity"),
                                "previous_kev_active": b_kev,
                            },
                            bf,
                        )
                    )
                else:
                    persisting_items.append({**cf, "fingerprint": fp, "diff_status": "PERSISTING"})

        for fp, bf in base_map.items():
            if fp not in curr_map:
                fixed_items.append({**bf, "fingerprint": fp, "diff_status": "FIXED"})

        diff_out = {
            "summary": {
                "baseline_count": len(base_findings),
                "current_count": len(curr_findings),
                "new_count": len(new_items),
                "escalated_count": len(escalated_items),
                "persisting_count": len(persisting_items),
                "fixed_count": len(fixed_items),
                "fail_on": body.fail_on,
                "fail_on_new": body.fail_on_new,
                "epss_threshold_pct": body.epss_threshold_pct,
                "policy_passed": True,
            },
            "new": new_items,
            "escalated": escalated_items,
            "persisting": persisting_items,
            "fixed": fixed_items,
            "baseline_summary": base_res.get("summary"),
            "current_summary": curr_res.get("summary"),
        }

    # Normalize escalated deltas & enforce fail_on + epss_threshold_pct + fail_on_new gates
    diff_out["escalated"] = [
        _normalize_escalated_item(item, base_map.get(str(item.get("fingerprint") or "")))
        for item in (diff_out.get("escalated") or [])
    ]
    summary = dict(diff_out.get("summary") or {})
    curr_summary = curr_res.get("summary") or {}
    curr_violations = list(curr_summary.get("policy_violations") or [])
    diff_violations = list(diff_out.get("policy_violations") or summary.get("policy_violations") or [])
    seen_viol = {json.dumps(v, sort_keys=True, default=str) for v in diff_violations}
    for v in curr_violations:
        key = json.dumps(v, sort_keys=True, default=str)
        if key not in seen_viol:
            seen_viol.add(key)
            diff_violations.append(v)

    if body.fail_on_new:
        for item in list(diff_out.get("new") or []) + list(diff_out.get("escalated") or []):
            v_item = {
                "rule_id": item.get("rule_id") or item.get("cve_id") or item.get("fingerprint"),
                "title": item.get("title") or "Untitled finding",
                "priority": item.get("priority") or "P3-INFO",
                "severity": item.get("effective_severity") or item.get("severity") or "info",
                "target": item.get("target") or "",
                "reason": f"{item.get('diff_status', 'NEW')} finding triggered fail_on_new gate",
            }
            key = json.dumps(v_item, sort_keys=True, default=str)
            if key not in seen_viol:
                seen_viol.add(key)
                diff_violations.append(v_item)

    curr_policy_passed = bool(curr_summary.get("policy_passed", True))
    diff_policy_passed = bool(summary.get("policy_passed", True))
    if not curr_policy_passed:
        diff_policy_passed = False
    if body.fail_on_new and (len(diff_out.get("new") or []) > 0 or len(diff_out.get("escalated") or []) > 0):
        diff_policy_passed = False
    if diff_violations and (body.fail_on.strip().lower() != "none" or body.fail_on_new):
        diff_policy_passed = False

    summary["fail_on"] = body.fail_on
    summary["fail_on_new"] = bool(body.fail_on_new)
    summary["epss_threshold_pct"] = float(body.epss_threshold_pct)
    summary["policy_passed"] = diff_policy_passed
    summary["policy_violations"] = diff_violations
    diff_out["summary"] = summary
    diff_out["policy_violations"] = diff_violations
    diff_out.setdefault("baseline_summary", base_res.get("summary"))
    diff_out.setdefault("current_summary", curr_res.get("summary"))

    if not diff_out.get("markdown"):
        md_lines = [
            "# Boresight Scan Diff Report",
            "",
            f"- **Baseline findings**: {summary.get('baseline_count', len(base_findings))}",
            f"- **Current findings**: {summary.get('current_count', len(curr_findings))}",
            f"- **New**: {summary.get('new_count', 0)} | **Escalated**: {summary.get('escalated_count', 0)} | "
            f"**Persisting**: {summary.get('persisting_count', 0)} | **Fixed**: {summary.get('fixed_count', 0)}",
            f"- **Policy Gate**: `{'PASS' if diff_policy_passed else 'FAIL'}` "
            f"(fail_on={body.fail_on}, fail_on_new={body.fail_on_new}, epss_threshold_pct={body.epss_threshold_pct})",
        ]
        if diff_out.get("new"):
            md_lines.append("\n## New Findings")
            for item in diff_out["new"][:25]:
                md_lines.append(f"- **[{item.get('priority')}]** {item.get('title')} (`{item.get('target') or '-'}`)")
        if diff_out.get("escalated"):
            md_lines.append("\n## Escalated Findings")
            for item in diff_out["escalated"][:25]:
                md_lines.append(
                    f"- **[{item.get('previous_priority')} -> {item.get('priority')}]** {item.get('title')} ({item.get('reason')})"
                )
        if diff_out.get("fixed"):
            md_lines.append("\n## Fixed Findings")
            for item in diff_out["fixed"][:25]:
                md_lines.append(f"- ~~{item.get('title')}~~ (`{item.get('target') or '-'}`)")
        diff_out["markdown"] = "\n".join(md_lines) + "\n"

    rcpt = record_receipt(
        db,
        caller="rest",
        tool_name="boresight_enrich_diff",
        args={
            "format": body.format,
            "fail_on": body.fail_on,
            "fail_on_new": body.fail_on_new,
            "epss_threshold_pct": body.epss_threshold_pct,
        },
        result={k: v for k, v in summary.items() if k != "policy_violations"},
        duration_ms=int((time.perf_counter() - t0) * 1000),
        summary=f"Diff: +{summary.get('new_count', 0)} new, {summary.get('escalated_count', 0)} escalated, -{summary.get('fixed_count', 0)} fixed",
    )
    return {**diff_out, "receipt": rcpt}


# ---------------------------------------------------------------------------
# Engagements Workspace Helpers (Direct `db.*` Delegation)
# ---------------------------------------------------------------------------


def _format_engagement_row(row: Dict[str, Any]) -> Dict[str, Any]:
    d = dict(row)
    scope_val = d.get("scope")
    if scope_val is None and "scope_json" in d:
        raw_s = d.pop("scope_json", None)
        if raw_s:
            try:
                scope_val = json.loads(raw_s)
            except Exception:
                scope_val = raw_s
        else:
            scope_val = []
    else:
        d.pop("scope_json", None)
    name = str(d.get("name") or d.get("title") or d.get("slug") or "")
    d["name"] = name
    d["title"] = name
    d["scope"] = scope_val if scope_val is not None else []
    d["artifact_count"] = int(d.get("artifact_count") or 0)
    return d


def _format_artifact_row(row: Dict[str, Any]) -> Dict[str, Any]:
    d = dict(row)
    payload_val = d.get("payload")
    if payload_val is None and "payload_json" in d:
        raw_p = d.pop("payload_json", None)
        if raw_p:
            try:
                payload_val = json.loads(raw_p)
            except Exception:
                payload_val = raw_p
    else:
        d.pop("payload_json", None)
    d["payload"] = payload_val
    return d


def _list_engagements(
    db: Database,
    *,
    status: Optional[str],
    program: Optional[str],
    limit: int,
    offset: int,
) -> Dict[str, Any]:
    """Delegate directly to canonical `db.list_engagements(status=..., program=...)` with zero silent fallbacks."""
    res = db.list_engagements(status=status, program=program, limit=limit, offset=offset)
    return {
        "total": int(res.get("total", len(res.get("engagements") or []))),
        "engagements": [_format_engagement_row(x) for x in (res.get("engagements") or [])],
    }


def _get_engagement(db: Database, slug: str) -> Optional[Dict[str, Any]]:
    res = db.get_engagement(slug)
    if res is None:
        return None
    raw_eng = res.get("engagement") if isinstance(res.get("engagement"), dict) else res
    eng = _format_engagement_row(raw_eng)
    arts = [_format_artifact_row(a) for a in (res.get("artifacts") or [])]
    eng["artifact_count"] = len(arts)
    return {**eng, "engagement": eng, "artifacts": arts}


def _upsert_engagement(db: Database, body: EngagementCreateBody) -> Dict[str, Any]:
    if db.readonly and not (getattr(db, "has_state_db", False) and not getattr(db, "state_readonly", True)):
        raise PermissionError("Database is opened in read-only mode")

    name = (body.name or body.title or "").strip()
    if not name:
        raise ValueError("name (or title) must be non-empty.")
    status = (body.status or "active").strip().lower()
    if status not in _VALID_ENGAGEMENT_STATUSES:
        raise ValueError(f"status must be one of {', '.join(_VALID_ENGAGEMENT_STATUSES)}.")

    res = db.upsert_engagement(
        slug=body.slug,
        name=name,
        target=body.target,
        program=body.program,
        scope=body.scope,
        status=status,
        notes=body.notes,
    )
    return _format_engagement_row(res)


def _update_engagement(db: Database, slug: str, body: EngagementUpdateBody) -> Optional[Dict[str, Any]]:
    if db.readonly and not (getattr(db, "has_state_db", False) and not getattr(db, "state_readonly", True)):
        raise PermissionError("Database is opened in read-only mode")

    fields_set = set(body.model_fields_set)
    eff_name = body.name if "name" in fields_set else (body.title if "title" in fields_set else None)
    if eff_name is not None and not eff_name.strip():
        raise ValueError("name must be non-empty.")
    eff_status: Optional[str] = None
    if "status" in fields_set and body.status is not None:
        eff_status = body.status.strip().lower()
        if eff_status not in _VALID_ENGAGEMENT_STATUSES:
            raise ValueError(f"status must be one of {', '.join(_VALID_ENGAGEMENT_STATUSES)}.")

    res = db.update_engagement(
        slug,
        name=eff_name,
        target=body.target if "target" in fields_set else None,
        program=body.program if "program" in fields_set else None,
        scope=body.scope if "scope" in fields_set else None,
        status=eff_status,
        notes=body.notes if "notes" in fields_set else None,
    )
    return _format_engagement_row(res) if isinstance(res, dict) else None


def _add_engagement_artifact(db: Database, slug: str, body: EngagementArtifactBody) -> Optional[Dict[str, Any]]:
    if db.readonly and not (getattr(db, "has_state_db", False) and not getattr(db, "state_readonly", True)):
        raise PermissionError("Database is opened in read-only mode")

    kind = (body.kind or "custom").strip().lower()
    if kind not in _VALID_ARTIFACT_KINDS:
        raise ValueError(f"kind must be one of {', '.join(_VALID_ARTIFACT_KINDS)}.")

    try:
        res = db.add_engagement_artifact(
            slug,
            kind=kind,
            title=body.title.strip(),
            ref_id=body.ref_id,
            payload=body.payload,
            content_md=body.content_md,
        )
    except KeyError:
        return None
    return _format_artifact_row(res)


def _delete_engagement(db: Database, slug: str) -> bool:
    if db.readonly and not (getattr(db, "has_state_db", False) and not getattr(db, "state_readonly", True)):
        raise PermissionError("Database is opened in read-only mode")
    return bool(db.delete_engagement(slug))


def _delete_engagement_artifact(db: Database, slug: str, artifact_id: int) -> bool:
    if db.readonly and not (getattr(db, "has_state_db", False) and not getattr(db, "state_readonly", True)):
        raise PermissionError("Database is opened in read-only mode")
    return bool(db.delete_engagement_artifact(slug, int(artifact_id)))


# ---------------------------------------------------------------------------
# Signed Offline Engagement Evidence Bundle Builder (`.zip`)
# ---------------------------------------------------------------------------

_VERIFY_BUNDLE_PY = '''#!/usr/bin/env python3
"""Zero-dependency standalone verifier for Boresight signed offline evidence bundles.

Usage:
    python3 verify_bundle.py
    python3 verify_bundle.py --zip boresight-engagement-demo-bundle.zip
    python3 verify_bundle.py --key-file /path/to/.receipt_key
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
import zipfile
from pathlib import Path


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_files(bundle_dir: Path | None, zip_path: Path | None) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    if zip_path is not None:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for info in zf.infolist():
                if not info.is_dir():
                    files[info.filename] = zf.read(info.filename)
        return files
    assert bundle_dir is not None
    for p in sorted(bundle_dir.rglob("*")):
        if p.is_file():
            files[p.relative_to(bundle_dir).as_posix()] = p.read_bytes()
    return files


def verify_bundle(files: dict[str, bytes], key_file: Path | None = None) -> int:
    if "SHA256SUMS" not in files:
        print("FAIL: SHA256SUMS missing from bundle", file=sys.stderr)
        return 1

    checked = 0
    errors: list[str] = []
    for raw_line in files["SHA256SUMS"].decode("utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            errors.append(f"Malformed SHA256SUMS line: {line!r}")
            continue
        expected_hex, rel_name = parts[0].lower(), parts[1].lstrip("*").strip()
        if rel_name not in files:
            errors.append(f"Missing file listed in SHA256SUMS: {rel_name}")
            continue
        actual_hex = _sha256_bytes(files[rel_name])
        if not hmac.compare_digest(actual_hex, expected_hex):
            errors.append(f"SHA-256 mismatch for {rel_name}: expected {expected_hex}, got {actual_hex}")
        checked += 1

    if "bundle_manifest.json" in files:
        try:
            manifest = json.loads(files["bundle_manifest.json"].decode("utf-8"))
        except Exception as exc:
            errors.append(f"Invalid bundle_manifest.json: {exc}")
            manifest = {}
        for fname, meta in (manifest.get("files") or {}).items():
            if fname not in files:
                errors.append(f"Manifest file missing: {fname}")
                continue
            exp_h = str(meta.get("sha256") or "").lower()
            act_h = _sha256_bytes(files[fname])
            if exp_h and not hmac.compare_digest(act_h, exp_h):
                errors.append(f"Manifest digest mismatch for {fname}")

        if key_file is not None and manifest.get("signed") and manifest.get("bundle_hmac_sha256"):
            raw_key = key_file.read_bytes()
            signing_payload = json.dumps(
                {
                    "schema": manifest.get("schema"),
                    "engagement_slug": manifest.get("engagement_slug"),
                    "generated_at": manifest.get("generated_at"),
                    "files": manifest.get("files"),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            exp_mac = hmac.new(raw_key, signing_payload, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(exp_mac, str(manifest["bundle_hmac_sha256"])):
                errors.append("HMAC-SHA256 bundle signature verification FAILED")

    if errors:
        for e in errors:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1

    print(f"OK: verified {checked} file(s) in Boresight evidence bundle.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify a Boresight signed offline evidence bundle.")
    ap.add_argument("--zip", dest="zip_path", type=Path, default=None, help="Path to bundle .zip archive")
    ap.add_argument("--dir", dest="bundle_dir", type=Path, default=None, help="Path to extracted bundle directory")
    ap.add_argument("--key-file", dest="key_file", type=Path, default=None, help="Optional .receipt_key for HMAC check")
    args = ap.parse_args()
    bundle_dir = args.bundle_dir or (None if args.zip_path else Path(__file__).resolve().parent)
    files = _load_files(bundle_dir, args.zip_path)
    return verify_bundle(files, key_file=args.key_file)


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _build_engagement_bundle_zip(db: Database, slug: str) -> Optional[Tuple[bytes, str]]:
    """Build a deterministic, signed, zero-CDN offline evidence bundle `.zip` for an engagement."""
    detail = _get_engagement(db, slug)
    if detail is None:
        return None
    eng = detail["engagement"]
    artifacts: List[Dict[str, Any]] = list(detail.get("artifacts") or [])
    generated_at = _now_iso()

    # Collect receipt verification + recent receipts
    receipt_verify = _verify_receipts(db, session_id=None)
    receipts_listing = list_receipts(db, limit=200, offset=0)
    receipt_rows = list(receipts_listing.get("receipts") or receipts_listing.get("rows") or [])

    # Aggregate SARIF 2.1.0 results from pinned enrich/triage artifacts
    sarif_results: List[Dict[str, Any]] = []
    sarif_rules: Dict[str, Dict[str, Any]] = {}
    kind_counts: Dict[str, int] = {}
    priority_counts: Dict[str, int] = {"P0-KEV": 0, "P1-HIGH": 0, "P2-MED": 0, "P3-INFO": 0}

    for art in artifacts:
        k = str(art.get("kind") or "custom")
        kind_counts[k] = kind_counts.get(k, 0) + 1
        payload = art.get("payload")
        if isinstance(payload, dict):
            # Pull embedded SARIF runs if present
            if isinstance(payload.get("sarif"), dict):
                for run in payload["sarif"].get("runs") or []:
                    if isinstance(run, dict):
                        for res in run.get("results") or []:
                            if isinstance(res, dict):
                                sarif_results.append(res)
            # Pull enriched findings list
            findings = payload.get("findings")
            if isinstance(findings, list):
                for f in findings:
                    if not isinstance(f, dict):
                        continue
                    pri = str(f.get("priority") or "P3-INFO").upper()
                    if pri in priority_counts:
                        priority_counts[pri] += 1
                    rid = str(f.get("rule_id") or f.get("cve_id") or f.get("fingerprint") or "boresight-finding")
                    if rid not in sarif_rules:
                        sarif_rules[rid] = {
                            "id": rid,
                            "name": str(f.get("title") or rid)[:120],
                            "shortDescription": {"text": str(f.get("title") or rid)[:240]},
                        }
                    if not payload.get("sarif"):
                        sev = str(f.get("effective_severity") or f.get("severity") or "info").lower()
                        level = "error" if sev in ("critical", "high") else ("warning" if sev == "medium" else "note")
                        sarif_results.append(
                            {
                                "ruleId": rid,
                                "level": level,
                                "message": {"text": str(f.get("title") or rid)},
                                "locations": [
                                    {"physicalLocation": {"artifactLocation": {"uri": str(f.get("target") or slug)}}}
                                ],
                            }
                        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": APP_NAME,
                        "version": __version__,
                        "rules": list(sarif_rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }

    # 1. Executive Markdown
    md_lines: List[str] = [
        f"# {eng['name']} - Offline Evidence Bundle",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Engagement Slug** | `{eng['slug']}` |",
        f"| **Status** | `{eng.get('status', 'active')}` |",
        f"| **Target** | `{eng.get('target') or '-'}` |",
        f"| **Program** | `{eng.get('program') or '-'}` |",
        f"| **Pinned Artifacts** | {len(artifacts)} |",
        f"| **Receipt Chain** | `{'VALID' if receipt_verify.get('ok') else 'INVALID'}` ({receipt_verify.get('checked', 0)} checked) |",
        f"| **Generated (UTC)** | `{generated_at}` |",
        "",
    ]
    if eng.get("notes"):
        md_lines.extend(["## Operator Notes", "", str(eng["notes"]).strip(), ""])
    md_lines.extend(
        [
            "## Artifact Inventory",
            "",
            "| # | Kind | Title | Ref ID | SHA-256 (16) | Created |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for art in artifacts:
        sha16 = str(art.get("content_sha256") or "")[:16] or "-"
        t_clean = str(art.get("title") or "").replace("|", "\\|")
        md_lines.append(
            f"| {art.get('id', '-')} | `{art.get('kind', 'custom')}` | {t_clean} | `{art.get('ref_id') or '-'}` | `{sha16}` | `{art.get('created_at') or '-'}` |"
        )
    if not artifacts:
        md_lines.append("| - | - | No pinned artifacts yet. | - | - | - |")

    for art in artifacts:
        if art.get("content_md"):
            md_lines.extend(
                [
                    "",
                    f"## Artifact #{art.get('id')}: {art.get('title')} (`{art.get('kind')}`)",
                    "",
                    str(art["content_md"]).strip(),
                ]
            )
    executive_md = "\n".join(md_lines).strip() + "\n"

    # 2. Self-contained Print-Styled Zero-CDN HTML (with inline SVG bar chart)
    esc = html.escape
    max_bar = max(1, max(kind_counts.values(), default=1), max(priority_counts.values(), default=1))
    svg_bars: List[str] = []
    bar_items = [(k, v) for k, v in sorted(kind_counts.items())] or [("artifacts", 0)]
    y_pos = 16
    for lbl, cnt in bar_items[:8]:
        w = max(4, int(220 * (cnt / max_bar))) if cnt > 0 else 4
        svg_bars.append(
            f'<text x="0" y="{y_pos + 12}" fill="#334155" font-size="11" font-family="monospace">{esc(lbl)}</text>'
            f'<rect x="100" y="{y_pos}" width="{w}" height="14" rx="2" fill="#e05320" />'
            f'<text x="{108 + w}" y="{y_pos + 11}" fill="#0f172a" font-size="11" font-family="monospace">{cnt}</text>'
        )
        y_pos += 22
    svg_chart = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="380" height="{max(44, y_pos + 6)}" '
        f'viewBox="0 0 380 {max(44, y_pos + 6)}" role="img" aria-label="Pinned artifact distribution">'
        + "".join(svg_bars)
        + "</svg>"
    )
    art_rows_html = "".join(
        f"<tr><td>{esc(str(a.get('id', '-')))}</td><td><code>{esc(str(a.get('kind', 'custom')))}</code></td>"
        f"<td>{esc(str(a.get('title', '')))}</td><td><code>{esc(str(a.get('ref_id') or '-'))}</code></td>"
        f"<td><code>{esc(str(a.get('content_sha256') or '')[:16] or '-')}</code></td></tr>"
        for a in artifacts
    ) or '<tr><td colspan="5">No pinned artifacts recorded.</td></tr>'

    executive_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{esc(eng['name'])} - Boresight Evidence Bundle</title>
<style>
  :root {{ --ink: #0f172a; --muted: #475569; --line: #cbd5e1; --bg: #ffffff; --panel: #f8fafc; --accent: #c2410c; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 28px; background: var(--bg); color: var(--ink); font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; line-height: 1.5; }}
  main {{ max-width: 920px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px; font-size: 1.6rem; }}
  h2 {{ margin: 24px 0 8px; font-size: 1.05rem; color: var(--accent); text-transform: uppercase; letter-spacing: 0.06em; }}
  .meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; margin: 16px 0 20px; }}
  .card {{ background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 10px 12px; }}
  .card b {{ display: block; font-size: 0.72rem; text-transform: uppercase; color: var(--muted); }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 8px; }}
  th, td {{ text-align: left; padding: 8px 10px; border: 1px solid var(--line); font-size: 0.86rem; vertical-align: top; }}
  th {{ background: var(--panel); font-size: 0.76rem; text-transform: uppercase; color: var(--muted); }}
  pre {{ white-space: pre-wrap; background: var(--panel); border: 1px solid var(--line); padding: 12px; border-radius: 6px; font-size: 0.84rem; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; }}
  @media print {{
    body {{ padding: 0; }}
    .card, table, pre {{ break-inside: avoid; }}
  }}
</style>
</head>
<body>
<main>
  <h1>{esc(eng['name'])}</h1>
  <p style="color: var(--muted); margin: 0;">Offline Evidence Bundle generated by {esc(APP_NAME)} v{esc(__version__)} at {esc(generated_at)}</p>
  <div class="meta">
    <div class="card"><b>Slug</b><code>{esc(eng['slug'])}</code></div>
    <div class="card"><b>Status</b><code>{esc(str(eng.get('status') or 'active'))}</code></div>
    <div class="card"><b>Target</b><code>{esc(str(eng.get('target') or '-'))}</code></div>
    <div class="card"><b>Program</b><code>{esc(str(eng.get('program') or '-'))}</code></div>
    <div class="card"><b>Artifacts</b>{len(artifacts)}</div>
    <div class="card"><b>Receipt Chain</b>{'VALID' if receipt_verify.get('ok') else 'INVALID'} ({int(receipt_verify.get('checked', 0))})</div>
  </div>
  <h2>Artifact Distribution</h2>
  <div>{svg_chart}</div>
  <h2>Pinned Artifacts</h2>
  <table>
    <thead><tr><th>ID</th><th>Kind</th><th>Title</th><th>Ref</th><th>SHA-256</th></tr></thead>
    <tbody>{art_rows_html}</tbody>
  </table>
  {f'<h2>Operator Notes</h2><pre>{esc(str(eng["notes"]))}</pre>' if eng.get('notes') else ''}
</main>
</body>
</html>
"""

    engagement_json = json.dumps(
        {"engagement": eng, "artifacts": artifacts, "generated_at": generated_at},
        indent=2,
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    ) + "\n"
    sarif_json = json.dumps(sarif_doc, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n"
    receipts_json = json.dumps(
        {"verification": receipt_verify, "receipts": receipt_rows, "generated_at": generated_at},
        indent=2,
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    ) + "\n"

    payload_files: Dict[str, bytes] = {
        "engagement.json": engagement_json.encode("utf-8"),
        "executive_report.html": executive_html.encode("utf-8"),
        "executive_report.md": executive_md.encode("utf-8"),
        "findings.sarif.json": sarif_json.encode("utf-8"),
        "receipts_ledger.json": receipts_json.encode("utf-8"),
    }

    manifest_files_meta = {
        name: {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
        for name, data in sorted(payload_files.items())
    }

    # Sign bundle manifest with local receipt HMAC key when present
    key_id: Optional[str] = None
    bundle_hmac: Optional[str] = None
    try:
        key_path = receipts_mod._key_path_for(db)
        active_kid, keys = receipts_mod.load_keyring(
            key_path,
            readonly=bool(getattr(db, "state_readonly", db.readonly)),
            create_if_missing=not bool(getattr(db, "state_readonly", db.readonly)),
        )
        if active_kid and active_kid in keys:
            key_id = active_kid
            signing_payload = json.dumps(
                {
                    "schema": "boresight-evidence-bundle-v1",
                    "engagement_slug": eng["slug"],
                    "generated_at": generated_at,
                    "files": manifest_files_meta,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            bundle_hmac = hmac.new(keys[active_kid], signing_payload, hashlib.sha256).hexdigest()
    except Exception:
        key_id = None
        bundle_hmac = None

    manifest_doc = {
        "schema": "boresight-evidence-bundle-v1",
        "product": APP_NAME,
        "version": __version__,
        "engagement_slug": eng["slug"],
        "generated_at": generated_at,
        "signed": bundle_hmac is not None,
        "key_id": key_id,
        "bundle_hmac_sha256": bundle_hmac,
        "files": manifest_files_meta,
    }
    manifest_bytes = (json.dumps(manifest_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    payload_files["bundle_manifest.json"] = manifest_bytes

    sums_lines = [
        f"{hashlib.sha256(payload_files[name]).hexdigest()}  {name}"
        for name in sorted(payload_files.keys())
    ]
    payload_files["SHA256SUMS"] = ("\n".join(sums_lines) + "\n").encode("utf-8")
    payload_files["verify_bundle.py"] = _VERIFY_BUNDLE_PY.encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(payload_files.keys()):
            zi = zipfile.ZipInfo(filename=name, date_time=(2025, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (0o755 if name == "verify_bundle.py" else 0o644) << 16
            zf.writestr(zi, payload_files[name])

    filename = f"boresight-engagement-{eng['slug']}-bundle.zip"
    return buf.getvalue(), filename


# ---------------------------------------------------------------------------
# Ecosystem Interoperability Export Helper (`core/ecosystem.py`)
# ---------------------------------------------------------------------------


def _run_ecosystem_export_sync(
    rt: ToolRuntime,
    db: Database,
    target_tool: str,
    body: EcosystemExportBody,
) -> Dict[str, Any]:
    """Export schema-validated xonoxitron ecosystem payload via `boresight.core.ecosystem`."""
    t0 = time.perf_counter()
    clean_target = _normalize_ecosystem_target(target_tool)
    if clean_target not in _VALID_ECOSYSTEM_TARGETS:
        raise ValueError(
            f"Unsupported export target '{target_tool}'. Expected one of: {', '.join(_VALID_ECOSYSTEM_TARGETS)}."
        )

    subject = (body.program or body.target_name or "").strip()
    if not subject and body.engagement:
        eng = _get_engagement(db, body.engagement)
        if eng:
            subject = str(eng.get("program") or eng.get("target") or eng.get("name") or "").strip()
    if not subject:
        subject = "Shopify"

    eff_class = (body.vuln_class or body.focus or "SSRF").strip() or "SSRF"
    eff_scenario = (
        body.scenario
        or body.focus
        or f"{eff_class} security assessment and prior-art synthesis for {subject}"
    ).strip()
    eff_protection = (body.protection or eff_class.lower()).strip() or "ssrf"

    out = export_ecosystem(
        rt,
        clean_target,
        program=subject,
        scenario=eff_scenario,
        vuln_class=eff_class,
        protection=eff_protection,
        technologies=body.technologies,
        limit=body.limit,
        validate=body.validate_schema,
    )

    rcpt = record_receipt(
        db,
        caller="rest",
        tool_name=f"boresight_export_{clean_target.replace('-', '_')}",
        args={"target": clean_target, "program": subject, "vuln_class": eff_class},
        result={"target": clean_target, "schema": out.get("schema") if isinstance(out, dict) else None},
        duration_ms=int((time.perf_counter() - t0) * 1000),
        summary=f"Exported {clean_target} payload for {subject}",
    )
    return {**out, "receipt": rcpt}


# ---------------------------------------------------------------------------
# Receipt Chain Verification Helper
# ---------------------------------------------------------------------------


def _verify_receipts(db: Database, session_id: Optional[str] = None) -> Dict[str, Any]:
    vc_fn = getattr(receipts_mod, "verify_chain", None)
    if callable(vc_fn):
        res = vc_fn(db, session_id=session_id)
        if isinstance(res, dict):
            return {
                "ok": bool(res.get("ok", res.get("chain_valid", False))),
                "chain_valid": bool(res.get("chain_valid", res.get("ok", False))),
                "checked": int(res.get("checked", res.get("count", 0))),
                "count": int(res.get("count", res.get("checked", 0))),
                "broken_ids": list(res.get("broken_ids", res.get("broken", []))),
                "broken": list(res.get("broken", res.get("broken_ids", []))),
                "key_ids": list(res.get("key_ids", [])),
                "session_id": res.get("session_id", session_id),
                "scope": res.get("scope", "session" if session_id else "global"),
            }

    if session_id:
        res = verify_session_chain(db, session_id)
        return {
            "ok": bool(res.get("chain_valid", False)),
            "chain_valid": bool(res.get("chain_valid", False)),
            "checked": int(res.get("count", 0)),
            "count": int(res.get("count", 0)),
            "broken_ids": list(res.get("broken", [])),
            "broken": list(res.get("broken", [])),
            "key_ids": [],
            "session_id": session_id,
            "scope": "session",
        }

    # Global fallback: verify every distinct session chain in tool_receipts
    sids = [
        str(r["session_id"])
        for r in db.fetchall("SELECT DISTINCT session_id FROM tool_receipts WHERE session_id IS NOT NULL")
    ]
    total_checked = 0
    broken_all: List[str] = []
    for sid in sids:
        sub = verify_session_chain(db, sid)
        total_checked += int(sub.get("count", 0))
        if not sub.get("chain_valid", True):
            broken_all.extend(sub.get("broken") or [f"{sid}:invalid"])
    non_sess = int(db.fetchone("SELECT COUNT(*) AS n FROM tool_receipts WHERE session_id IS NULL")["n"])
    total_checked += non_sess
    return {
        "ok": len(broken_all) == 0,
        "chain_valid": len(broken_all) == 0,
        "checked": total_checked,
        "count": total_checked,
        "broken_ids": broken_all,
        "broken": broken_all,
        "key_ids": [],
        "session_id": None,
        "scope": "global",
    }


# ---------------------------------------------------------------------------
# REST v1 Router
# ---------------------------------------------------------------------------


def build_v1_router() -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["boresight-v1"])

    @router.get("/openapi.json")
    async def v1_openapi(request: Request) -> Dict[str, Any]:
        settings = request.app.state.settings
        base = settings.public_url or str(request.base_url).rstrip("/")
        paths: Dict[str, Any] = {}
        for t in TOOLS:
            short = t.short_name
            paths[f"/api/v1/{short}"] = {
                "post": {
                    "operationId": short,
                    "summary": t.title,
                    "description": t.description,
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": t.input_schema}},
                    },
                    "responses": {
                        "200": {
                            "description": "Result",
                            "content": {"application/json": {"schema": {"type": "object", "additionalProperties": True}}},
                        },
                        "400": {"description": "Validation error with `error` message."},
                    },
                }
            }
        spec: Dict[str, Any] = {
            "openapi": "3.1.0",
            "info": {"title": APP_NAME, "version": __version__, "description": INSTRUCTIONS},
            "servers": [{"url": base}],
            "paths": paths,
            "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        }
        if getattr(request.app.state, "auth_enabled", False) or settings.api_token:
            spec["security"] = [{"bearer": []}]
        return spec

    # ---- First-Class Target Attack Dossier (`/api/v1/hunt`) ----
    @router.post("/hunt")
    async def hunt_endpoint(body: HuntBody, request: Request) -> Dict[str, Any]:
        rt: ToolRuntime = request.app.state.tools
        db: Database = request.app.state.db

        def _work() -> Dict[str, Any]:
            t0 = time.perf_counter()
            data = hunt_target(
                rt,
                body.target,
                focus=body.focus,
                tech=body.technologies,
                limit=body.limit,
            )
            rcpt = record_receipt(
                db,
                caller="rest",
                tool_name="boresight_hunt_target",
                args=body.model_dump(exclude_none=True),
                result=data["summary"],
                duration_ms=int((time.perf_counter() - t0) * 1000),
                summary=f"Hunt dossier for {data['matched_program'] or body.target}",
            )
            return {**data, "receipt": rcpt}

        try:
            return await _run_read(request, _work)
        except (ToolError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ---- First-Class Empirical Target-Surface Profiler & Chain Correlator (`/api/v1/profile`, `/api/v1/correlate`) ----
    @router.post("/profile")
    async def profile_endpoint(body: ProfileBody, request: Request) -> Dict[str, Any]:
        rt: ToolRuntime = request.app.state.tools
        db: Database = request.app.state.db

        def _work() -> Dict[str, Any]:
            t0 = time.perf_counter()
            data = profile_target(
                rt,
                body.target,
                technologies=body.technologies,
                ports=body.ports,
                cwes=body.cwes,
                subdomains=body.subdomains,
                program=body.program,
                limit=body.limit,
            )
            rcpt = record_receipt(
                db,
                caller="rest",
                tool_name="boresight_profile_target",
                args=body.model_dump(exclude_none=True),
                result=data["summary"],
                duration_ms=int((time.perf_counter() - t0) * 1000),
                summary=f"Target risk profile for {body.target} ({data['risk_tier']} {data['risk_score']}/100)",
            )
            return {**data, "receipt": rcpt}

        try:
            return await _run_read(request, _work)
        except (ToolError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/correlate")
    async def correlate_endpoint(body: CorrelateChainBody, request: Request) -> Dict[str, Any]:
        rt: ToolRuntime = request.app.state.tools
        db: Database = request.app.state.db

        def _work() -> Dict[str, Any]:
            t0 = time.perf_counter()
            data = correlate_attack_chain(
                rt,
                body.seed,
                vuln_class=body.vuln_class,
                limit=body.limit,
            )
            rcpt = record_receipt(
                db,
                caller="rest",
                tool_name="boresight_correlate_attack_chain",
                args=body.model_dump(exclude_none=True),
                result={"vuln_class": data["vuln_class"], "edges": len(data["entity_graph_edges"])},
                duration_ms=int((time.perf_counter() - t0) * 1000),
                summary=f"Attack-chain correlation for {body.seed[:80]} ({data['vuln_class']})",
            )
            return {**data, "receipt": rcpt}

        try:
            return await _run_read(request, _work)
        except (ToolError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ---- First-Class Scanner & SBOM Enrichment (`/api/v1/enrich` & `/api/v1/enrich/diff`) ----
    @router.post("/enrich")
    async def enrich_endpoint(
        request: Request,
        format: str = Query(default="auto", max_length=32),
        fail_on: str = Query(default="none", max_length=32),
        epss_threshold_pct: float = Query(default=50.0, ge=0.0, le=100.0),
        include_review: bool = Query(default=False),
        limit: int = Query(default=3, ge=1, le=10),
    ) -> Dict[str, Any]:
        rt: ToolRuntime = request.app.state.tools
        db: Database = request.app.state.db
        raw = await request.body()
        if len(raw) > MAX_ENRICH_BYTES:
            raise HTTPException(status_code=413, detail=f"Payload exceeds maximum limit of {MAX_ENRICH_BYTES:,} bytes.")
        if not raw.strip():
            raise HTTPException(status_code=400, detail="Request body must be non-empty.")

        payload_data: str | bytes = raw
        eff_fmt = format
        eff_fail = fail_on
        eff_epss = epss_threshold_pct
        eff_lim = limit
        eff_inc_review = include_review

        ctype = (request.headers.get("content-type") or "").lower()
        if "application/json" in ctype:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except ValueError:
                parsed = None
            # Distinguish wrapper `{content: "...", format?: ...}` from raw SARIF/SBOM/Nuclei JSON
            if isinstance(parsed, dict) and isinstance(parsed.get("content"), str) and "runs" not in parsed and "bomFormat" not in parsed:
                payload_data = parsed["content"]
                if parsed.get("format"):
                    eff_fmt = str(parsed["format"])
                if parsed.get("fail_on"):
                    eff_fail = str(parsed["fail_on"])
                if parsed.get("epss_threshold_pct") is not None:
                    try:
                        eff_epss = float(parsed["epss_threshold_pct"])
                    except (TypeError, ValueError):
                        pass
                if parsed.get("include_review") is not None:
                    eff_inc_review = bool(parsed["include_review"])
                if parsed.get("limit") is not None:
                    try:
                        eff_lim = int(parsed["limit"])
                    except (TypeError, ValueError):
                        pass

        # Consistently clamp both query and JSON wrapper limits (`1 <= limit <= 10`)
        eff_lim = max(1, min(10, int(eff_lim)))
        eff_epss = max(0.0, min(100.0, float(eff_epss)))

        def _work() -> Dict[str, Any]:
            t0 = time.perf_counter()
            data = enrich_findings(
                rt,
                payload_data,
                fmt=eff_fmt,
                max_bytes=MAX_ENRICH_BYTES,
                limit=eff_lim,
                fail_on=eff_fail,
                epss_threshold_pct=eff_epss,
                include_review=eff_inc_review,
            )
            rcpt = record_receipt(
                db,
                caller="rest",
                tool_name="boresight_enrich_findings",
                args={"format": eff_fmt, "fail_on": eff_fail, "limit": eff_lim, "bytes": len(raw)},
                result=data["summary"],
                duration_ms=int((time.perf_counter() - t0) * 1000),
                summary=f"Enriched {data['summary']['total_findings']} {data['format_detected']} findings",
            )
            return {**data, "receipt": rcpt}

        try:
            return await _run_read(request, _work)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/enrich/diff")
    async def enrich_diff_endpoint(body: EnrichDiffBody, request: Request) -> Dict[str, Any]:
        rt: ToolRuntime = request.app.state.tools
        db: Database = request.app.state.db
        try:
            return await _run_read(request, _run_enrich_diff_sync, rt, db, body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ---- Hybrid Semantic + BM25 RRF Search ----
    @router.post("/semantic_search")
    async def semantic_search_post(body: SemanticSearchBody, request: Request) -> Dict[str, Any]:
        if not body.query.strip():
            raise HTTPException(status_code=400, detail="query must be non-empty.")
        if body.scope.strip().lower() == "custom_docs" and not _caller_has_private_scope(request):
            raise HTTPException(
                status_code=403,
                detail="API token lacks required 'write', 'private', or 'admin' scope for custom_docs.",
                headers={"WWW-Authenticate": 'Bearer realm="boresight", error="insufficient_scope", scope="private"'},
            )
        se: HybridSearchEngine = request.app.state.search_engine
        db: Database = request.app.state.db

        def _work() -> Dict[str, Any]:
            t0 = time.perf_counter()
            res = se.hybrid_search(
                body.query,
                scope=body.scope,
                source=body.source,
                mode=body.mode,
                rrf_k=body.rrf_k,
                alpha=body.alpha,
                topic=body.topic,
                program=body.program,
                min_severity=body.min_severity,
                status=body.status,
                limit=body.limit,
            )
            rcpt = record_receipt(
                db,
                caller="rest",
                tool_name="boresight_semantic_search",
                args=body.model_dump(exclude_none=True),
                result={"count": len(res["results"]), "mode": res["effective_mode"]},
                duration_ms=int((time.perf_counter() - t0) * 1000),
                summary=f"{len(res['results'])} {res['effective_mode']} hits for {body.query[:120]}",
            )
            return {**res, "receipt": rcpt}

        try:
            return await _run_read(request, _work)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/semantic_search")
    async def semantic_search_get(
        request: Request,
        query: str = Query(..., alias="query", min_length=1, max_length=4096),
        scope: str = Query(default="all", max_length=32),
        source: Optional[str] = Query(default=None, max_length=128),
        mode: str = Query(default="hybrid", max_length=32),
        rrf_k: Optional[int] = Query(default=None, ge=1, le=500),
        alpha: Optional[float] = Query(default=None, ge=0.0, le=1.0),
        topic: Optional[str] = Query(default=None, max_length=200),
        program: Optional[str] = Query(default=None, max_length=200),
        min_severity: Optional[str] = Query(default=None, max_length=32),
        status: Optional[str] = Query(default=None, max_length=64),
        limit: int = Query(default=10, ge=1, le=50),
    ) -> Dict[str, Any]:
        if not query.strip():
            raise HTTPException(status_code=400, detail="query must be non-empty.")
        body = SemanticSearchBody(
            query=query,
            scope=scope,
            source=source,
            mode=mode,
            rrf_k=rrf_k,
            alpha=alpha,
            topic=topic,
            program=program,
            min_severity=min_severity,
            status=status,
            limit=limit,
        )
        return await semantic_search_post(body, request)

    @router.get("/similar/{report_id}")
    async def similar_reports(
        report_id: int,
        request: Request,
        limit: int = Query(default=8, ge=1, le=30),
    ) -> Dict[str, Any]:
        if report_id <= 0:
            raise HTTPException(status_code=400, detail="report_id must be a positive integer.")
        se: HybridSearchEngine = request.app.state.search_engine
        res = await _run_read(request, se.similar_reports, report_id, limit=limit)
        if not res.get("found"):
            raise HTTPException(status_code=404, detail=f"Report {report_id} not found.")
        return res

    # ---- Grounded Local Q&A (/ask) ----
    @router.post("/ask")
    async def ask_endpoint(body: AskBody, request: Request) -> Any:
        if not body.question.strip():
            raise HTTPException(status_code=400, detail="question must be non-empty.")
        rt: ToolRuntime = request.app.state.tools
        llm: AsmieRuntime = request.app.state.llm
        if not llm.available:
            raise HTTPException(status_code=503, detail="Local ASMIE LLM model files are not available.")

        read_ex = getattr(request.app.state, "read_executor", None)
        ask_extra: Dict[str, Any] = {}
        try:
            if "read_executor" in inspect.signature(run_ask_stream).parameters:
                ask_extra["read_executor"] = read_ex
        except Exception:
            pass

        if body.stream:
            async def _gen() -> AsyncIterator[str]:
                cancel = threading.Event()
                watcher = asyncio.create_task(_watch_disconnect(request, cancel))
                try:
                    async for ev in run_ask_stream(
                        rt,
                        llm,
                        question=body.question,
                        program=body.program,
                        topic=body.topic,
                        scope=body.scope,
                        mode=body.mode,
                        limit=body.limit,
                        max_tokens=body.max_tokens,
                        temperature=body.temperature,
                        cancel_event=cancel,
                        **ask_extra,
                    ):
                        if cancel.is_set():
                            break
                        if ev["event"] == "error" and isinstance(ev.get("data"), dict) and ev["data"].get("code") == "pool_timeout":
                            _record_pool_timeout(request)
                        yield _sse_event(ev["event"], ev["data"])
                finally:
                    cancel.set()
                    watcher.cancel()

            return StreamingResponse(_gen(), media_type="text/event-stream")

        cancel = threading.Event()
        watcher = asyncio.create_task(_watch_disconnect(request, cancel))
        try:
            out = await run_ask_sync_payload(
                rt,
                llm,
                question=body.question,
                program=body.program,
                topic=body.topic,
                scope=body.scope,
                mode=body.mode,
                limit=body.limit,
                max_tokens=body.max_tokens,
                temperature=body.temperature,
                cancel_event=cancel,
                **ask_extra,
            )
        except AsmiePoolTimeoutError as exc:
            _record_pool_timeout(request)
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        finally:
            cancel.set()
            watcher.cancel()
        return JSONResponse(out)

    # ---- Multi-Step ReAct Agent (/agent/run) & Sessions ----
    @router.post("/agent/run")
    async def agent_run(body: AgentRunBody, request: Request) -> Any:
        if not body.prompt.strip():
            raise HTTPException(status_code=400, detail="prompt must be non-empty.")
        if body.allow_private_docs and not _caller_has_private_scope(request):
            raise HTTPException(
                status_code=403,
                detail="API token lacks required 'write', 'private', or 'admin' scope for allow_private_docs=True.",
                headers={"WWW-Authenticate": 'Bearer realm="boresight", error="insufficient_scope", scope="private"'},
            )
        rt: ToolRuntime = request.app.state.tools
        llm: AsmieRuntime = request.app.state.llm
        if not llm.available:
            raise HTTPException(status_code=503, detail="Local ASMIE LLM model files are not available.")

        extra_kw: Dict[str, Any] = {}
        try:
            agent_params = inspect.signature(run_agent_stream).parameters
            if "allow_private_docs" in agent_params:
                extra_kw["allow_private_docs"] = body.allow_private_docs
            if "read_executor" in agent_params:
                extra_kw["read_executor"] = getattr(request.app.state, "read_executor", None)
        except Exception:
            pass

        if body.stream:
            async def _gen() -> AsyncIterator[str]:
                cancel = threading.Event()
                watcher = asyncio.create_task(_watch_disconnect(request, cancel))
                try:
                    async for ev in run_agent_stream(
                        rt,
                        llm,
                        prompt=body.prompt,
                        session_id=body.session_id,
                        mode=body.mode,
                        program=body.program,
                        max_steps=body.max_steps,
                        max_tokens=body.max_tokens,
                        temperature=body.temperature,
                        cancel_event=cancel,
                        **extra_kw,
                    ):
                        if cancel.is_set():
                            break
                        if ev["event"] == "error" and isinstance(ev.get("data"), dict) and ev["data"].get("code") == "pool_timeout":
                            _record_pool_timeout(request)
                        yield _sse_event(ev["event"], ev["data"])
                finally:
                    cancel.set()
                    watcher.cancel()

            return StreamingResponse(_gen(), media_type="text/event-stream")

        events: List[Dict[str, Any]] = []
        done_payload: Dict[str, Any] = {}
        cancel = threading.Event()
        watcher = asyncio.create_task(_watch_disconnect(request, cancel))
        try:
            async for ev in run_agent_stream(
                rt,
                llm,
                prompt=body.prompt,
                session_id=body.session_id,
                mode=body.mode,
                program=body.program,
                max_steps=body.max_steps,
                max_tokens=body.max_tokens,
                temperature=body.temperature,
                cancel_event=cancel,
                **extra_kw,
            ):
                if ev["event"] in ("tool_call", "tool_result"):
                    events.append(ev)
                elif ev["event"] == "done":
                    done_payload = ev["data"]
                elif ev["event"] == "error":
                    if ev["data"].get("code") == "pool_timeout":
                        _record_pool_timeout(request)
                    status = 503 if ev["data"].get("code") == "pool_timeout" else 500
                    raise HTTPException(status_code=status, detail=ev["data"]["error"])
        except AsmiePoolTimeoutError as exc:
            _record_pool_timeout(request)
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        finally:
            cancel.set()
            watcher.cancel()
        return JSONResponse({**done_payload, "trace": events})

    @router.get("/agent/sessions")
    async def agent_sessions_list(
        request: Request,
        limit: int = Query(default=30, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
    ) -> Dict[str, Any]:
        return await _run_read(request, list_sessions, request.app.state.db, limit=limit, offset=offset)

    @router.get("/agent/sessions/{session_id}")
    async def agent_session_get(session_id: str, request: Request) -> Dict[str, Any]:
        detail = await _run_read(request, get_session_detail, request.app.state.db, session_id)
        if not detail:
            raise HTTPException(status_code=404, detail=f"Session {session_id} not found.")
        return detail

    @router.delete("/agent/sessions/{session_id}")
    async def agent_session_delete(session_id: str, request: Request) -> Dict[str, Any]:
        try:
            ok = await _run_read(request, delete_session, request.app.state.db, session_id)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if not ok:
            raise HTTPException(status_code=404, detail=f"Session {session_id} not found.")
        return {"deleted": True, "session_id": session_id}

    # ---- Cryptographic Tool Receipts & Verification ----
    @router.get("/receipts")
    async def receipts_list(
        request: Request,
        session_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        caller: Optional[str] = None,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> Dict[str, Any]:
        return await _run_read(
            request,
            list_receipts,
            request.app.state.db,
            session_id=session_id,
            tool_name=tool_name,
            caller=caller,
            limit=limit,
            offset=offset,
        )

    @router.get("/receipts/verify")
    async def receipts_verify(
        request: Request,
        session_id: Optional[str] = Query(default=None, max_length=128),
    ) -> Dict[str, Any]:
        return await _run_read(request, _verify_receipts, request.app.state.db, session_id)

    @router.post("/receipts/rotate")
    async def receipts_rotate(
        request: Request,
        body: Optional[ReceiptRotateBody] = Body(default=None),
    ) -> Dict[str, Any]:
        label = body.label if body is not None else None
        try:
            res = await _run_read(request, receipts_mod.rotate_key, db=request.app.state.db, label=label)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        _AUDIT_LOGGER.info(
            "receipt_key_rotated",
            extra={
                "structured": {
                    "event": "receipt_key_rotated",
                    "key_id": res.get("key_id"),
                    "previous_key_id": res.get("previous_key_id"),
                    "token_id": getattr(request.state, "auth_token_id", None),
                }
            },
        )
        return {
            "rotated": True,
            "ok": True,
            "prev_key_id": res.get("previous_key_id"),
            **res,
        }

    # ---- Pre-Submission Triage (Strictly Delegates to Canonical `agent.run_triage()`) ----
    @router.post("/triage")
    async def triage_endpoint(body: TriageBody, request: Request) -> Dict[str, Any]:
        if not body.title.strip():
            raise HTTPException(status_code=400, detail="title must be non-empty.")
        tpl = (body.template or "h1").strip().lower()
        if tpl not in _VALID_TRIAGE_TEMPLATES:
            raise HTTPException(
                status_code=400,
                detail=f"template must be one of {', '.join(_VALID_TRIAGE_TEMPLATES)}.",
            )

        rt: ToolRuntime = request.app.state.tools
        llm: AsmieRuntime = request.app.state.llm
        cancel = threading.Event()
        watcher = asyncio.create_task(_watch_disconnect(request, cancel))
        try:
            triage_params = inspect.signature(run_triage).parameters
            triage_kw: Dict[str, Any] = {
                "title": body.title,
                "description": body.description,
                "program": body.program,
                "weakness": body.weakness,
                "severity_claim": body.severity_claim,
                "template": tpl,
                "cancel_event": cancel,
            }
            if "cvss_vector" in triage_params:
                triage_kw["cvss_vector"] = body.cvss_vector
            if "cvss_score" in triage_params:
                triage_kw["cvss_score"] = body.cvss_score
            if "engagement" in triage_params and body.engagement:
                triage_kw["engagement"] = body.engagement
            if "read_executor" in triage_params:
                triage_kw["read_executor"] = getattr(request.app.state, "read_executor", None)

            eff_llm = llm if llm.available else None
            out = await run_triage(rt, eff_llm, **triage_kw)
            out.setdefault("mode", "llm" if eff_llm is not None else "deterministic")
            out.setdefault("template", tpl)
            if body.cvss_vector is not None:
                out.setdefault("cvss_vector", body.cvss_vector)
            if body.cvss_score is not None:
                out.setdefault("cvss_score", body.cvss_score)
            return out
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except AsmiePoolTimeoutError as exc:
            _record_pool_timeout(request)
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        finally:
            cancel.set()
            watcher.cancel()

    # ---- Custom Local Researcher Notes (`custom_docs`) ----
    @router.get("/docs")
    async def docs_list(
        request: Request,
        q: Optional[str] = Query(default=None, max_length=512),
        program: Optional[str] = Query(default=None, max_length=200),
        vuln_class: Optional[str] = Query(default=None, max_length=64),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=1_000_000),
    ) -> Dict[str, Any]:
        return await _run_read(
            request,
            list_custom_docs,
            request.app.state.db,
            program=program,
            vuln_class=vuln_class,
            q=q,
            limit=limit,
            offset=offset,
        )

    @router.post("/docs")
    async def docs_upsert(body: CustomDocBody, request: Request) -> Dict[str, Any]:
        db: Database = request.app.state.db
        se: HybridSearchEngine = request.app.state.search_engine
        src_path = body.source_path
        if src_path is not None:
            if "\x00" in src_path or ".." in src_path.replace("\\", "/").split("/"):
                raise HTTPException(status_code=400, detail="Invalid source_path.")

        def _work() -> Dict[str, Any]:
            doc = upsert_custom_doc(
                db,
                slug=body.slug,
                title=body.title,
                content=body.content,
                program=body.program,
                vuln_class=body.vuln_class,
                severity=body.severity,
                tags=body.tags,
                source_path=src_path,
            )
            embedded = False
            if se.embedder.available:
                try:
                    embedded = se.embed_custom_doc(doc)
                except Exception:
                    embedded = False
            return {**doc, "embedded": embedded}

        try:
            return await _run_read(request, _work)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/docs/{slug}")
    async def docs_get(slug: str, request: Request) -> Dict[str, Any]:
        if not slug.strip() or len(slug) > 128 or ".." in slug or "\x00" in slug:
            raise HTTPException(status_code=400, detail="Invalid custom doc slug.")
        doc = await _run_read(request, get_custom_doc, request.app.state.db, slug)
        if not doc:
            raise HTTPException(status_code=404, detail=f"Custom doc '{slug}' not found.")
        return doc

    @router.delete("/docs/{slug}")
    async def docs_delete(slug: str, request: Request) -> Dict[str, Any]:
        if not slug.strip() or len(slug) > 128 or ".." in slug or "\x00" in slug:
            raise HTTPException(status_code=400, detail="Invalid custom doc slug.")

        def _work() -> bool:
            ok = delete_custom_doc(request.app.state.db, slug)
            if ok:
                request.app.state.search_engine.invalidate("custom_docs")
            return ok

        try:
            ok = await _run_read(request, _work)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if not ok:
            raise HTTPException(status_code=404, detail=f"Custom doc '{slug}' not found.")
        return {"deleted": True, "slug": slug}

    # ---- Engagements Workspace CRUD (`/api/v1/engagements`, respects `--readonly`) ----
    @router.get("/engagements")
    async def engagements_list(
        request: Request,
        status: Optional[str] = Query(default=None, max_length=32),
        program: Optional[str] = Query(default=None, max_length=200),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=100_000),
    ) -> Dict[str, Any]:
        return await _run_read(
            request,
            _list_engagements,
            request.app.state.db,
            status=status,
            program=program,
            limit=limit,
            offset=offset,
        )

    @router.post("/engagements")
    async def engagements_create(body: EngagementCreateBody, request: Request) -> Dict[str, Any]:
        if not _SAFE_SLUG_RE.match(body.slug) or ".." in body.slug:
            raise HTTPException(status_code=400, detail="Invalid engagement slug.")
        try:
            return await _run_read(request, _upsert_engagement, request.app.state.db, body)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/engagements/{slug}")
    async def engagements_get(slug: str, request: Request) -> Dict[str, Any]:
        if not _SAFE_SLUG_RE.match(slug) or ".." in slug:
            raise HTTPException(status_code=400, detail="Invalid engagement slug.")
        detail = await _run_read(request, _get_engagement, request.app.state.db, slug)
        if detail is None:
            raise HTTPException(status_code=404, detail=f"Engagement '{slug}' not found.")
        return detail

    @router.patch("/engagements/{slug}")
    async def engagements_update(slug: str, body: EngagementUpdateBody, request: Request) -> Dict[str, Any]:
        if not _SAFE_SLUG_RE.match(slug) or ".." in slug:
            raise HTTPException(status_code=400, detail="Invalid engagement slug.")
        try:
            updated = await _run_read(request, _update_engagement, request.app.state.db, slug, body)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Engagement '{slug}' not found.")
        return updated

    @router.post("/engagements/{slug}/bundle")
    async def engagements_export_bundle(slug: str, request: Request) -> Response:
        if not _SAFE_SLUG_RE.match(slug) or ".." in slug:
            raise HTTPException(status_code=400, detail="Invalid engagement slug.")
        res = await _run_read(request, _build_engagement_bundle_zip, request.app.state.db, slug)
        if res is None:
            raise HTTPException(status_code=404, detail=f"Engagement '{slug}' not found.")
        zip_bytes, filename = res
        return Response(
            content=zip_bytes,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            },
        )

    @router.post("/export/{target}")
    async def ecosystem_export_endpoint(
        target: str,
        request: Request,
        body: Optional[EcosystemExportBody] = Body(default=None),
    ) -> Dict[str, Any]:
        eff_body = body if body is not None else EcosystemExportBody()
        try:
            return await _run_read(
                request,
                _run_ecosystem_export_sync,
                request.app.state.tools,
                request.app.state.db,
                target,
                eff_body,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ModuleNotFoundError as exc:
            raise HTTPException(status_code=501, detail=f"Ecosystem exporter module not available: {exc}") from exc
        except ToolError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/engagements/{slug}/artifacts")
    async def engagements_add_artifact(
        slug: str,
        body: EngagementArtifactBody,
        request: Request,
    ) -> Dict[str, Any]:
        if not _SAFE_SLUG_RE.match(slug) or ".." in slug:
            raise HTTPException(status_code=400, detail="Invalid engagement slug.")
        try:
            art = await _run_read(request, _add_engagement_artifact, request.app.state.db, slug, body)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if art is None:
            raise HTTPException(status_code=404, detail=f"Engagement '{slug}' not found.")
        return art

    @router.delete("/engagements/{slug}")
    async def engagements_delete(slug: str, request: Request) -> Dict[str, Any]:
        if not _SAFE_SLUG_RE.match(slug) or ".." in slug:
            raise HTTPException(status_code=400, detail="Invalid engagement slug.")
        try:
            ok = await _run_read(request, _delete_engagement, request.app.state.db, slug)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if not ok:
            raise HTTPException(status_code=404, detail=f"Engagement '{slug}' not found.")
        return {"deleted": True, "slug": slug}

    @router.delete("/engagements/{slug}/artifacts/{artifact_id}")
    async def engagements_delete_artifact(slug: str, artifact_id: int, request: Request) -> Dict[str, Any]:
        if not _SAFE_SLUG_RE.match(slug) or ".." in slug or artifact_id <= 0:
            raise HTTPException(status_code=400, detail="Invalid engagement slug or artifact_id.")
        try:
            ok = await _run_read(request, _delete_engagement_artifact, request.app.state.db, slug, artifact_id)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if not ok:
            raise HTTPException(status_code=404, detail=f"Artifact {artifact_id} not found in engagement '{slug}'.")
        return {"deleted": True, "slug": slug, "id": artifact_id}

    # ---- Corpus / Ingest / System Health & Offline Local Ops ----
    @router.get("/ingest/status")
    async def ingest_status_endpoint(request: Request) -> Dict[str, Any]:
        return await _run_read(request, request.app.state.db.ingest_status)

    @router.get("/system/health")
    async def system_health(request: Request) -> Dict[str, Any]:
        db: Database = request.app.state.db
        llm: AsmieRuntime = request.app.state.llm
        se: HybridSearchEngine = request.app.state.search_engine
        settings = request.app.state.settings
        started_at: float = getattr(request.app.state, "started_at", time.time())

        def _collect() -> Dict[str, Any]:
            sqlite_ok = True
            sqlite_version = ""
            journal_mode = ""
            data_at: Optional[str] = None
            custom_docs_count = 0
            reports_total = 0
            try:
                sqlite_version = str(db.fetchone("SELECT sqlite_version() AS v")["v"])
                journal_mode = str(db.fetchone("PRAGMA journal_mode")["journal_mode"])
                da_row = db.fetchone("SELECT v FROM meta WHERE k = 'data_at'")
                data_at = str(da_row["v"]) if (da_row and da_row["v"] is not None) else None
                cd_row = db.fetchone("SELECT COUNT(*) AS n FROM custom_docs")
                custom_docs_count = int(cd_row["n"]) if cd_row else 0
                rep_row = db.fetchone("SELECT COUNT(*) AS n FROM reports")
                reports_total = int(rep_row["n"]) if rep_row else 0
            except Exception:
                sqlite_ok = False

            db_bytes = db.db_path.stat().st_size if db.db_path.exists() else 0
            asmie_info = llm.health_info()
            sandbox_layers = asmie_info.get("sandbox_layers")
            if not isinstance(sandbox_layers, list):
                sandbox_layers = []
                asmie_info["sandbox_layers"] = sandbox_layers
            sandbox_active = bool(asmie_info.get("sandbox_active", bool(sandbox_layers)))
            asmie_info["sandbox_active"] = sandbox_active

            payload: Dict[str, Any] = {
                "status": "ok" if sqlite_ok else "degraded",
                "product": APP_NAME,
                "version": __version__,
                "offline_mode": settings.offline,
                "uptime_s": round(time.time() - started_at, 1),
                "sandbox_requested": bool(getattr(settings, "asmie_sandbox", False)),
                "sandbox_active": sandbox_active,
                "sandbox_layers": sandbox_layers,
                "multi_worker_warning": getattr(request.app.state, "multi_worker_warning", None),
                "custom_docs_count": custom_docs_count,
                "sqlite": {
                    "ok": sqlite_ok,
                    "version": sqlite_version,
                    "journal_mode": journal_mode,
                    "db_path": str(db.db_path),
                    "db_exists": db.db_path.exists(),
                    "db_bytes": db_bytes,
                    "readonly": bool(db.readonly),
                },
                "database": {
                    "ok": sqlite_ok,
                    "readonly": bool(db.readonly),
                    "path": str(db.db_path),
                    "size_mb": round(db_bytes / (1024 * 1024), 2),
                    "journal_mode": journal_mode,
                    "fts_ok": sqlite_ok,
                    "reports_total": reports_total,
                    "custom_docs_count": custom_docs_count,
                    "data_at": data_at,
                },
                "asmie": asmie_info,
                "embeddings": se.stats(),
                "tools_count": len(TOOLS),
                "spa_built": bool(settings.frontend_dist_dir and (settings.frontend_dist_dir / "index.html").exists()),
            }
            if not _caller_is_admin(request):
                return _strip_host_paths(payload)
            return payload

        return await _run_read(request, _collect)

    @router.get("/system/doctor")
    async def system_doctor(
        request: Request,
        fast: bool = Query(default=True),
        embedder_only: bool = Query(default=False),
    ) -> Dict[str, Any]:
        settings = request.app.state.settings

        def _work() -> Dict[str, Any]:
            from ..cli import _run_doctor_checks

            return _run_doctor_checks(settings, fast=fast, embedder_only=embedder_only)

        return await _run_read(request, _work)

    @router.get("/system/verify-pack")
    async def system_verify_pack(
        request: Request,
        pack_name: Optional[str] = Query(default=None, max_length=128),
    ) -> Dict[str, Any]:
        settings = request.app.state.settings
        portable_root = (settings.portable_dir or (settings.data_dir / "portable")).resolve()

        if pack_name:
            if "\x00" in pack_name or ".." in pack_name or "/" in pack_name or "\\" in pack_name:
                raise HTTPException(status_code=400, detail="Invalid pack_name.")
            target = (portable_root / pack_name).resolve()
            try:
                target.relative_to(portable_root)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid pack_name.") from exc
        else:
            target = portable_root / "latest"
            if not target.exists():
                latest_txt = portable_root / "latest.txt"
                if latest_txt.is_file():
                    rel_name = latest_txt.read_text(encoding="utf-8").strip()
                    if rel_name and ".." not in rel_name and "/" not in rel_name and "\\" not in rel_name:
                        target = portable_root / rel_name

        def _work() -> Dict[str, Any]:
            if not target.exists():
                return {
                    "present": False,
                    "passed": False,
                    "pack_dir": str(target),
                    "detail": "No local Portable Knowledge Pack found.",
                }
            mod = importlib.import_module("boresight.pipeline.pack_exporter")
            res = mod.verify_pack(target)
            return {"present": True, **res}

        return await _run_read(request, _work)

    @router.get("/system/models")
    async def system_models(
        request: Request,
        profile: str = Query(default="all", max_length=32),
        verify: bool = Query(default=False),
        fast: bool = Query(default=True),
    ) -> Dict[str, Any]:
        settings = request.app.state.settings

        def _work() -> Dict[str, Any]:
            from ..models import list_models, verify_models

            listing = list_models(settings, profile=profile)
            if verify:
                listing["verification"] = verify_models(settings, profile=profile, fast=fast)
            return listing

        try:
            return await _run_read(request, _work)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ---- Catch-all HexBrain/Boresight REST Tools (`GET|POST /api/v1/{tool}`) ----
    @router.get("/{tool}")
    async def tool_get(tool: str, request: Request) -> Any:
        rt: ToolRuntime = request.app.state.tools
        tdef = rt.resolve_tool(tool)
        if not tdef:
            msg = f'Unknown tool "{tool}".'
            return JSONResponse(
                {"error": msg, "detail": msg, "available": [t.short_name for t in TOOLS]},
                status_code=404,
            )
        if tdef.name == "boresight_search_custom_docs" and not _caller_has_private_scope(request):
            raise HTTPException(
                status_code=403,
                detail="API token lacks required 'write', 'private', or 'admin' scope for boresight_search_custom_docs.",
                headers={"WWW-Authenticate": 'Bearer realm="boresight", error="insufficient_scope", scope="private"'},
            )
        args = dict(request.query_params)
        try:
            out = await _run_read(request, rt.execute, tdef.name, args, caller="rest", record_audit=True)
            return JSONResponse(out["data"])
        except (ToolError, ValueError) as exc:
            return JSONResponse({"error": str(exc), "detail": str(exc)}, status_code=400)

    @router.post("/{tool}")
    async def tool_post(tool: str, request: Request) -> Any:
        rt: ToolRuntime = request.app.state.tools
        tdef = rt.resolve_tool(tool)
        if not tdef:
            msg = f'Unknown tool "{tool}".'
            return JSONResponse(
                {"error": msg, "detail": msg, "available": [t.short_name for t in TOOLS]},
                status_code=404,
            )
        if tdef.name == "boresight_search_custom_docs" and not _caller_has_private_scope(request):
            raise HTTPException(
                status_code=403,
                detail="API token lacks required 'write', 'private', or 'admin' scope for boresight_search_custom_docs.",
                headers={"WWW-Authenticate": 'Bearer realm="boresight", error="insufficient_scope", scope="private"'},
            )
        raw = await request.body()
        if raw.strip():
            try:
                parsed = json.loads(raw.decode("utf-8"))
                args = parsed if isinstance(parsed, dict) else {}
            except Exception:
                msg = "Invalid JSON request body."
                return JSONResponse({"error": msg, "detail": msg}, status_code=400)
        else:
            args = {}
        try:
            out = await _run_read(request, rt.execute, tdef.name, args, caller="rest", record_audit=True)
            return JSONResponse(out["data"])
        except (ToolError, ValueError) as exc:
            return JSONResponse({"error": str(exc), "detail": str(exc)}, status_code=400)

    return router
