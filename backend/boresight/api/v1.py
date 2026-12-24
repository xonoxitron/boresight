"""Boresight REST v1 API: OpenAPI 3.1, Hybrid Search, Hunt, Enrich (+ Diff), Ask, ReAct Agent,
Triage (LLM + Deterministic), Custom Docs, Engagements Workspace, Receipts (+ Verify),
System Ops (Health/Doctor/Verify-Pack/Models) & 16 Tools."""

from __future__ import annotations

import asyncio
import functools
import hashlib
import importlib
import inspect
import json
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Dict, List, Optional, Sequence, Tuple

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field, field_validator

from .. import APP_NAME, __version__
from ..core.custom_docs import delete_custom_doc, get_custom_doc, list_custom_docs, upsert_custom_doc
from ..core.db import Database
from ..core.taxonomy import class_of, guess_weakness
from ..core.tools import INSTRUCTIONS, TOOLS, ToolError, ToolRuntime
from ..core.workflows import MAX_ENRICH_BYTES, enrich_findings, hunt_target
from ..engine import receipts as receipts_mod
from ..engine.agent import (
    build_finding_draft_md,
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
    template: str = Field(default="h1", max_length=32)


class HuntBody(BaseModel):
    target: str = Field(..., min_length=1, max_length=200)
    focus: Optional[str] = Field(default=None, max_length=240)
    technologies: Optional[List[str]] = Field(default=None, max_length=15)
    limit: int = Field(default=8, ge=1, le=20)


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


class EngagementArtifactBody(BaseModel):
    kind: str = Field(default="custom", max_length=32)
    title: str = Field(..., min_length=1, max_length=400)
    ref_id: Optional[str] = Field(default=None, max_length=128)
    payload: Optional[Any] = None
    content_md: Optional[str] = Field(default=None, max_length=200_000)


# ---------------------------------------------------------------------------
# Deterministic Triage & Diff Helpers (Graceful Peer Duck-Typing)
# ---------------------------------------------------------------------------


def _format_template_draft(
    template: str,
    *,
    title: str,
    description: str,
    program: Optional[str],
    verdict: Dict[str, Any],
    neighbors: Sequence[Dict[str, Any]],
    owasp_fixes: Sequence[Dict[str, Any]],
    prog_profile: Optional[Dict[str, Any]],
) -> str:
    base_md = build_finding_draft_md(
        title=title,
        description=description,
        program=program,
        verdict=verdict,
        neighbors=neighbors,
        owasp_fixes=owasp_fixes,
        prog_profile=prog_profile,
    )
    tpl = (template or "h1").strip().lower()
    if tpl == "h1":
        return base_md
    cwe = verdict.get("predicted_cwe") or "CWE-TBD"
    sev = str(verdict.get("predicted_severity") or "medium").upper()
    prog_lbl = program or (prog_profile["program"] if prog_profile else "Target")
    if tpl == "jira":
        return (
            f"h1. [{sev}] {title.strip()}\n\n"
            f"*Target:* {prog_lbl} | *Class:* {verdict.get('predicted_class_name')} ({cwe})\n"
            f"*Pre-Flight Risk:* Duplicate {verdict['duplicate_risk']}% / Informative {verdict['informative_risk']}%\n\n"
            f"h2. Summary\n{verdict.get('verdict_summary') or ''}\n\n"
            f"h2. Reproduction\n{description.strip() or 'Add minimal PoC steps.'}\n\n"
            + "h2. Acceptance Criteria & Remediation\n"
            + "\n".join(f"* {s}" for s in (verdict.get("impact_strengthening_steps") or []))
            + "\n"
        )
    if tpl == "ghsa":
        return (
            f"# GitHub Security Advisory Draft: {title.strip()}\n\n"
            f"- **Affected Product / Target**: `{prog_lbl}`\n"
            f"- **Severity**: `{sev}`\n"
            f"- **Weakness**: `{cwe}` ({verdict.get('predicted_class_name')})\n\n"
            f"## Impact\n{verdict.get('verdict_summary') or ''}\n\n"
            f"## Technical Details\n{description.strip() or 'Describe root cause and PoC.'}\n\n"
            f"## Patches & Workarounds\n"
            + "\n".join(f"- {s}" for s in (verdict.get("impact_strengthening_steps") or []))
            + "\n"
        )
    header_tag = "Bugcrowd VRT Submission" if tpl == "bugcrowd" else "Intigriti Researcher Submission"
    return f"<!-- Template: {header_tag} -->\n{base_md}"


def _run_deterministic_triage_sync(
    rt: ToolRuntime,
    *,
    title: str,
    description: str,
    program: Optional[str],
    weakness: Optional[str],
    severity_claim: Optional[str],
    template: str,
) -> Dict[str, Any]:
    """100% deterministic offline triage when local ASMIE LLM weights are absent."""
    t0 = time.perf_counter()
    query_text = f"{title} {description[:500]}".strip()

    prog_hits = (
        rt.search_engine.hybrid_search(query_text, scope="reports", mode="hybrid", program=program, limit=6)["results"]
        if program
        else []
    )
    global_hits = rt.search_engine.hybrid_search(query_text, scope="reports", mode="hybrid", limit=8)["results"]
    seen_ids = {h["id"] for h in prog_hits}
    neighbors = (prog_hits + [h for h in global_hits if h["id"] not in seen_ids])[:8]

    rejected_precedents: List[Dict[str, Any]] = []
    for st in ("duplicate", "informative", "na"):
        try:
            r = rt._search_reports(query=title[:120], program=program, status=st, in_writeups=True, limit=3)
            for item in (r["reports"] + r["close"])[:2]:
                rejected_precedents.append(item)
        except Exception:
            pass

    eff_weak = weakness or guess_weakness(title) or None
    cdef = class_of(eff_weak)
    bounties = sorted(float(h["bounty_usd"]) for h in neighbors if h.get("bounty_usd"))
    b_min = int(bounties[0]) if bounties else 0
    b_med = int(bounties[len(bounties) // 2]) if bounties else 0
    b_max = int(bounties[-1]) if bounties else 0

    prog_profile: Optional[Dict[str, Any]] = None
    if program:
        try:
            prog_profile = rt.execute(
                "boresight_get_program_history",
                {"program": program, "limit": 5},
                caller="triage",
                record_audit=False,
            )["data"]
        except ToolError:
            prog_profile = None

    top_sim = float(neighbors[0].get("semantic_score") or 0.0) if neighbors else 0.0
    dup_risk = min(95, max(10, int(round(top_sim * 100)))) if top_sim > 0 else (
        45 if any(x.get("status") == "Duplicate" for x in rejected_precedents) else 25
    )
    inf_risk = 55 if any(x.get("status") in ("Informative", "N/A") for x in rejected_precedents) else 25

    pred_sev = (severity_claim or "").lower().strip()
    if pred_sev not in ("none", "low", "medium", "high", "critical"):
        sev_votes = [str(h.get("severity") or "").lower() for h in neighbors[:5] if h.get("severity")]
        pred_sev = max(set(sev_votes), key=sev_votes.count) if sev_votes else "medium"
        if pred_sev not in ("none", "low", "medium", "high", "critical"):
            pred_sev = "medium"

    pred_cwe = next((str(h["cwe_id"]) for h in neighbors if h.get("cwe_id")), "")
    steps = [
        "Include a minimal, deterministic reproduction script or raw HTTP request/response pair.",
        "Demonstrate concrete security impact against real user data or privilege boundaries.",
        "Differentiate root cause and affected endpoint from nearest disclosed reports.",
    ]

    verdict = {
        "duplicate_risk": dup_risk,
        "informative_risk": inf_risk,
        "predicted_class": cdef.id,
        "predicted_class_name": cdef.name,
        "predicted_cwe": pred_cwe,
        "predicted_severity": pred_sev,
        "estimated_bounty_usd": {"min": b_min, "median": b_med, "max": b_max},
        "verdict_summary": (
            f"Deterministic corpus triage classified this finding as {cdef.name} ({pred_sev}) "
            f"grounded in {len(neighbors)} nearest local precedents."
        ),
        "impact_strengthening_steps": steps,
    }

    owasp_fixes: List[Dict[str, Any]] = []
    try:
        owasp_res = rt.search_engine.hybrid_search(
            f"{verdict['predicted_class_name']} {pred_cwe} {title[:120]}".strip(),
            scope="techniques",
            source="OWASP-CheatSheets",
            mode="hybrid",
            limit=3,
        )
        owasp_fixes = owasp_res.get("results", [])
    except Exception:
        owasp_fixes = []

    draft_md = _format_template_draft(
        template,
        title=title,
        description=description,
        program=program,
        verdict=verdict,
        neighbors=neighbors,
        owasp_fixes=owasp_fixes,
        prog_profile=prog_profile,
    )

    dur_ms = int((time.perf_counter() - t0) * 1000)
    receipt = record_receipt(
        rt.db,
        caller="triage",
        tool_name="boresight_triage",
        args={"title": title, "program": program, "weakness": weakness, "severity_claim": severity_claim, "template": template, "mode": "deterministic"},
        result=verdict,
        duration_ms=dur_ms,
        summary=verdict["verdict_summary"][:512],
    )

    return {
        **verdict,
        "mode": "deterministic",
        "template": template,
        "finding_draft_md": draft_md,
        "nearest_neighbors": neighbors,
        "rejected_precedents": rejected_precedents[:6],
        "program_profile": prog_profile,
        "receipt": receipt,
        "telemetry": {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "latency_ms": dur_ms,
            "decode_tok_per_sec": 0.0,
            "model": "deterministic-corpus",
        },
    }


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
        try:
            sig = inspect.signature(wf_diff)
            kwargs: Dict[str, Any] = {}
            if "fail_on_new" in sig.parameters:
                kwargs["fail_on_new"] = body.fail_on_new
            if "fail_on" in sig.parameters:
                kwargs["fail_on"] = body.fail_on
            cand = wf_diff(base_res, curr_res, **kwargs)
            if isinstance(cand, dict) and "new" in cand and "fixed" in cand:
                diff_out = dict(cand)
        except Exception:
            diff_out = None

    if diff_out is None:
        base_findings = list(base_res.get("findings") or [])
        curr_findings = list(curr_res.get("findings") or [])
        base_map: Dict[str, Dict[str, Any]] = {
            str(f.get("fingerprint") or _finding_fingerprint(f)): f for f in base_findings
        }
        curr_map: Dict[str, Dict[str, Any]] = {
            str(f.get("fingerprint") or _finding_fingerprint(f)): f for f in curr_findings
        }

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
                if c_pri > b_pri or c_sev > b_sev:
                    escalated_items.append(
                        {
                            **cf,
                            "fingerprint": fp,
                            "diff_status": "ESCALATED",
                            "previous_priority": bf.get("priority"),
                            "previous_severity": bf.get("effective_severity") or bf.get("severity"),
                        }
                    )
                else:
                    persisting_items.append({**cf, "fingerprint": fp, "diff_status": "PERSISTING"})

        for fp, bf in base_map.items():
            if fp not in curr_map:
                fixed_items.append({**bf, "fingerprint": fp, "diff_status": "FIXED"})

        policy_passed = bool((curr_res.get("summary") or {}).get("policy_passed", True))
        if body.fail_on_new and (len(new_items) > 0 or len(escalated_items) > 0):
            policy_passed = False

        md_lines = [
            "# Boresight Scan Diff Report",
            "",
            f"- **Baseline findings**: {len(base_findings)}",
            f"- **Current findings**: {len(curr_findings)}",
            f"- **New**: {len(new_items)} | **Escalated**: {len(escalated_items)} | "
            f"**Persisting**: {len(persisting_items)} | **Fixed**: {len(fixed_items)}",
            f"- **Policy Gate**: `{'PASS' if policy_passed else 'FAIL'}` (fail_on={body.fail_on}, fail_on_new={body.fail_on_new})",
        ]
        if new_items:
            md_lines.append("\n## New Findings")
            for item in new_items[:25]:
                md_lines.append(f"- **[{item.get('priority')}]** {item.get('title')} (`{item.get('target') or '-'}`)")
        if escalated_items:
            md_lines.append("\n## Escalated Findings")
            for item in escalated_items[:25]:
                md_lines.append(
                    f"- **[{item.get('previous_priority')} -> {item.get('priority')}]** {item.get('title')}"
                )
        if fixed_items:
            md_lines.append("\n## Fixed Findings")
            for item in fixed_items[:25]:
                md_lines.append(f"- ~~{item.get('title')}~~ (`{item.get('target') or '-'}`)")

        diff_out = {
            "summary": {
                "baseline_count": len(base_findings),
                "current_count": len(curr_findings),
                "new_count": len(new_items),
                "escalated_count": len(escalated_items),
                "persisting_count": len(persisting_items),
                "fixed_count": len(fixed_items),
                "policy_passed": policy_passed,
                "fail_on": body.fail_on,
                "fail_on_new": body.fail_on_new,
            },
            "new": new_items,
            "escalated": escalated_items,
            "persisting": persisting_items,
            "fixed": fixed_items,
            "baseline_summary": base_res.get("summary"),
            "current_summary": curr_res.get("summary"),
            "markdown": "\n".join(md_lines) + "\n",
        }

    rcpt = record_receipt(
        db,
        caller="rest",
        tool_name="boresight_enrich_diff",
        args={"format": body.format, "fail_on": body.fail_on, "fail_on_new": body.fail_on_new},
        result=diff_out.get("summary"),
        duration_ms=int((time.perf_counter() - t0) * 1000),
        summary=f"Diff: +{diff_out['summary']['new_count']} new, {diff_out['summary']['escalated_count']} escalated, -{diff_out['summary']['fixed_count']} fixed",
    )
    return {**diff_out, "receipt": rcpt}


# ---------------------------------------------------------------------------
# Engagements Workspace Helpers (Aligned with #154 Schema + Fallback)
# ---------------------------------------------------------------------------


def _table_exists(db: Database, table_name: str) -> bool:
    try:
        row = db.fetchone("SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?", (table_name,))
        return row is not None
    except Exception:
        return False


def _ensure_engagements_tables(db: Database) -> bool:
    """Ensure engagements & engagement_artifacts exist on writable DBs; return False if missing on readonly DB."""
    has_state = bool(getattr(db, "has_state_db", False))
    state_ro = bool(getattr(db, "state_readonly", db.readonly)) if has_state else db.readonly
    if state_ro:
        if has_state and callable(getattr(db, "state_fetchone", None)):
            try:
                return db.state_fetchone("SELECT 1 FROM sqlite_master WHERE type='table' AND name='engagements'") is not None
            except Exception:
                return False
        return _table_exists(db, "engagements")

    ddl = """
    CREATE TABLE IF NOT EXISTS engagements (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      slug       TEXT UNIQUE NOT NULL,
      name       TEXT NOT NULL,
      target     TEXT,
      program    TEXT,
      scope_json TEXT,
      status     TEXT NOT NULL DEFAULT 'active',
      notes      TEXT,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );
    CREATE INDEX IF NOT EXISTS engagements_status ON engagements(status, updated_at DESC);
    CREATE TABLE IF NOT EXISTS engagement_artifacts (
      id              INTEGER PRIMARY KEY AUTOINCREMENT,
      engagement_slug TEXT NOT NULL REFERENCES engagements(slug) ON DELETE CASCADE,
      kind            TEXT NOT NULL,
      title           TEXT NOT NULL,
      ref_id          TEXT,
      payload_json    TEXT,
      content_md      TEXT,
      content_sha256  TEXT,
      created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );
    CREATE INDEX IF NOT EXISTS engagement_artifacts_slug ON engagement_artifacts(engagement_slug, id DESC);
    """
    tx_fn = getattr(db, "state_write_tx", None) if has_state else None
    ctx_mgr = tx_fn() if callable(tx_fn) else db.write_tx()
    with ctx_mgr as conn:
        for stmt in ddl.strip().split(";"):
            s = stmt.strip()
            if s:
                conn.execute(s)
    return True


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
    fn = getattr(db, "list_engagements", None)
    if callable(fn):
        try:
            res = fn(status=status, program=program, limit=limit, offset=offset)
            if isinstance(res, dict) and "engagements" in res:
                return {
                    "total": int(res.get("total", len(res["engagements"]))),
                    "engagements": [_format_engagement_row(x) for x in res["engagements"]],
                }
        except Exception:
            pass

    if not _ensure_engagements_tables(db):
        return {"total": 0, "engagements": []}

    where: List[str] = []
    args: List[Any] = []
    if status:
        where.append("e.status = ?")
        args.append(status)
    if program:
        where.append("lower(COALESCE(e.program, '')) LIKE ?")
        args.append(f"%{program.lower()}%")
    w_sql = ("WHERE " + " AND ".join(where)) if where else ""
    total = int(db.fetchone(f"SELECT COUNT(*) AS n FROM engagements e {w_sql}", tuple(args))["n"])
    rows = db.fetchall(
        f"""
        SELECT e.*,
               (SELECT COUNT(*) FROM engagement_artifacts a WHERE a.engagement_slug = e.slug) AS artifact_count
        FROM engagements e
        {w_sql}
        ORDER BY e.updated_at DESC, e.id DESC
        LIMIT ? OFFSET ?
        """,
        tuple(args + [limit, offset]),
    )
    return {"total": total, "engagements": [_format_engagement_row(dict(r)) for r in rows]}


def _get_engagement(db: Database, slug: str) -> Optional[Dict[str, Any]]:
    fn = getattr(db, "get_engagement", None)
    if callable(fn):
        try:
            res = fn(slug)
            if res is None:
                return None
            if isinstance(res, dict):
                raw_eng = res.get("engagement") if isinstance(res.get("engagement"), dict) else res
                eng = _format_engagement_row(raw_eng)
                arts = [_format_artifact_row(a) for a in (res.get("artifacts") or [])]
                eng["artifact_count"] = len(arts)
                return {**eng, "engagement": eng, "artifacts": arts}
        except Exception:
            pass

    if not _ensure_engagements_tables(db):
        return None

    row = db.fetchone("SELECT * FROM engagements WHERE slug = ?", (slug,))
    if not row:
        return None
    arts_rows = db.fetchall(
        "SELECT * FROM engagement_artifacts WHERE engagement_slug = ? ORDER BY id DESC",
        (slug,),
    )
    arts = [_format_artifact_row(dict(r)) for r in arts_rows]
    eng = _format_engagement_row({**dict(row), "artifact_count": len(arts)})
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

    fn = getattr(db, "upsert_engagement", None)
    if callable(fn):
        try:
            res = fn(
                slug=body.slug,
                name=name,
                target=body.target,
                program=body.program,
                scope=body.scope,
                status=status,
                notes=body.notes,
            )
            if isinstance(res, dict):
                return _format_engagement_row(res)
        except PermissionError:
            raise
        except Exception:
            pass

    _ensure_engagements_tables(db)
    now = _now_iso()
    scope_json = json.dumps(body.scope, ensure_ascii=False) if body.scope is not None else None
    tx_fn = getattr(db, "state_write_tx", None) if getattr(db, "has_state_db", False) else None
    ctx_mgr = tx_fn() if callable(tx_fn) else db.write_tx()
    with ctx_mgr as conn:
        conn.execute(
            """
            INSERT INTO engagements (slug, name, target, program, scope_json, status, notes, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(slug) DO UPDATE SET
                name = excluded.name,
                target = excluded.target,
                program = excluded.program,
                scope_json = excluded.scope_json,
                status = excluded.status,
                notes = excluded.notes,
                updated_at = excluded.updated_at
            """,
            (body.slug, name, body.target, body.program, scope_json, status, body.notes, now, now),
        )
    detail = _get_engagement(db, body.slug)
    assert detail is not None
    return detail["engagement"]


def _add_engagement_artifact(db: Database, slug: str, body: EngagementArtifactBody) -> Optional[Dict[str, Any]]:
    if db.readonly and not (getattr(db, "has_state_db", False) and not getattr(db, "state_readonly", True)):
        raise PermissionError("Database is opened in read-only mode")

    kind = (body.kind or "custom").strip().lower()
    if kind not in _VALID_ARTIFACT_KINDS:
        raise ValueError(f"kind must be one of {', '.join(_VALID_ARTIFACT_KINDS)}.")

    existing = _get_engagement(db, slug)
    if existing is None:
        return None

    fn = getattr(db, "add_engagement_artifact", None)
    if callable(fn):
        try:
            res = fn(
                slug,
                kind=kind,
                title=body.title.strip(),
                ref_id=body.ref_id,
                payload=body.payload,
                content_md=body.content_md,
            )
            if isinstance(res, dict):
                return _format_artifact_row(res)
        except PermissionError:
            raise
        except Exception:
            pass

    _ensure_engagements_tables(db)
    now = _now_iso()
    payload_json = json.dumps(body.payload, ensure_ascii=False, default=str) if body.payload is not None else None
    hash_src = (body.content_md or payload_json or body.title).encode("utf-8", errors="replace")
    digest = hashlib.sha256(hash_src).hexdigest()
    tx_fn = getattr(db, "state_write_tx", None) if getattr(db, "has_state_db", False) else None
    ctx_mgr = tx_fn() if callable(tx_fn) else db.write_tx()
    with ctx_mgr as conn:
        cur = conn.execute(
            """
            INSERT INTO engagement_artifacts (
                engagement_slug, kind, title, ref_id, payload_json, content_md, content_sha256, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (slug, kind, body.title.strip(), body.ref_id, payload_json, body.content_md, digest, now),
        )
        art_id = int(cur.lastrowid)
        conn.execute("UPDATE engagements SET updated_at = ? WHERE slug = ?", (now, slug))
    row = db.fetchone("SELECT * FROM engagement_artifacts WHERE id = ?", (art_id,))
    return _format_artifact_row(dict(row)) if row else None


def _delete_engagement(db: Database, slug: str) -> bool:
    if db.readonly and not (getattr(db, "has_state_db", False) and not getattr(db, "state_readonly", True)):
        raise PermissionError("Database is opened in read-only mode")

    fn = getattr(db, "delete_engagement", None)
    if callable(fn):
        try:
            return bool(fn(slug))
        except PermissionError:
            raise
        except Exception:
            pass

    if not _ensure_engagements_tables(db):
        return False
    tx_fn = getattr(db, "state_write_tx", None) if getattr(db, "has_state_db", False) else None
    ctx_mgr = tx_fn() if callable(tx_fn) else db.write_tx()
    with ctx_mgr as conn:
        cur = conn.execute("DELETE FROM engagements WHERE slug = ?", (slug,))
        return cur.rowcount > 0


def _delete_engagement_artifact(db: Database, slug: str, artifact_id: int) -> bool:
    if db.readonly and not (getattr(db, "has_state_db", False) and not getattr(db, "state_readonly", True)):
        raise PermissionError("Database is opened in read-only mode")
    if not _ensure_engagements_tables(db):
        return False
    tx_fn = getattr(db, "state_write_tx", None) if getattr(db, "has_state_db", False) else None
    ctx_mgr = tx_fn() if callable(tx_fn) else db.write_tx()
    with ctx_mgr as conn:
        cur = conn.execute(
            "DELETE FROM engagement_artifacts WHERE engagement_slug = ? AND id = ?",
            (slug, int(artifact_id)),
        )
        return cur.rowcount > 0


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

    # ---- First-Class Scanner & SBOM Enrichment (`/api/v1/enrich` & `/api/v1/enrich/diff`) ----
    @router.post("/enrich")
    async def enrich_endpoint(
        request: Request,
        format: str = Query(default="auto", max_length=32),
        fail_on: str = Query(default="none", max_length=32),
        epss_threshold_pct: float = Query(default=50.0, ge=0.0, le=100.0),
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

        ctype = (request.headers.get("content-type") or "").lower()
        if "application/json" in ctype:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception:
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
                    ):
                        if cancel.is_set():
                            break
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
            )
        except AsmiePoolTimeoutError as exc:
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
        rt: ToolRuntime = request.app.state.tools
        llm: AsmieRuntime = request.app.state.llm
        if not llm.available:
            raise HTTPException(status_code=503, detail="Local ASMIE LLM model files are not available.")

        extra_kw: Dict[str, Any] = {}
        try:
            if "allow_private_docs" in inspect.signature(run_agent_stream).parameters:
                extra_kw["allow_private_docs"] = body.allow_private_docs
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
                    status = 503 if ev["data"].get("code") == "pool_timeout" else 500
                    raise HTTPException(status_code=status, detail=ev["data"]["error"])
        except AsmiePoolTimeoutError as exc:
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

    # ---- Pre-Submission Triage (LLM + Deterministic Fallback + Templates + Disconnect Cancel) ----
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
            sig = inspect.signature(run_triage)
            accepts_template = "template" in sig.parameters

            if not llm.available:
                if accepts_template:
                    try:
                        out = await run_triage(
                            rt,
                            llm,
                            title=body.title,
                            description=body.description,
                            program=body.program,
                            weakness=body.weakness,
                            severity_claim=body.severity_claim,
                            template=tpl,
                            cancel_event=cancel,
                        )
                        out.setdefault("mode", "deterministic")
                        out.setdefault("template", tpl)
                        return out
                    except FileNotFoundError:
                        pass
                return await _run_read(
                    request,
                    _run_deterministic_triage_sync,
                    rt,
                    title=body.title,
                    description=body.description,
                    program=body.program,
                    weakness=body.weakness,
                    severity_claim=body.severity_claim,
                    template=tpl,
                )

            extra_triage: Dict[str, Any] = {"template": tpl} if accepts_template else {}
            out = await run_triage(
                rt,
                llm,
                title=body.title,
                description=body.description,
                program=body.program,
                weakness=body.weakness,
                severity_claim=body.severity_claim,
                cancel_event=cancel,
                **extra_triage,
            )
            if not accepts_template and tpl != "h1":
                out["finding_draft_md"] = _format_template_draft(
                    tpl,
                    title=body.title,
                    description=body.description,
                    program=body.program,
                    verdict=out,
                    neighbors=out.get("nearest_neighbors") or [],
                    owasp_fixes=[],
                    prog_profile=out.get("program_profile"),
                )
            out.setdefault("mode", "llm")
            out.setdefault("template", tpl)
            return out
        except AsmiePoolTimeoutError as exc:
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

            return {
                "status": "ok" if sqlite_ok else "degraded",
                "product": APP_NAME,
                "version": __version__,
                "offline_mode": settings.offline,
                "uptime_s": round(time.time() - started_at, 1),
                "sandbox_layers": sandbox_layers,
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
